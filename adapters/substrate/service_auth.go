package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// serviceCaller is a pod that is not an ATE actor.
type serviceCaller struct {
	namespace      string
	serviceAccount string
	podName        string
	podUID         string
	nodeName       string // empty when the token has no node claim
	expiry         time.Time
}

type serviceCallerVerifier interface {
	VerifyService(ctx context.Context, raw string) (serviceCaller, error)
}

type kubeServiceVerifierConfig struct {
	url        string
	caFile     string
	bearerFile string
	audience   string
	allowed    map[string]string
	client     *http.Client // replaces the client built from caFile (tests)
	now        func() time.Time
}

// kubeServiceVerifier checks projected ServiceAccount tokens with the
// Kubernetes TokenReview API.
type kubeServiceVerifier struct{ cfg kubeServiceVerifierConfig }

func newKubeServiceVerifier(cfg kubeServiceVerifierConfig) (*kubeServiceVerifier, error) {
	u, err := url.Parse(cfg.url)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("TokenReview requires an https --kube-tokenreview-url")
	}
	if cfg.audience == "" {
		return nil, errors.New("TokenReview requires a token audience")
	}
	if len(cfg.allowed) == 0 {
		return nil, errors.New("TokenReview requires at least one allowed ServiceAccount")
	}
	if cfg.client == nil {
		if cfg.caFile == "" || cfg.bearerFile == "" {
			return nil, errors.New("TokenReview requires --kube-ca and --kube-bearer-file")
		}
		pem, err := os.ReadFile(cfg.caFile)
		if err != nil {
			return nil, errors.New("cannot read --kube-ca")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no CA certificates in --kube-ca")
		}
		cfg.client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			},
			// A redirect could forward the token in the request body.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return &kubeServiceVerifier{cfg: cfg}, nil
}

func (v *kubeServiceVerifier) VerifyService(ctx context.Context, raw string) (serviceCaller, error) {
	invalid := status.Error(codes.Unauthenticated, "invalid service credential")
	if raw == "" || len(raw) > maxTokenBytes || strings.ContainsAny(raw, " \t\r\n") {
		return serviceCaller{}, invalid
	}
	body, err := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenReview",
		"spec": map[string]any{
			"token":     raw,
			"audiences": []string{v.cfg.audience},
		},
	})
	if err != nil {
		return serviceCaller{}, status.Error(codes.Internal, "token review encode failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.cfg.url, bytes.NewReader(body))
	if err != nil {
		return serviceCaller{}, status.Error(codes.Internal, "token review request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	if v.cfg.bearerFile != "" {
		token, err := readTokenFile(v.cfg.bearerFile)
		if err != nil {
			return serviceCaller{}, status.Error(codes.Unavailable, "token review credential unavailable")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := v.cfg.client.Do(req)
	if err != nil {
		return serviceCaller{}, status.Error(codes.Unavailable, "token review unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return serviceCaller{}, status.Error(codes.Unavailable, "token review rejected")
	}
	var review struct {
		Status struct {
			Authenticated bool     `json:"authenticated"`
			Error         string   `json:"error"`
			Audiences     []string `json:"audiences"`
			User          struct {
				Username string              `json:"username"`
				Extra    map[string][]string `json:"extra"`
			} `json:"user"`
		} `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&review); err != nil {
		return serviceCaller{}, status.Error(codes.Unavailable, "token review decode failed")
	}
	if !review.Status.Authenticated || review.Status.Error != "" || !slices.Contains(review.Status.Audiences, v.cfg.audience) {
		return serviceCaller{}, invalid
	}
	rest, ok := strings.CutPrefix(review.Status.User.Username, "system:serviceaccount:")
	if !ok {
		return serviceCaller{}, invalid
	}
	ns, sa, ok := strings.Cut(rest, ":")
	if !ok || !validID(ns) || !validID(sa) || strings.Contains(sa, ":") {
		return serviceCaller{}, invalid
	}
	if _, allowed := v.cfg.allowed[ns+"/"+sa]; !allowed {
		return serviceCaller{}, invalid
	}
	pods := review.Status.User.Extra["authentication.kubernetes.io/pod-name"]
	if len(pods) != 1 || !validID(pods[0]) {
		return serviceCaller{}, invalid
	}
	podUID := pods[0]
	if uids := review.Status.User.Extra["authentication.kubernetes.io/pod-uid"]; len(uids) == 1 && validID(uids[0]) {
		podUID = uids[0]
	}
	nodeName := ""
	if nodes, ok := review.Status.User.Extra["authentication.kubernetes.io/node-name"]; ok {
		// A claim that cannot be read must not look like a token without one.
		if len(nodes) != 1 || !validID(nodes[0]) {
			return serviceCaller{}, invalid
		}
		nodeName = nodes[0]
	}
	expiry, ok := reviewedExpiry(raw)
	if !ok || !v.cfg.now().Before(expiry) {
		return serviceCaller{}, invalid
	}
	return serviceCaller{namespace: ns, serviceAccount: sa, podName: pods[0], podUID: podUID, nodeName: nodeName, expiry: expiry}, nil
}

// reviewedExpiry reads exp from a token that TokenReview accepted, because the
// review does not return it.
func reviewedExpiry(raw string) (time.Time, bool) {
	parts := strings.Split(raw, ".")
	var c struct {
		Expiry *float64 `json:"exp"`
	}
	if len(parts) != 3 || decodeSegment(parts[1], &c) != nil {
		return time.Time{}, false
	}
	return numericDate(c.Expiry)
}

func (b *ateBackend) verifyServiceCaller(ctx context.Context, raw string) (*meshv1.VerifyCallerResponse, error) {
	sc, err := b.serviceVerifier.VerifyService(ctx, raw)
	if err != nil {
		return nil, err
	}
	key := sc.namespace + "/" + sc.serviceAccount
	zone := b.cfg.ServiceCallers[key]
	if zone == "" || !b.now().Before(sc.expiry) {
		return nil, status.Error(codes.Unauthenticated, "invalid service credential")
	}
	actorID := "svc:" + sc.namespace + ":" + sc.serviceAccount
	epoch := uint64(1)
	return &meshv1.VerifyCallerResponse{
		SessionEpoch: &epoch,
		Principal: &meshv1.Principal{
			TenantId: b.cfg.TenantID,
			ActorId:  actorID,
			Zone:     zone,
			// An app sees the groups of a caller, not its zone. The prefix keeps
			// this group apart from the groups of the identity provider.
			Groups: []string{"mesh-zone:" + zone},
			RuntimeBinding: &meshv1.RuntimeBinding{
				ActorUid:     actorID,
				ActivationId: sc.podUID,
				RuntimeRef:   key + "/" + sc.podName,
			},
			ExpiresAt: timestamppb.New(sc.expiry),
			AttestedTopics: []*meshv1.Topic{
				{Kind: "role", Key: zone, Source: meshv1.Topic_ATTESTED},
				{Kind: "service", Key: key, Source: meshv1.Topic_ATTESTED},
			},
		},
	}, nil
}

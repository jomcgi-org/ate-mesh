package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

type noKeysVerifier struct{}

func (noKeysVerifier) Verify(context.Context, string) (actorIdentity, error) {
	return actorIdentity{}, reject(reasonKeysUnavailable)
}

// serviceToken has no valid signature, because TokenReview checks it.
func serviceToken(exp time.Time) string {
	payload, _ := json.Marshal(map[string]any{"exp": exp.Unix()})
	return b64([]byte(`{"alg":"RS256"}`)) + "." + b64(payload) + "." + b64([]byte("sig"))
}

func TestVerifyServiceCaller(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	valid := serviceToken(now.Add(time.Hour))
	const podName, podUID = "authentication.kubernetes.io/pod-name", "authentication.kubernetes.io/pod-uid"
	type user = map[string]any
	review := func(audience, username string, extra map[string][]string) map[string]any {
		return map[string]any{"authenticated": true, "audiences": []string{audience}, "user": user{"username": username, "extra": extra}}
	}
	const nodeName = "authentication.kubernetes.io/node-name"
	const web = "system:serviceaccount:apps:web"
	pod := map[string][]string{podName: {"web-1"}, podUID: {"pod-uid"}}
	with := func(status map[string]any, name string, value any) map[string]any {
		status[name] = value
		return status
	}

	var reply struct {
		code   int
		status map[string]any
	}
	bearer := filepath.Join(t.TempDir(), "token")
	writeFiles(t, map[string][]byte{bearer: []byte("adapter-token\n")})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Kind string `json:"kind"`
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Kind != "TokenReview" ||
			!slices.Equal(req.Spec.Audiences, []string{"mesh-service"}) || strings.Count(req.Spec.Token, ".") != 2 {
			t.Errorf("unexpected review %+v, %v", req, err)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer adapter-token" {
			t.Errorf("unexpected authorization %q", got)
		}
		w.WriteHeader(reply.code)
		json.NewEncoder(w).Encode(map[string]any{"status": reply.status})
	}))
	defer srv.Close()

	b, _ := setup(t, running)
	b.now = func() time.Time { return now }
	b.cfg.ServiceCallers = map[string]string{"apps/web": "web"}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeFiles(t, map[string][]byte{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})})
	verifier, err := newKubeServiceVerifier(kubeServiceVerifierConfig{
		url: srv.URL, caFile: ca, bearerFile: bearer, audience: "mesh-service", allowed: b.cfg.ServiceCallers, now: b.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.serviceVerifier = verifier

	for name, tc := range map[string]struct {
		token  string
		code   int
		status map[string]any
		want   codes.Code
	}{
		"valid":                {valid, 201, review("mesh-service", web, pod), codes.OK},
		"expired":              {serviceToken(now), 201, review("mesh-service", web, pod), codes.Unauthenticated},
		"not authenticated":    {valid, 201, with(review("mesh-service", web, pod), "authenticated", false), codes.Unauthenticated},
		"review error":         {valid, 201, with(review("mesh-service", web, pod), "error", "bad"), codes.Unauthenticated},
		"other audience":       {valid, 201, review("other", web, pod), codes.Unauthenticated},
		"other ServiceAccount": {valid, 201, review("mesh-service", "system:serviceaccount:default:web", pod), codes.Unauthenticated},
		"a user":               {valid, 201, review("mesh-service", "apps:web", pod), codes.Unauthenticated},
		"no pod":               {valid, 201, review("mesh-service", web, nil), codes.Unauthenticated},
		"two nodes":            {valid, 201, review("mesh-service", web, map[string][]string{podName: {"web-1"}, nodeName: {"n1", "n2"}}), codes.Unauthenticated},
		"token with space":     {"a b.c", 201, nil, codes.Unauthenticated},
		"API refuses":          {valid, 403, nil, codes.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			reply.code, reply.status = tc.code, tc.status
			res, err := b.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: tc.token})
			requireCode(t, err, tc.want)
			if tc.want != codes.OK {
				return
			}
			p := res.GetPrincipal()
			binding := &meshv1.RuntimeBinding{ActorUid: "svc:apps:web", ActivationId: "pod-uid", RuntimeRef: "apps/web/web-1"}
			if p.TenantId != "team" || p.ActorId != "svc:apps:web" || p.Zone != "web" || !slices.Equal(p.Groups, []string{"mesh-zone:web"}) ||
				!proto.Equal(p.RuntimeBinding, binding) || !p.ExpiresAt.AsTime().Equal(now.Add(time.Hour)) ||
				len(p.AttestedTopics) != 2 || p.AttestedTopics[0].Key != "web" || p.AttestedTopics[1].Key != "apps/web" {
				t.Fatalf("unexpected principal %v", p)
			}
		})
	}

	// Only a token of a pod on a node names the node.
	for node, extra := range map[string]map[string][]string{"": pod, "n1": {podName: {"web-1"}, nodeName: {"n1"}}} {
		reply.code, reply.status = 201, review("mesh-service", web, extra)
		if caller, err := verifier.VerifyService(t.Context(), valid); err != nil || caller.nodeName != node {
			t.Errorf("got node %q, %v; want %q", caller.nodeName, err, node)
		}
	}

	// A service credential must not hide that the actor keys are missing.
	reply.code, reply.status = 201, with(review("mesh-service", web, pod), "authenticated", false)
	b.verifier = noKeysVerifier{}
	_, err = b.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: valid})
	requireCode(t, err, codes.Unavailable)
}

func TestServiceCallerConfig(t *testing.T) {
	base, _ := setup(t, running)
	for _, zone := range []string{humanZone, "custom_admin", ""} {
		cfg := base.cfg
		cfg.ServiceCallers, cfg.HumanAdminZones = map[string]string{"apps/web": zone}, []string{"custom_admin"}
		if _, err := newATEBackend(cfg, base.control, base.verifier); err == nil {
			t.Errorf("accepted a service caller in zone %q", zone)
		}
	}
	allowed := map[string]string{"apps/web": "web"}
	client := http.DefaultClient
	for name, cfg := range map[string]kubeServiceVerifierConfig{
		"http URL":    {url: "http://kube", audience: "a", allowed: allowed, client: client},
		"no audience": {url: "https://kube", allowed: allowed, client: client},
		"no callers":  {url: "https://kube", audience: "a", client: client},
		"no files":    {url: "https://kube", audience: "a", allowed: allowed},
	} {
		if _, err := newKubeServiceVerifier(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

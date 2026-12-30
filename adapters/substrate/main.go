package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Tenant names and addresses are fixture data, including in the local example.
const defaultFixture = `{
  "tokens": {
    "valid": {"tenant_id":"t1","actor_id":"a1","zone":"coder","groups":["eng"],
      "expires_in_seconds":300,"attested_topics":[{"kind":"role","key":"coder"}],
      "actor_uid":"uid-a1","activation_id":"act-1","runtime_ref":"ref-a1",
      "session_epoch":1,"upstream_url":"http://127.0.0.1:9001","parked":false},
    "expired": {"expires_at_unix":0},
    "revoked": {"expires_in_seconds":300,"revoked":true}
  },
  "routes": {
    "r1": {"tenant_id":"t1","route_id":"r1","actor_uid":"uid-a1",
      "activation_id":"act-1","zone":"coder","upstream_url":"http://127.0.0.1:9001"}
  }
}`

type fixture struct {
	Tokens map[string]tokenSpec `json:"tokens"`
	Routes map[string]routeSpec `json:"routes"`
}

type topic struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

type tokenSpec struct {
	TenantID         string   `json:"tenant_id"`
	ActorID          string   `json:"actor_id"`
	Zone             string   `json:"zone"`
	Groups           []string `json:"groups"`
	ExpiresInSeconds int64    `json:"expires_in_seconds"`
	ExpiresAtUnix    *int64   `json:"expires_at_unix"`
	Revoked          bool     `json:"revoked"`
	AttestedTopics   []topic  `json:"attested_topics"`
	ActorUID         string   `json:"actor_uid"`
	ActivationID     string   `json:"activation_id"`
	RuntimeRef       string   `json:"runtime_ref"`
	SessionEpoch     uint64   `json:"session_epoch"`
	UpstreamURL      string   `json:"upstream_url"`
	Parked           bool     `json:"parked"`
}

type routeSpec struct {
	TenantID     string `json:"tenant_id"`
	RouteID      string `json:"route_id"`
	ActorUID     string `json:"actor_uid"`
	ActivationID string `json:"activation_id"`
	Zone         string `json:"zone"`
	UpstreamURL  string `json:"upstream_url"`
}

func loadServer(path string) (*server, error) {
	data := []byte(defaultFixture)
	if path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, err
		}
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	return newServer(f)
}

// Check the actual bound IP, including wildcard and dual-stack listeners.
// Deploy bearer-authenticated traffic over a protected transport.
func callerAuth(addr net.Addr, token string, live, dev bool) (grpc.UnaryServerInterceptor, error) {
	if token == "" {
		tcp, ok := addr.(*net.TCPAddr)
		if live || (!dev && (!ok || !tcp.IP.IsLoopback())) {
			return nil, fmt.Errorf("live backend or non-loopback listener requires --auth-token or MESH_ADAPTER_AUTH_TOKEN; a live backend also accepts --tls-ca")
		}
		return nil, nil
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return nil, fmt.Errorf("invalid adapter bearer token")
	}
	want := []byte("Bearer " + token)
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		values := metadata.ValueFromIncomingContext(ctx, "authorization")
		if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), want) != 1 {
			return nil, status.Error(codes.Unauthenticated, "invalid adapter credential")
		}
		return next(ctx, req)
	}, nil
}

// inboundAuth accepts client certificates alone for a live backend. The TLS
// layer then refuses a caller without one.
func inboundAuth(addr net.Addr, o *options) (grpc.UnaryServerInterceptor, error) {
	if o.live && o.authToken == "" && o.tlsCA != "" {
		return nil, nil
	}
	return callerAuth(addr, o.authToken, o.live, o.dev || o.fixture != "")
}

// tlsReloader reads the server certificate and client CA bundle again for each
// connection, so their rotation needs no restart.
type tlsReloader struct {
	certFile, keyFile, caFile string

	mu                     sync.Mutex
	certPEM, keyPEM, caPEM []byte
	config                 *tls.Config
}

func (r *tlsReloader) reload() (*tls.Config, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return nil, fmt.Errorf("read -tls-cert: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return nil, fmt.Errorf("read -tls-key: %w", err)
	}
	var caPEM []byte
	if r.caFile != "" {
		if caPEM, err = os.ReadFile(r.caFile); err != nil {
			return nil, fmt.Errorf("read -tls-ca: %w", err)
		}
	}
	if r.config != nil && bytes.Equal(certPEM, r.certPEM) && bytes.Equal(keyPEM, r.keyPEM) && bytes.Equal(caPEM, r.caPEM) {
		return r.config, nil
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load the server certificate: %w", err)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if r.caFile != "" {
		config.ClientCAs = x509.NewCertPool()
		if !config.ClientCAs.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("no client CA certificates in -tls-ca")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	r.certPEM, r.keyPEM, r.caPEM, r.config = certPEM, keyPEM, caPEM, config
	return config, nil
}

// configForClient keeps the last valid files, because a rotation can briefly
// show a certificate without its key.
func (r *tlsReloader) configForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	config, err := r.reload()
	if err == nil {
		return config, nil
	}
	log.Printf("TLS reload failed; keeping the previous files: %v", err)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.config, nil
}

func newRPCServer(auth grpc.UnaryServerInterceptor, certFile, keyFile, caFile string) (*grpc.Server, error) {
	interceptor := grpc.UnaryInterceptor(auth)
	if certFile == "" && keyFile == "" && caFile == "" {
		return grpc.NewServer(interceptor), nil
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("TLS requires both -tls-cert and -tls-key")
	}
	reloader := &tlsReloader{certFile: certFile, keyFile: keyFile, caFile: caFile}
	if _, err := reloader.reload(); err != nil {
		return nil, err
	}
	creds := credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: reloader.configForClient})
	return grpc.NewServer(interceptor, grpc.Creds(creds)), nil
}

const (
	modeAdapter   = "adapter"
	modeCollector = "cgroup-collector"
)

// options holds the flags of the adapter. live selects the ATE backend instead
// of the fixture.
type options struct {
	mode string

	tlsCert, tlsKey, tlsCA string
	authToken, listen      string
	dev                    bool
	fixture                string

	live     bool
	backend  ateConfig
	ate      ateClientOptions
	jwt      actorJWTOptions
	services kubeServiceVerifierConfig

	metricsListen string

	meter     meterOptions
	ingest    ingestOptions
	collector collectorOptions
}

// fixtureFlags also apply without a live backend. Any other flag selects one.
var fixtureFlags = []string{"mode", "tls-cert", "tls-key", "tls-ca", "auth-token", "allow-insecure-local", "listen", "fixture"}

func parseOptions(args []string, getenv func(string) string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("substrate-adapter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	// env defines a live flag that falls back to a variable.
	env := func(p *string, name, variable, usage string) {
		value := getenv(variable)
		o.live = o.live || value != ""
		fs.StringVar(p, name, value, usage+" (env "+variable+")")
	}

	fs.StringVar(&o.mode, "mode", modeAdapter, "adapter serves the mesh RPCs; cgroup-collector sends the cgroup counters of this node")

	fs.StringVar(&o.tlsCert, "tls-cert", "", "gRPC server certificate chain (PEM)")
	fs.StringVar(&o.tlsKey, "tls-key", "", "gRPC server private key (PEM)")
	fs.StringVar(&o.tlsCA, "tls-ca", "", "require client certificates signed by this CA bundle (PEM)")
	fs.StringVar(&o.authToken, "auth-token", "", "caller bearer token (defaults to MESH_ADAPTER_AUTH_TOKEN)")
	fs.BoolVar(&o.dev, "allow-insecure-local", false, "allow unauthenticated in-memory development listeners")
	fs.StringVar(&o.listen, "listen", "127.0.0.1:0", "TCP address for the gRPC server")
	fs.StringVar(&o.fixture, "fixture", "", "JSON fixture file (defaults to local example)")

	env(&o.ate.addr, "ate-api-addr", "ATE_API_ADDR", "ATE control gRPC target, for example dns:///api.ate-system.svc:443")
	env(&o.ate.caFile, "ate-api-ca-file", "ATE_API_CA_FILE", "CA bundle (PEM) of the ATE API; default system roots")
	env(&o.ate.serverName, "ate-api-server-name", "ATE_API_SERVER_NAME", "TLS server name of the ATE API; default target host")
	fs.StringVar(&o.ate.certFile, "ate-api-tls-cert", "", "client certificate chain (PEM) for the ATE API")
	fs.StringVar(&o.ate.keyFile, "ate-api-tls-key", "", "client private key (PEM) for the ATE API")
	env(&o.ate.tokenFile, "ate-api-token-file", "ATE_API_TOKEN_FILE", "ServiceAccount token file for the ATE API, read on each call")
	tokenEnv := fs.String("ate-api-token-env", "", "name of a variable with a static bearer token for the ATE API")
	fs.BoolVar(&o.ate.previewAllowed, "ate-preview-allowed", false, "send ate-preview-allowed: true to the ATE API")
	preconditions := fs.Bool("ate-preconditions", true, "send version and UID preconditions on resume and suspend; ATE v1.0 needs false")

	fs.StringVar(&o.backend.TenantID, "tenant-id", "", "tenant served by this adapter")
	env(&o.backend.RouterBaseURL, "router-base-url", "ATENET_ROUTER_URL", "atenet-router base URL")
	fs.StringVar(&o.backend.RouterMode, "router-mode", "header", "select the actor by ate-target-actor header or by UID in the path (header, path)")
	zones := fs.String("zone-map", "{}", "JSON object mapping atespaces to zones")
	admins := fs.String("human-admin-zones", humanZone, "comma-separated human-only policy zones")
	templates := fs.String("template-map", "{}", `JSON object mapping zones to {"atespace":"...","name":"..."}`)
	egress := fs.String("egress-policy-map", "{}", "JSON object mapping zones to the protojson ATE EgressPolicy of their template actors")
	fs.StringVar(&o.backend.ClusterDomain, "cluster-domain", defaultClusterDomain, "Kubernetes DNS domain appended to .svc hostnames in egress policies")
	fs.DurationVar(&o.backend.ResumeRetryTimeout, "resume-retry-timeout", defaultResumeRetryTimeout, "how long one resume waits for a worker")

	fs.StringVar(&o.metricsListen, "metrics-listen", "", "TCP address of the plaintext HTTP server for /metrics and /healthz; empty disables it")
	pools := fs.String("pool-map", "{}", `JSON object mapping atespaces to the {"namespace":"...","pool":"..."} of their WorkerPool`)
	fs.DurationVar(&o.backend.WakeDemandTTL, "wake-demand-ttl", defaultWakeDemandTTL, "how long a wake without a worker keeps the demand of its pool")
	fs.DurationVar(&o.backend.WakeHandoffGrace, "wake-handoff-grace", defaultWakeHandoffGrace, "how long a resumed actor keeps the demand of its pool")
	fs.StringVar(&o.backend.WakeDemandMetric, "wake-demand-metric", defaultWakeDemandMetric, "name of the wake demand gauge")

	env(&o.jwt.Issuer, "jwt-issuer", "ACTOR_JWT_ISSUER", "actor JWT issuer")
	env(&o.jwt.Audience, "jwt-audience", "ACTOR_JWT_AUDIENCE", "actor JWT audience")
	env(&o.jwt.JWKSURL, "jwt-jwks-url", "ACTOR_JWT_JWKS_URL", "actor JWT key set URL; default OIDC discovery at the issuer")
	env(&o.jwt.CAFile, "jwt-ca-file", "ACTOR_JWT_CA_FILE", "CA bundle (PEM) of the key server; default system roots")
	algs := fs.String("jwt-allowed-algs", "", "comma-separated actor JWT algorithms, for example ML-DSA-65,ES256; default all supported")

	callers := fs.String("service-callers", "{}", "JSON object mapping namespace/serviceaccount to zones")
	fs.StringVar(&o.services.audience, "service-token-audience", "", "audience of the ServiceAccount tokens of service callers")
	fs.StringVar(&o.services.url, "kube-tokenreview-url", "", "Kubernetes TokenReview API URL")
	fs.StringVar(&o.services.caFile, "kube-ca", "", "CA bundle (PEM) of the Kubernetes API")
	fs.StringVar(&o.services.bearerFile, "kube-bearer-file", "", "token file for the Kubernetes API, read on each call")

	fs.StringVar(&o.meter.endpoint, "meter-endpoint", "", "TLS gRPC meter target (host:port) for the compute samples of stdin and --compute-ingest-listen")
	fs.StringVar(&o.meter.tokenFile, "meter-auth-token-file", "", "bearer token file for -meter-endpoint, read on each call; replaces MESH_METER_AUTH_TOKEN")
	fs.StringVar(&o.meter.caFile, "meter-tls-ca", "", "CA bundle (PEM) for -meter-endpoint (default system roots)")
	fs.StringVar(&o.meter.serverName, "meter-tls-server-name", "", "TLS server name override for -meter-endpoint")
	fs.StringVar(&o.meter.certFile, "meter-tls-cert", "", "client certificate chain (PEM) for -meter-endpoint")
	fs.StringVar(&o.meter.keyFile, "meter-tls-key", "", "client private key (PEM) for -meter-endpoint")

	ingestCallers := o.ingest.defineFlags(fs)
	o.collector.defineFlags(fs, getenv)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	var set []string
	fs.Visit(func(f *flag.Flag) { set = append(set, f.Name) })
	switch o.mode {
	case modeCollector:
		// The variables of a live backend do not apply to a collector.
		o.live = false
		if err := o.collector.finish(set, o.dev, getenv); err != nil {
			return nil, err
		}
		return o, nil
	case modeAdapter:
	default:
		return nil, fmt.Errorf("invalid --mode %q: expected %s or %s", o.mode, modeAdapter, modeCollector)
	}
	for _, name := range set {
		if slices.Contains(collectorFlags, name) {
			return nil, fmt.Errorf("--%s applies only to --mode=%s", name, modeCollector)
		}
		o.live = o.live || !slices.Contains(fixtureFlags, name)
	}
	if o.authToken == "" {
		o.authToken = getenv("MESH_ADAPTER_AUTH_TOKEN")
	}
	if !o.live {
		return o, nil
	}

	if o.fixture != "" {
		return nil, errors.New("cannot combine a fixture with live API settings")
	}
	for _, required := range [][2]string{
		{"ate-api-addr", o.ate.addr}, {"tenant-id", o.backend.TenantID}, {"router-base-url", o.backend.RouterBaseURL},
		{"jwt-issuer", o.jwt.Issuer}, {"jwt-audience", o.jwt.Audience},
	} {
		if required[1] == "" {
			return nil, fmt.Errorf("a live backend requires --%s", required[0])
		}
	}
	o.backend.OmitPreconditions = !*preconditions
	o.backend.HumanAdminZones = splitList(*admins)
	if o.jwt.AllowedAlgs = splitList(*algs); *algs != "" && len(o.jwt.AllowedAlgs) == 0 {
		return nil, errors.New("--jwt-allowed-algs names no algorithm")
	}
	for name, target := range map[string]struct {
		raw string
		out any
	}{
		"zone-map":        {*zones, &o.backend.ZoneMap},
		"service-callers": {*callers, &o.backend.ServiceCallers},
		"template-map":    {*templates, &o.backend.TemplateMap},
	} {
		if err := decodeStrict(target.raw, target.out); err != nil {
			return nil, fmt.Errorf("invalid --%s: %w", name, err)
		}
	}
	policies, err := parseEgressPolicyMap(*egress)
	if err != nil {
		return nil, fmt.Errorf("invalid --egress-policy-map: %w", err)
	}
	o.backend.EgressPolicyMap = policies
	if o.backend.PoolMap, err = parsePoolMap(*pools); err != nil {
		return nil, fmt.Errorf("invalid --pool-map: %w", err)
	}
	if err := validateDemandMetric(o.backend.WakeDemandMetric); err != nil {
		return nil, fmt.Errorf("invalid --wake-demand-metric: %w", err)
	}
	// The backend reads zero as its default, which a flag must not hide.
	if o.backend.WakeDemandTTL <= 0 || o.backend.WakeHandoffGrace <= 0 {
		return nil, errors.New("--wake-demand-ttl and --wake-handoff-grace must be positive")
	}
	o.services.allowed = o.backend.ServiceCallers
	if *tokenEnv != "" {
		if o.ate.token = strings.TrimSpace(getenv(*tokenEnv)); o.ate.token == "" || strings.ContainsAny(o.ate.token, " \t\r\n") {
			return nil, errors.New("the variable of --ate-api-token-env does not hold a bearer token")
		}
	}
	if (o.meter.certFile == "") != (o.meter.keyFile == "") {
		return nil, errors.New("--meter-tls-cert and --meter-tls-key require each other")
	}
	if o.meter.endpoint != "" && o.meter.tokenFile == "" {
		if o.meter.token = getenv("MESH_METER_AUTH_TOKEN"); o.meter.token == "" || strings.ContainsAny(o.meter.token, " \t\r\n") {
			return nil, errors.New("--meter-endpoint requires --meter-auth-token-file or a valid MESH_METER_AUTH_TOKEN")
		}
	}
	if err := o.ingest.finish(set, *ingestCallers, o, getenv); err != nil {
		return nil, err
	}
	return o, nil
}

func splitList(raw string) []string {
	var list []string
	for item := range strings.SplitSeq(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}

func decodeStrict(raw string, out any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

// newLiveBackend connects to ATE and starts the background work of the
// backend, which ends with ctx.
func newLiveBackend(ctx context.Context, o *options, stdin io.Reader) (*ateBackend, error) {
	verifier, err := newActorJWTVerifier(o.jwt)
	if err != nil {
		return nil, err
	}
	conn, err := dialATE(o.ate)
	if err != nil {
		return nil, err
	}
	b, err := newATEBackend(o.backend, ateapi.NewControlClient(conn), verifier)
	if err != nil {
		return nil, err
	}
	if len(o.backend.ServiceCallers) > 0 {
		if b.serviceVerifier, err = newKubeServiceVerifier(o.services); err != nil {
			return nil, fmt.Errorf("invalid --service-callers: %w", err)
		}
	}
	if o.meter.endpoint != "" {
		meterConn, err := dialMeter(o.meter)
		if err != nil {
			return nil, fmt.Errorf("invalid meter endpoint: %w", err)
		}
		b.meter = &computeMeter{tenant: o.backend.TenantID, client: meshv1.NewMeterServiceClient(meterConn)}
		go func() {
			if err := b.meter.streamComputeSamples(ctx, stdin); err != nil && ctx.Err() == nil {
				log.Printf("compute sample stream stopped (%s)", status.Code(err))
			}
		}()
	}
	go verifier.Run(ctx)
	return b, nil
}

// drainTimeout is below the 30 s that Kubernetes gives a pod to stop. A shared
// resume can outlive it, and the caller then tries again on another adapter.
const drainTimeout = 10 * time.Second

// serve runs the gRPC server until ctx ends, and then drains it.
func serve(ctx context.Context, rpc *grpc.Server, listener net.Listener, drain time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		force := time.AfterFunc(drain, rpc.Stop)
		defer force.Stop()
		rpc.GracefulStop()
		return nil
	}
}

// metricsDrainTimeout follows drainTimeout, and both fit in the 30 s of the pod.
const metricsDrainTimeout = 5 * time.Second

// serveHTTP runs the metrics server until ctx ends, and then drains it.
func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler) error {
	return runHTTPServer(ctx, listener, &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	})
}

func runHTTPServer(ctx context.Context, listener net.Listener, srv *http.Server) error {
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), metricsDrainTimeout)
		defer cancel()
		if srv.Shutdown(drain) != nil {
			srv.Close()
		}
		<-done // Serve closes the listener, also when it starts after Shutdown
		return nil
	}
}

func run(ctx context.Context, o *options, stdin io.Reader, stdout io.Writer) error {
	if o.mode == modeCollector {
		return runCollector(ctx, o.collector)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	listener, err := net.Listen("tcp", o.listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	auth, err := inboundAuth(listener.Addr(), o)
	if err != nil {
		return err
	}
	rpc, err := newRPCServer(auth, o.tlsCert, o.tlsKey, o.tlsCA)
	if err != nil {
		return err
	}
	var adapter adapterServer
	stopMetrics := func() error { return nil }
	if o.live {
		b, err := newLiveBackend(ctx, o, stdin)
		if err != nil {
			return err
		}
		adapter = b
		var metrics []func(*bytes.Buffer)
		if o.ingest.listen != "" {
			ingest, stopIngest, err := startComputeIngest(ctx, o, b)
			if err != nil {
				return err
			}
			defer stopIngest()
			metrics = append(metrics, ingest.writeMetrics)
		}
		if o.metricsListen != "" {
			web, err := net.Listen("tcp", o.metricsListen)
			if err != nil {
				return fmt.Errorf("listen on --metrics-listen: %w", err)
			}
			// The metrics stay available while the gRPC server drains. Their
			// failure stops the adapter.
			webCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
			defer stop()
			done := make(chan error, 1)
			go func() {
				done <- serveHTTP(webCtx, web, b.demand.handler(metrics...))
				cancel()
			}()
			stopMetrics = func() error {
				stop()
				return <-done
			}
		}
	} else if adapter, err = loadServer(o.fixture); err != nil {
		return err
	}
	meshv1.RegisterRuntimeServiceServer(rpc, adapter)
	meshv1.RegisterProvisionerServiceServer(rpc, adapter)
	fmt.Fprintf(stdout, "READY %s\n", listener.Addr())
	err = serve(ctx, rpc, listener, drainTimeout)
	return errors.Join(err, stopMetrics())
}

func main() {
	o, err := parseOptions(os.Args[1:], os.Getenv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

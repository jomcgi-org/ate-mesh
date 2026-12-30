package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

func writeFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for path, data := range files {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func listenOn(t *testing.T, addr string) net.Listener {
	t.Helper()
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return lis
}

// serveGRPC serves on a loopback port until the test ends.
func serveGRPC(t *testing.T, srv *grpc.Server) string {
	t.Helper()
	lis := listenOn(t, "127.0.0.1:0")
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func dialTest(t *testing.T, addr string, creds credentials.TransportCredentials) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func makeTestCert(t *testing.T, serial int64, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestNewRPCServerReloadsTLSOnRotation(t *testing.T) {
	dir := t.TempDir()
	ca1, ca1Key, ca1PEM, _ := makeTestCert(t, 10, true, nil, nil, 0)
	_, _, srv1PEM, srv1KeyPEM := makeTestCert(t, 11, false, ca1, ca1Key, x509.ExtKeyUsageServerAuth)
	_, _, cli1PEM, cli1KeyPEM := makeTestCert(t, 12, false, ca1, ca1Key, x509.ExtKeyUsageClientAuth)

	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	caFile := filepath.Join(dir, "ca.crt")
	writeFiles(t, map[string][]byte{certFile: srv1PEM, keyFile: srv1KeyPEM, caFile: ca1PEM})

	srv, err := newRPCServer(nil, certFile, keyFile, caFile)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := setup(t, running)
	meshv1.RegisterRuntimeServiceServer(srv, b)
	addr := serveGRPC(t, srv)

	dialAndCheck := func(rootPEM, cliCertPEM, cliKeyPEM []byte, wantSerial int64) error {
		cliCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(rootPEM)
		var gotSerial int64
		cfg := &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			ServerName:   "localhost",
			Certificates: []tls.Certificate{cliCert},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) > 0 {
					gotSerial = cs.PeerCertificates[0].SerialNumber.Int64()
				}
				return nil
			},
		}
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			return err
		}
		defer conn.Close()
		client := meshv1.NewRuntimeServiceClient(conn)
		_, err = client.LookupRoute(t.Context(), &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "u1"})
		if err != nil {
			return err
		}
		if gotSerial != wantSerial {
			return fmt.Errorf("got server cert serial %d, want %d", gotSerial, wantSerial)
		}
		return nil
	}

	// Initial mTLS handshake presents serial 11.
	if err := dialAndCheck(ca1PEM, cli1PEM, cli1KeyPEM, 11); err != nil {
		t.Fatalf("initial mTLS call failed: %v", err)
	}

	// Rotate both the CA and leaf certificates on disk without restarting srv.
	ca2, ca2Key, ca2PEM, _ := makeTestCert(t, 20, true, nil, nil, 0)
	_, _, srv2PEM, srv2KeyPEM := makeTestCert(t, 21, false, ca2, ca2Key, x509.ExtKeyUsageServerAuth)
	_, _, cli2PEM, cli2KeyPEM := makeTestCert(t, 22, false, ca2, ca2Key, x509.ExtKeyUsageClientAuth)
	writeFiles(t, map[string][]byte{certFile: srv2PEM, keyFile: srv2KeyPEM, caFile: ca2PEM})

	// New handshake uses rotated CA and presents serial 21.
	if err := dialAndCheck(ca2PEM, cli2PEM, cli2KeyPEM, 21); err != nil {
		t.Fatalf("post-rotation mTLS call failed: %v", err)
	}
	// Old client certificate from CA 1 is now rejected.
	if err := dialAndCheck(ca2PEM, cli1PEM, cli1KeyPEM, 21); err == nil {
		t.Fatal("expected rotated server to reject client signed by retired CA")
	}

	// Simulate a transient partial rotation (mismatched cert/key) under
	// concurrent handshakes: the server must keep serving the latest valid CA 2
	// credentials (serial 21) and never revert to CA 1.
	if err := os.WriteFile(keyFile, srv1KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- dialAndCheck(ca2PEM, cli2PEM, cli2KeyPEM, 21)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("fallback mTLS call during partial rotation failed: %v", err)
		}
	}
	if err := dialAndCheck(ca2PEM, cli1PEM, cli1KeyPEM, 21); err == nil {
		t.Fatal("fallback during partial rotation must still reject retired CA")
	}
}

func TestClientCertificateIsRequired(t *testing.T) {
	dir := t.TempDir()
	ca, caKey, caPEM, _ := makeTestCert(t, 1, true, nil, nil, 0)
	_, _, certPEM, keyPEM := makeTestCert(t, 2, false, ca, caKey, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKeyPEM := makeTestCert(t, 3, false, ca, caKey, x509.ExtKeyUsageClientAuth)
	cert, key, caFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	writeFiles(t, map[string][]byte{cert: certPEM, key: keyPEM, caFile: caPEM})
	srv, err := newRPCServer(nil, cert, key, caFile)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := setup(t, running)
	meshv1.RegisterRuntimeServiceServer(srv, b)
	addr := serveGRPC(t, srv)
	client, err := tls.X509KeyPair(clientPEM, clientKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	call := func(version uint16, certs ...tls.Certificate) error {
		conn := dialTest(t, addr, credentials.NewTLS(&tls.Config{
			MinVersion: version, MaxVersion: version, RootCAs: roots, ServerName: "localhost", Certificates: certs,
		}))
		_, err := meshv1.NewRuntimeServiceClient(conn).LookupRoute(t.Context(), &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "u1"})
		return err
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		requireCode(t, call(version, client), codes.OK)
		requireCode(t, call(version), codes.Unavailable)
	}
	requireCode(t, call(tls.VersionTLS11, client), codes.Unavailable)
}

func TestNewRPCServerFiles(t *testing.T) {
	dir := t.TempDir()
	_, _, certPEM, keyPEM := makeTestCert(t, 1, false, nil, nil, x509.ExtKeyUsageServerAuth)
	cert, key, empty := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "empty")
	writeFiles(t, map[string][]byte{cert: certPEM, key: keyPEM, empty: nil})
	for _, files := range [][3]string{{cert, "", ""}, {"", key, ""}, {"", "", cert}, {cert, cert, ""}, {cert, key, empty}, {cert, key, dir}} {
		if _, err := newRPCServer(nil, files[0], files[1], files[2]); err == nil {
			t.Errorf("accepted %v", files)
		}
	}
	for _, files := range [][3]string{{}, {cert, key, ""}, {cert, key, cert}} {
		if _, err := newRPCServer(nil, files[0], files[1], files[2]); err != nil {
			t.Errorf("refused %v: %v", files, err)
		}
	}
}

func parse(env map[string]string, args ...string) (*options, error) {
	return parseOptions(args, func(name string) string { return env[name] }, io.Discard)
}

var liveArgs = []string{
	"--ate-api-addr=dns:///api.example:443", "--tenant-id=team", "--router-base-url=https://router.example",
	"--jwt-issuer=https://idp.example", "--jwt-audience=mesh",
}

func TestParseOptionsSelectsTheBackend(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		live bool
	}{
		"nothing":        {nil, nil, false},
		"fixture":        {nil, []string{"-fixture", "f.json", "-listen", "127.0.0.1:0", "-allow-insecure-local"}, false},
		"fixture bearer": {map[string]string{"MESH_ADAPTER_AUTH_TOKEN": "secret"}, nil, false},
		"live":           {nil, liveArgs, true},
		"live from env": {map[string]string{
			"ATE_API_ADDR": "dns:///api.example:443", "ATENET_ROUTER_URL": "https://router.example",
			"ACTOR_JWT_ISSUER": "https://idp.example", "ACTOR_JWT_AUDIENCE": "mesh",
		}, []string{"--tenant-id=team"}, true},
	} {
		o, err := parse(tc.env, tc.args...)
		if err != nil || o.live != tc.live {
			t.Errorf("%s: live %v, %v", name, o != nil && o.live, err)
		}
	}
	// One live setting must never leave the adapter on the example fixture.
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
	}{
		"one flag":          {nil, []string{"--tenant-id=team"}},
		"one variable":      {map[string]string{"ATE_API_ADDR": "api:443"}, nil},
		"live with fixture": {nil, append(slices.Clone(liveArgs), "-fixture", "f.json")},
		"pool map alone":    {nil, []string{`--pool-map={"dev":{"namespace":"apps","pool":"web"}}`}},
		"pool map, fixture": {nil, []string{"-fixture", "f.json", "--pool-map={}"}},
		"metrics alone":     {nil, []string{"--metrics-listen=127.0.0.1:0"}},
		"removed flag":      {nil, []string{"--ate-api", "https://api.example"}},
	} {
		if _, err := parse(tc.env, tc.args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseLiveOptions(t *testing.T) {
	env := map[string]string{
		"ATE_API_ADDR": "from-env", "ATE_API_CA_FILE": "ate-ca", "ATE_API_SERVER_NAME": "api", "ATE_API_TOKEN_FILE": "token",
		"ACTOR_JWT_JWKS_URL": "https://idp.example/keys", "ACTOR_JWT_CA_FILE": "jwt-ca",
	}
	o, err := parse(env, append(slices.Clone(liveArgs),
		`--zone-map={"dev":"coder"}`, `--template-map={"coder":{"atespace":"dev","name":"base"}}`,
		`--egress-policy-map={"coder":{"rules":[]}}`, `--service-callers={"apps/web":"web"}`,
		"--jwt-allowed-algs=ML-DSA-65, ES256", "--ate-preview-allowed", "--ate-preconditions=false")...)
	if err != nil {
		t.Fatal(err)
	}
	if o.ate.addr != "dns:///api.example:443" || o.ate.caFile != "ate-ca" || o.ate.serverName != "api" || o.ate.tokenFile != "token" || !o.ate.previewAllowed {
		t.Errorf("ATE options %+v", o.ate)
	}
	if o.jwt.JWKSURL != "https://idp.example/keys" || o.jwt.CAFile != "jwt-ca" || !slices.Equal(o.jwt.AllowedAlgs, []string{"ML-DSA-65", "ES256"}) {
		t.Errorf("JWT options %+v", o.jwt)
	}
	b := o.backend
	if b.RouterMode != "header" || !b.OmitPreconditions || b.ZoneMap["dev"] != "coder" || b.TemplateMap["coder"].GetName() != "base" ||
		b.EgressPolicyMap["coder"] == nil || o.services.allowed["apps/web"] != "web" || !slices.Equal(b.HumanAdminZones, []string{humanZone}) ||
		b.ClusterDomain != "cluster.local" || b.ResumeRetryTimeout != 90*time.Second {
		t.Errorf("backend options %+v", b)
	}
	if len(b.PoolMap) != 0 || o.metricsListen != "" || b.WakeDemandTTL != 120*time.Second || b.WakeHandoffGrace != 45*time.Second ||
		b.WakeDemandMetric != "mesh_substrate_wake_demand" {
		t.Errorf("wake demand defaults %+v", b)
	}
	o, err = parse(nil, append(slices.Clone(liveArgs), `--zone-map={"dev":"coder"}`, `--pool-map={"dev":{"namespace":"apps","pool":"web"}}`,
		"--metrics-listen=127.0.0.1:9090", "--wake-demand-ttl=3m", "--wake-handoff-grace=10s", "--wake-demand-metric=factory_worker_pool_demand")...)
	if err != nil {
		t.Fatal(err)
	}
	if b := o.backend; b.PoolMap["dev"] != webPool || o.metricsListen != "127.0.0.1:9090" || b.WakeDemandTTL != 3*time.Minute ||
		b.WakeHandoffGrace != 10*time.Second || b.WakeDemandMetric != "factory_worker_pool_demand" {
		t.Errorf("wake demand options %+v", b)
	}
	if o, err = parse(nil, liveArgs...); err != nil || o.backend.OmitPreconditions || o.jwt.AllowedAlgs != nil {
		t.Errorf("defaults: %+v, %v", o, err)
	}
	for i := range liveArgs {
		if _, err := parse(nil, slices.Delete(slices.Clone(liveArgs), i, i+1)...); err == nil {
			t.Errorf("accepted a live backend without %s", liveArgs[i])
		}
	}
	for _, arg := range []string{
		"--zone-map=[]", `--zone-map={"dev":"coder"} {}`, `--template-map={"coder":{"namespace":"dev"}}`, `--egress-policy-map={"coder":{}}`,
		"--service-callers=", "--jwt-allowed-algs=,", "--ate-api-token-env=UNSET", "--meter-endpoint=meter:443", "--resume-retry-timeout=1",
		"--pool-map=", `--pool-map={} {}`, `--pool-map={"dev":{"namespace":"apps","pool":"web","spare":1}}`,
		"--wake-demand-metric=", "--wake-demand-metric=wake-demand", "--wake-demand-ttl=5", "--wake-demand-ttl=0s", "--wake-demand-ttl=-1s",
		"--wake-handoff-grace=0s", "--wake-handoff-grace=-1s",
	} {
		if _, err := parse(nil, append(slices.Clone(liveArgs), arg)...); err == nil {
			t.Errorf("accepted %s", arg)
		}
	}
}

func TestInboundAuth(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 1}
	for name, tc := range map[string]struct {
		o  options
		ok bool
	}{
		"live without credentials": {options{live: true}, false},
		"live development":         {options{live: true, dev: true}, false},
		"live server TLS only":     {options{live: true, tlsCert: "c", tlsKey: "k"}, false},
		"live mTLS":                {options{live: true, tlsCA: "ca"}, true},
		"live bearer":              {options{live: true, authToken: "t"}, true},
		"fixture":                  {options{fixture: "f"}, true},
		"example fixture":          {options{}, false},
	} {
		if _, err := inboundAuth(addr, &tc.o); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A bearer token still applies when client certificates are also required.
	if auth, err := inboundAuth(addr, &options{live: true, tlsCA: "ca", authToken: "t"}); err != nil || auth == nil {
		t.Fatalf("mTLS dropped the bearer check: %v", err)
	}
}

// blockingRuntime holds each ResolveEndpoint until release closes.
type blockingRuntime struct {
	meshv1.UnimplementedRuntimeServiceServer
	entered chan struct{}
	release chan struct{}
}

func (r blockingRuntime) ResolveEndpoint(ctx context.Context, _ *meshv1.ResolveEndpointRequest) (*meshv1.ResolveEndpointResponse, error) {
	r.entered <- struct{}{}
	select {
	case <-r.release:
		return &meshv1.ResolveEndpointResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestServeDrains(t *testing.T) {
	for name, tc := range map[string]struct {
		drain time.Duration
		want  codes.Code
	}{"finishes calls": {time.Minute, codes.OK}, "is bounded": {20 * time.Millisecond, codes.Unavailable}} {
		t.Run(name, func(t *testing.T) {
			r := blockingRuntime{entered: make(chan struct{}, 1), release: make(chan struct{})}
			srv := grpc.NewServer()
			meshv1.RegisterRuntimeServiceServer(srv, r)
			lis := listenOn(t, "127.0.0.1:0")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			served, called := make(chan error, 1), make(chan error, 1)
			go func() { served <- serve(ctx, srv, lis, tc.drain) }()
			client := meshv1.NewRuntimeServiceClient(dialTest(t, lis.Addr().String(), insecure.NewCredentials()))
			go func() {
				_, err := client.ResolveEndpoint(t.Context(), &meshv1.ResolveEndpointRequest{})
				called <- err
			}()
			<-r.entered
			cancel()
			if tc.want == codes.OK {
				select {
				case err := <-served:
					t.Fatalf("stopped with a call in progress: %v", err)
				case <-time.After(20 * time.Millisecond):
				}
				close(r.release)
			}
			requireCode(t, <-called, tc.want)
			if err := <-served; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// startAdapter runs the adapter as main does, and returns its address from the
// READY line.
func startAdapter(t *testing.T, o *options, stdin io.Reader) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	out, in := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(ctx, o, stdin, in)
		in.CloseWithError(err)
		done <- err
	}()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("no READY line: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	addr, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "READY ")
	if !ok {
		t.Fatalf("unexpected first line %q", line)
	}
	return addr
}

func TestRunFixture(t *testing.T) {
	o, err := parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := meshv1.NewRuntimeServiceClient(dialTest(t, startAdapter(t, o, nil), insecure.NewCredentials()))
	res, err := client.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: "valid"})
	if err != nil || res.GetPrincipal().GetActorId() != "a1" {
		t.Fatalf("got %v, %v", res, err)
	}
}

type recordingMeter struct {
	meshv1.UnimplementedMeterServiceServer
	auth chan []string
}

func (m recordingMeter) EmitUsage(ctx context.Context, _ *meshv1.EmitUsageRequest) (*meshv1.EmitUsageResponse, error) {
	m.auth <- metadata.ValueFromIncomingContext(ctx, "authorization")
	return &meshv1.EmitUsageResponse{}, nil
}

// TestRunLive joins the real parts: flags, mTLS on both sides, the ATE client,
// an ML-DSA-65 actor JWT and the compute meter.
func TestRunLive(t *testing.T) {
	dir := t.TempDir()
	ca, caKey, caPEM, _ := makeTestCert(t, 1, true, nil, nil, 0)
	_, _, serverPEM, serverKeyPEM := makeTestCert(t, 2, false, ca, caKey, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKeyPEM := makeTestCert(t, 3, false, ca, caKey, x509.ExtKeyUsageClientAuth)
	path := func(name string) string { return filepath.Join(dir, name) }

	s := newTestSigner(t, "ML-DSA-65", "pq")
	idp := newTestIssuer(t, httptest.NewTLSServer, s)
	writeFiles(t, map[string][]byte{
		path("ca"): caPEM, path("server"): serverPEM, path("server-key"): serverKeyPEM,
		// A pod certificate volume holds the key and the chain in one file.
		path("client"): append(slices.Clone(clientKeyPEM), clientPEM...),
		path("idp-ca"): pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}),
	})

	ate, err := newRPCServer(nil, path("server"), path("server-key"), path("ca"))
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeControl(suspended)
	ateapi.RegisterControlServer(ate, f)
	meterServer, err := newRPCServer(nil, path("server"), path("server-key"), "")
	if err != nil {
		t.Fatal(err)
	}
	meter := recordingMeter{auth: make(chan []string, 1)}
	meshv1.RegisterMeterServiceServer(meterServer, meter)

	o, err := parse(map[string]string{"MESH_METER_AUTH_TOKEN": "meter-secret"},
		"--ate-api-addr="+serveGRPC(t, ate), "--ate-api-ca-file="+path("ca"), "--ate-api-server-name=localhost",
		"--ate-api-tls-cert="+path("client"), "--ate-api-tls-key="+path("client"),
		"--tenant-id=team", `--zone-map={"dev":"coder"}`, "--router-base-url=https://router.example",
		"--jwt-issuer="+idp.URL, "--jwt-audience="+testAudience, "--jwt-ca-file="+path("idp-ca"), "--jwt-allowed-algs=ML-DSA-65",
		"--tls-cert="+path("server"), "--tls-key="+path("server-key"), "--tls-ca="+path("ca"),
		"--meter-endpoint="+serveGRPC(t, meterServer), "--meter-tls-ca="+path("ca"), "--meter-tls-server-name=localhost")
	if err != nil {
		t.Fatal(err)
	}
	sample := `{"actor_uid":"u1","activation_id":"v7","session_id":"s","subjects":[{"kind":"tenant","id":"team"}]}`
	addr := startAdapter(t, o, strings.NewReader(sample))

	cert, err := tls.X509KeyPair(clientPEM, clientKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	client := meshv1.NewRuntimeServiceClient(dialTest(t, addr, credentials.NewTLS(&tls.Config{
		RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{cert},
	})))
	res, err := client.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: s.sign(t, testClaims(idp.URL, time.Now()))})
	want := &meshv1.RuntimeBinding{ActorUid: "u1", ActivationId: "v7", RuntimeRef: "dev/worker"}
	if err != nil || res.GetPrincipal().GetZone() != "coder" || !proto.Equal(res.GetPrincipal().GetRuntimeBinding(), want) {
		t.Fatalf("verify: %v, %v", res, err)
	}
	woken, err := client.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	if err != nil || woken.GetRuntimeBinding().GetActivationId() != "v8" {
		t.Fatalf("wake: %v, %v", woken, err)
	}
	select {
	case auth := <-meter.auth:
		if !slices.Equal(auth, []string{"Bearer meter-secret"}) {
			t.Fatalf("meter credential %q", auth)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no compute sample reached the meter")
	}
}

// metricsOptions is a live adapter whose ATE is never called.
func metricsOptions(t *testing.T, metricsListen string) *options {
	t.Helper()
	idp := newTestIssuer(t, httptest.NewTLSServer, newTestSigner(t, "ES256", "k"))
	ca := filepath.Join(t.TempDir(), "ca")
	writeFiles(t, map[string][]byte{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw})})
	o, err := parse(map[string]string{"MESH_ADAPTER_AUTH_TOKEN": "secret"},
		"--ate-api-addr=127.0.0.1:1", "--ate-api-ca-file="+ca, "--ate-preview-allowed", "--ate-api-token-file="+ca,
		"--tenant-id=team", `--zone-map={"dev":"coder"}`, "--router-base-url=https://router.example",
		"--jwt-issuer="+idp.URL, "--jwt-audience="+testAudience, "--jwt-ca-file="+ca,
		`--pool-map={"dev":{"namespace":"apps","pool":"web"}}`, "--wake-demand-metric=custom_demand", "--metrics-listen="+metricsListen)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestRunServesMetrics(t *testing.T) {
	free := listenOn(t, "127.0.0.1:0")
	addr := free.Addr().String()
	free.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	t.Run("running", func(t *testing.T) {
		// The listener is open before the READY line.
		startAdapter(t, metricsOptions(t, addr), nil)
		for path, want := range map[string]string{
			"/healthz": "ok\n", "/metrics": `custom_demand{pool_namespace="apps",pool="web",source="pending"} 0`,
		} {
			res, err := client.Get("http://" + addr + path)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
				t.Errorf("%s: %s %q, %v", path, res.Status, body, err)
			}
		}
	})
	// The subtest cleanup stopped the adapter without an error.
	if _, err := net.Dial("tcp", addr); err == nil {
		t.Fatal("the metrics listener outlived the adapter")
	}
}

func TestRunReportsAMetricsListenError(t *testing.T) {
	taken := listenOn(t, "127.0.0.1:0")
	defer taken.Close()
	err := run(t.Context(), metricsOptions(t, taken.Addr().String()), nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--metrics-listen") {
		t.Fatalf("a metrics address in use: %v", err)
	}
}

func TestServeHTTP(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	})
	lis := listenOn(t, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served, called := make(chan error, 1), make(chan error, 1)
	go func() { served <- serveHTTP(ctx, lis, handler) }()
	go func() {
		res, err := http.Get("http://" + lis.Addr().String())
		if err == nil {
			res.Body.Close()
		}
		called <- err
	}()
	<-entered
	cancel()
	select {
	case err := <-served:
		t.Fatalf("stopped with a request in progress: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	if err := <-called; err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	// A listener that fails ends the server with its error.
	closed := listenOn(t, "127.0.0.1:0")
	closed.Close()
	if err := serveHTTP(t.Context(), closed, handler); err == nil {
		t.Fatal("ignored a failed listener")
	}
}

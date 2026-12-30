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
	"encoding/json"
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
		"--wake-demand-metric=", "--wake-demand-metric=wake-demand", "--wake-demand-metric=mesh_substrate_compute_samples_total", "--wake-demand-ttl=5", "--wake-demand-ttl=0s", "--wake-demand-ttl=-1s",
		"--wake-handoff-grace=0s", "--wake-handoff-grace=-1s",
	} {
		if _, err := parse(nil, append(slices.Clone(liveArgs), arg)...); err == nil {
			t.Errorf("accepted %s", arg)
		}
	}
}

func TestParseMeterOptions(t *testing.T) {
	env := map[string]string{"MESH_METER_AUTH_TOKEN": "env"}
	live := func(args ...string) []string {
		return append(append(slices.Clone(liveArgs), "--meter-endpoint=meter:443"), args...)
	}
	o, err := parse(env, live("--meter-tls-cert=c", "--meter-tls-key=k", "--meter-tls-ca=ca", "--meter-tls-server-name=meter")...)
	if want := (meterOptions{endpoint: "meter:443", caFile: "ca", serverName: "meter", certFile: "c", keyFile: "k", token: "env"}); err != nil || o.meter != want {
		t.Fatalf("got %+v, %v", o, err)
	}
	// The file replaces the variable, whatever that holds.
	for _, value := range []string{"", "env", "two tokens"} {
		o, err := parse(map[string]string{"MESH_METER_AUTH_TOKEN": value}, live("--meter-auth-token-file=token")...)
		if err != nil || o.meter.tokenFile != "token" || o.meter.token != "" {
			t.Fatalf("variable %q: %+v, %v", value, o, err)
		}
	}
	for _, arg := range []string{"--meter-tls-cert=c", "--meter-tls-key=k"} {
		if _, err := parse(env, live(arg)...); err == nil {
			t.Errorf("accepted %s alone", arg)
		}
	}
}

func TestParseIngestOptions(t *testing.T) {
	env := map[string]string{"MESH_METER_AUTH_TOKEN": "meter"}
	envToken := map[string]string{"MESH_METER_AUTH_TOKEN": "meter", "MESH_COLLECTOR_AUTH_TOKEN": "collector"}
	const listen, meter, token = "--compute-ingest-listen=0.0.0.0:8443", "--meter-endpoint=meter:443", "--collector-auth-token=t"
	tlsArgs := []string{"--compute-ingest-tls-cert=c", "--compute-ingest-tls-key=k"}
	callers := []string{"--collector-callers=mon/collector, mon/other", "--collector-token-audience=mesh"}
	join := func(lists ...[]string) []string { return slices.Concat(append([][]string{liveArgs}, lists...)...) }
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		ok   bool
	}{
		"TokenReview":           {env, join(tlsArgs, callers, []string{listen, meter}), true},
		"static token":          {env, join(tlsArgs, []string{listen, meter, token}), true},
		"token from env":        {envToken, join(tlsArgs, []string{listen, meter}), true},
		"client certificates":   {env, join(tlsArgs, []string{listen, meter, "--compute-ingest-tls-ca=ca"}), true},
		"local":                 {env, join([]string{listen, meter, "--allow-insecure-local"}), true},
		"env token alone":       {envToken, liveArgs, true},
		"no meter":              {env, join(tlsArgs, []string{listen, token}), false},
		"no live backend":       {env, slices.Concat(tlsArgs, []string{listen, token}), false},
		"fixture":               {env, slices.Concat(tlsArgs, []string{"--fixture=f", listen, token}), false},
		"no TLS":                {env, join([]string{listen, meter, token}), false},
		"no authentication":     {env, join(tlsArgs, []string{listen, meter}), false},
		"half of TLS":           {env, join(tlsArgs[:1], []string{listen, meter, token}), false},
		"CA without TLS":        {env, join([]string{listen, meter, "--compute-ingest-tls-ca=ca", "--allow-insecure-local"}), false},
		"callers, no audience":  {env, join(tlsArgs, callers[:1], []string{listen, meter}), false},
		"audience, no callers":  {env, join(tlsArgs, callers[1:], []string{listen, meter}), false},
		"caller, no namespace":  {env, join(tlsArgs, callers[1:], []string{listen, meter, "--collector-callers=collector"}), false},
		"invalid token":         {env, join(tlsArgs, []string{listen, meter, "--collector-auth-token=a b"}), false},
		"no listener":           {env, join([]string{meter, token}), false},
		"flag of the collector": {env, join([]string{"--ingest-url=https://ingest"}), false},
		"unknown mode":          {env, join([]string{"--mode=other"}), false},
		"adapter mode":          {env, join([]string{"--mode=adapter"}), true},
	} {
		if _, err := parse(tc.env, tc.args...); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	o, err := parse(envToken, join(tlsArgs, callers, []string{listen, meter})...)
	if err != nil || len(o.ingest.callers) != 2 || o.ingest.audience != "mesh" || o.ingest.token != "collector" {
		t.Fatalf("got %+v, %v", o, err)
	}
	if o, err = parse(nil, "--mode=adapter"); err != nil || o.live {
		t.Fatalf("the default mode selected a live backend: %v", err)
	}
}

func TestParseCollectorOptions(t *testing.T) {
	// The variables of a live adapter must not matter.
	env := map[string]string{"NODE_NAME": "n1", "ATE_API_ADDR": "api:443"}
	envToken := map[string]string{"NODE_NAME": "n1", "MESH_COLLECTOR_AUTH_TOKEN": "t"}
	const mode, link, file = "--mode=cgroup-collector", "--ingest-url=https://ingest:8443", "--ingest-token-file=token"
	o, err := parse(env, mode, link, file)
	want := collectorOptions{
		cgroupRoot: "/sys/fs/cgroup", nodeName: "n1", interval: 15 * time.Second,
		ingestURL: "https://ingest:8443/v1/compute-samples", tokenFile: "token",
	}
	if err != nil || o.live || o.collector != want {
		t.Fatalf("got %+v, %v", o, err)
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		args []string
		ok   bool
	}{
		"token from env":        {envToken, []string{link}, true},
		"static token":          {env, []string{link, "--ingest-auth-token=t"}, true},
		"client certificate":    {env, []string{link, "--ingest-tls-cert=c", "--ingest-tls-key=k"}, true},
		"local":                 {env, []string{"--ingest-url=http://127.0.0.1:1", "--allow-insecure-local"}, true},
		"own path":              {env, []string{link + "/base/v1/compute-samples", file}, true},
		"node flag":             {nil, []string{link, file, "--node-name=n2"}, true},
		"no node":               {nil, []string{link, file}, false},
		"invalid node":          {nil, []string{link, file, "--node-name=a/b"}, false},
		"no URL":                {env, []string{file}, false},
		"plaintext":             {env, []string{"--ingest-url=http://127.0.0.1:1", file}, false},
		"remote plaintext":      {env, []string{"--ingest-url=http://ingest:1", file, "--allow-insecure-local"}, false},
		"URL with a password":   {env, []string{"--ingest-url=https://u:p@ingest", file}, false},
		"other scheme":          {env, []string{"--ingest-url=unix://ingest", file, "--allow-insecure-local"}, false},
		"no token":              {env, []string{link}, false},
		"two tokens":            {env, []string{link, file, "--ingest-auth-token=t"}, false},
		"invalid token":         {env, []string{link, "--ingest-auth-token=a b"}, false},
		"half of a certificate": {env, []string{link, file, "--ingest-tls-cert=c"}, false},
		"zero interval":         {env, []string{link, file, "--collect-interval=0s"}, false},
		"negative interval":     {env, []string{link, file, "--collect-interval=-1s"}, false},
		"no root":               {env, []string{link, file, "--cgroup-root="}, false},
		"flag of the adapter":   {env, []string{link, file, "--tenant-id=team"}, false},
	} {
		if _, err := parse(tc.env, append([]string{mode}, tc.args...)...); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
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

// freeAddrs returns two loopback addresses for listeners that flags must name.
// Both are open at the same time, so they always differ.
func freeAddrs(t *testing.T) (string, string) {
	t.Helper()
	a, b := listenOn(t, "127.0.0.1:0"), listenOn(t, "127.0.0.1:0")
	defer a.Close()
	defer b.Close()
	return a.Addr().String(), b.Addr().String()
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
	}
}

// TestCollectorToMeter joins the real parts: the cgroup walk, the push with a
// projected token, TokenReview, the ATE lookup and MeterService.EmitUsage.
func TestCollectorToMeter(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	ca, caKey, caPEM, _ := makeTestCert(t, 1, true, nil, nil, 0)
	_, _, serverPEM, serverKeyPEM := makeTestCert(t, 2, false, ca, caKey, x509.ExtKeyUsageServerAuth)
	idp := newTestIssuer(t, httptest.NewTLSServer, newTestSigner(t, "ES256", "k"))
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var review struct {
			Spec struct{ Audiences []string }
		}
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil || !slices.Equal(review.Spec.Audiences, []string{"mesh-ingest"}) {
			t.Errorf("review %+v, %v", review, err)
		}
		io.WriteString(w, `{"status":{"authenticated":true,"audiences":["mesh-ingest"],"user":{"username":"system:serviceaccount:mon:collector",
			"extra":{"authentication.kubernetes.io/pod-name":["collector-1"],"authentication.kubernetes.io/node-name":["n1"]}}}}`)
	}))
	defer kube.Close()
	encode := func(cert *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	writeFiles(t, map[string][]byte{
		path("ca"): caPEM, path("crt"): serverPEM, path("key"): serverKeyPEM, path("idp-ca"): encode(idp.Certificate()),
		path("kube-ca"): encode(kube.Certificate()), path("kube-token"): []byte("kube"), path("ate-token"): []byte("ate"),
		path("meter-token"): []byte("meter"), path("collector-token"): []byte(serviceToken(time.Now().Add(time.Hour))),
	})

	ate, err := newRPCServer(nil, path("crt"), path("key"), "")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeControl(running)
	f.actors["worker"].Status.WorkerAssignment = &ateapi.WorkerAssignment{WorkerPool: "kvm", NodeName: "n1", WorkerPodUid: podA, ActorActivationUid: "act-1"}
	ateapi.RegisterControlServer(ate, f)
	wantToken, err := callerAuth(nil, "meter", true, false)
	if err != nil {
		t.Fatal(err)
	}
	meterServer, err := newRPCServer(wantToken, path("crt"), path("key"), "")
	if err != nil {
		t.Fatal(err)
	}
	meter := &usageMeter{}
	meshv1.RegisterMeterServiceServer(meterServer, meter)

	ingestAddr, metricsAddr := freeAddrs(t)
	o, err := parse(map[string]string{"MESH_ADAPTER_AUTH_TOKEN": "secret"},
		"--ate-api-addr="+serveGRPC(t, ate), "--ate-api-ca-file="+path("ca"), "--ate-api-token-file="+path("ate-token"),
		"--tenant-id=team", `--zone-map={"dev":"coder"}`, "--router-base-url=https://router.example",
		"--jwt-issuer="+idp.URL, "--jwt-audience="+testAudience, "--jwt-ca-file="+path("idp-ca"),
		"--meter-endpoint="+serveGRPC(t, meterServer), "--meter-tls-ca="+path("ca"), "--meter-auth-token-file="+path("meter-token"),
		"--metrics-listen="+metricsAddr, "--compute-ingest-listen="+ingestAddr,
		"--compute-ingest-tls-cert="+path("crt"), "--compute-ingest-tls-key="+path("key"),
		"--collector-callers=mon/collector", "--collector-token-audience=mesh-ingest",
		"--kube-tokenreview-url="+kube.URL, "--kube-ca="+path("kube-ca"), "--kube-bearer-file="+path("kube-token"))
	if err != nil {
		t.Fatal(err)
	}
	startAdapter(t, o, strings.NewReader(""))

	cgroups := newFakeCgroups(t)
	leaf := cgroups.write(podA, "u1", leafFiles{usageUsec: 5_000_000, current: 64 * mib, peak: "67108865"})
	collect := func(node string) {
		o, err := parse(nil, "--mode=cgroup-collector", "--cgroup-root="+cgroups.root, "--collect-interval=20ms", "--node-name="+node,
			"--ingest-url=https://"+ingestAddr, "--ingest-tls-ca="+path("ca"), "--ingest-token-file="+path("collector-token"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- run(ctx, o, nil, io.Discard) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("collector: %v", err)
			}
		})
	}
	collect("n1")
	last := &meshv1.UsageEvent{}
	next := func() *meshv1.UsageEvent {
		if events := meter.take(); len(events) > 0 {
			last = events[len(events)-1]
		}
		return last
	}
	eventually(t, "the memory of the first activation", func() bool { return next().GetInfra().GetMemoryMibSec() >= 4 })
	u := last.GetInfra()
	if last.ActorUid != "u1" || last.ActivationId != "act-1" || last.SessionId != "" || u.CpuMs != 5000 || u.PoolClass != "kvm" || u.GetMemoryPeakMib() != 65 {
		t.Fatalf("event %v", last)
	}

	// The actor resumes in the same pod, with a new leaf.
	f.mu.Lock()
	f.actors["worker"].Metadata.Version++
	f.actors["worker"].Status.WorkerAssignment.ActorActivationUid = "act-2"
	f.mu.Unlock()
	cgroups.remove(leaf)
	cgroups.write(podA, "u1", leafFiles{usageUsec: 1_000_000, current: mib})
	eventually(t, "the second activation", func() bool { return next().ActivationId == "act-2" })
	if u := last.GetInfra(); u.CpuMs != 1000 || u.MemoryPeakMib != nil {
		t.Fatalf("event %v", last)
	}

	// The token of node n1 cannot report another node.
	metric := func(line string) bool {
		res, err := http.Get("http://" + metricsAddr + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		return err == nil && strings.Contains(string(body), line)
	}
	if !metric(`mesh_substrate_compute_samples_total{result="rejected"} 0`) {
		t.Fatal("a valid sample was rejected")
	}
	collect("n2")
	eventually(t, "rejected samples", func() bool { return !metric(`mesh_substrate_compute_samples_total{result="rejected"} 0`) })
}

func TestStartComputeIngestFailsClosed(t *testing.T) {
	b, _ := setup(t, running)
	dir := t.TempDir()
	for name, o := range map[string]*options{
		"no authentication":  {ingest: ingestOptions{listen: "127.0.0.1:0"}},
		"wildcard":           {dev: true, ingest: ingestOptions{listen: "0.0.0.0:0", token: "t"}},
		"missing TLS files":  {ingest: ingestOptions{listen: "127.0.0.1:0", token: "t", tlsCert: dir, tlsKey: dir}},
		"no TokenReview URL": {dev: true, ingest: ingestOptions{listen: "127.0.0.1:0", callers: map[string]string{"a/b": ""}, audience: "a"}},
		"invalid address":    {dev: true, ingest: ingestOptions{listen: "127.0.0.1:-1"}},
	} {
		if _, stop, err := startComputeIngest(t.Context(), o, b); err == nil {
			stop()
			t.Errorf("%s: accepted", name)
		}
	}
	ingest, stop, err := startComputeIngest(t.Context(), &options{dev: true, ingest: ingestOptions{listen: "127.0.0.1:0"}}, b)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	if _, err := net.Dial("tcp", ingest.addr.String()); err == nil {
		t.Fatal("the listener outlived stop")
	}
}

// The ingest accepts only a collector with a certificate, and follows a rotation
// of its files.
func TestComputeIngestClientCertificates(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	ca, caKey, caPEM, _ := makeTestCert(t, 1, true, nil, nil, 0)
	_, _, clientPEM, clientKeyPEM := makeTestCert(t, 2, false, ca, caKey, x509.ExtKeyUsageClientAuth)
	rotate := func(serial int64) {
		_, _, certPEM, keyPEM := makeTestCert(t, serial, false, ca, caKey, x509.ExtKeyUsageServerAuth)
		writeFiles(t, map[string][]byte{path("crt"): certPEM, path("key"): keyPEM})
	}
	rotate(10)
	writeFiles(t, map[string][]byte{path("ca"): caPEM, path("c.crt"): clientPEM, path("c.key"): clientKeyPEM})
	x := newIngestTest(t)
	b, _ := setup(t, running)
	b.meter = x.meter
	ingest, stop, err := startComputeIngest(t.Context(), &options{ingest: ingestOptions{
		listen: "127.0.0.1:0", tlsCert: path("crt"), tlsKey: path("key"), tlsCA: path("ca"),
	}}, b)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	push := func(o collectorOptions) error {
		o.ingestURL, o.tlsCA = "https://"+ingest.addr.String()+computeSamplesPath, path("ca")
		c, err := newCgroupCollector(o)
		if err != nil {
			t.Fatal(err)
		}
		defer c.client.CloseIdleConnections()
		_, err = c.push(t.Context(), []RawComputeSample{{}})
		return err
	}
	if err := push(collectorOptions{tlsCert: path("c.crt"), tlsKey: path("c.key")}); err != nil {
		t.Fatal(err)
	}
	if err := push(collectorOptions{token: "t"}); err == nil {
		t.Fatal("accepted a collector without a certificate")
	}
	rotate(20)
	conn, err := tls.Dial("tcp", ingest.addr.String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != 20 {
		t.Fatalf("got server certificate %d after the rotation", got)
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

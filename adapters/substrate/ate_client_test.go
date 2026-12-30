package main

import (
	"context"
	"crypto/x509"
	"maps"
	"path/filepath"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func TestDialATEOptions(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	writeFiles(t, map[string][]byte{empty: nil})
	for name, opts := range map[string]ateClientOptions{
		"no address":        {},
		"cert without key":  {addr: "api:443", certFile: empty},
		"key without cert":  {addr: "api:443", keyFile: empty},
		"two tokens":        {addr: "api:443", tokenFile: empty, token: "t"},
		"empty CA":          {addr: "api:443", caFile: empty},
		"missing CA":        {addr: "api:443", caFile: filepath.Join(dir, "missing")},
		"empty certificate": {addr: "api:443", certFile: empty, keyFile: empty},
	} {
		if _, err := dialATE(opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestATECredentials(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	get := func(opts ateClientOptions) (map[string]string, error) {
		return ateCredentials{opts}.GetRequestMetadata(t.Context())
	}
	want := func(opts ateClientOptions, want map[string]string) {
		t.Helper()
		if got, err := get(opts); err != nil || !maps.Equal(got, want) {
			t.Fatalf("got %v, %v; want %v", got, err, want)
		}
	}
	want(ateClientOptions{}, nil)
	want(ateClientOptions{token: "static", previewAllowed: true}, map[string]string{"authorization": "Bearer static", "ate-preview-allowed": "true"})
	for _, value := range []string{"first", "second"} {
		writeFiles(t, map[string][]byte{token: []byte(value + "\n")})
		want(ateClientOptions{tokenFile: token}, map[string]string{"authorization": "Bearer " + value})
	}
	for _, value := range []string{"", "\n", "two tokens"} {
		writeFiles(t, map[string][]byte{token: []byte(value)})
		if got, err := get(ateClientOptions{tokenFile: token}); err == nil {
			t.Errorf("accepted token file %q: %v", value, got)
		}
	}
	if !(ateCredentials{}).RequireTransportSecurity() {
		t.Fatal("the token could leave over plaintext")
	}
}

// peerControl reports the credentials that each call arrives with.
type peerControl struct {
	ateapi.UnimplementedControlServer
	serials chan int64
	headers chan metadata.MD
}

func (c peerControl) GetActor(ctx context.Context, _ *ateapi.GetActorRequest) (*ateapi.Actor, error) {
	p, _ := peer.FromContext(ctx)
	md, _ := metadata.FromIncomingContext(ctx)
	c.serials <- p.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0].SerialNumber.Int64()
	c.headers <- md
	return &ateapi.Actor{}, nil
}

// A rotation of the CA bundle and client certificate applies to the next
// connection, without a restart of the adapter.
func TestDialATEReloadsTLSFiles(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	issue := func(serial int64) (serverCert, serverKey, clientCert, clientKey, ca []byte) {
		parent, key, caPEM, _ := makeTestCert(t, serial, true, nil, nil, 0)
		_, _, serverCert, serverKey = makeTestCert(t, serial+1, false, parent, key, x509.ExtKeyUsageServerAuth)
		_, _, clientCert, clientKey = makeTestCert(t, serial+2, false, parent, key, x509.ExtKeyUsageClientAuth)
		return serverCert, serverKey, clientCert, clientKey, caPEM
	}
	write := func(serial int64) {
		sc, sk, cc, ck, ca := issue(serial)
		writeFiles(t, map[string][]byte{path("s.crt"): sc, path("s.key"): sk, path("c.crt"): cc, path("c.key"): ck, path("ca"): ca})
	}
	write(10)
	control := peerControl{serials: make(chan int64, 1), headers: make(chan metadata.MD, 1)}
	serve := func(addr string) (string, func()) {
		srv, err := newRPCServer(nil, path("s.crt"), path("s.key"), path("ca"))
		if err != nil {
			t.Fatal(err)
		}
		ateapi.RegisterControlServer(srv, control)
		lis := listenOn(t, addr)
		go srv.Serve(lis)
		t.Cleanup(srv.Stop)
		return lis.Addr().String(), srv.Stop
	}
	addr, stop := serve("127.0.0.1:0")
	conn, err := dialATE(ateClientOptions{
		addr: addr, serverName: "localhost", caFile: path("ca"), certFile: path("c.crt"), keyFile: path("c.key"),
		token: "secret", previewAllowed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	call := func(wantSerial int64) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err := ateapi.NewControlClient(conn).GetActor(ctx, &ateapi.GetActorRequest{})
		requireCode(t, err, codes.OK)
		if got := <-control.serials; got != wantSerial {
			t.Fatalf("client certificate %d, want %d", got, wantSerial)
		}
		md := <-control.headers
		if a, p := md.Get("authorization"), md.Get("ate-preview-allowed"); len(a) != 1 || a[0] != "Bearer secret" || len(p) != 1 || p[0] != "true" {
			t.Fatalf("metadata %v", md)
		}
	}
	call(12)
	stop()
	write(20)
	serve(addr)
	// Skip the reconnect backoff of a refused dial during the restart.
	for conn.GetState() == connectivity.Ready {
		conn.WaitForStateChange(t.Context(), connectivity.Ready)
	}
	conn.ResetConnectBackoff()
	call(22)

	// A certificate without its key keeps the previous files.
	files := &clientTLSFiles{opts: ateClientOptions{certFile: path("c.crt"), keyFile: path("c.key")}}
	before, err := files.load()
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, map[string][]byte{path("c.key"): nil})
	if files.current() != before {
		t.Fatal("a partial rotation replaced the valid files")
	}
}

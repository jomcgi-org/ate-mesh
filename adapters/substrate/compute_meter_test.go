package main

import (
	"context"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type loopbackMeter struct {
	meshv1.UnimplementedMeterServiceServer
	batches chan *meshv1.EmitUsageRequest
}

func (m *loopbackMeter) EmitUsage(_ context.Context, req *meshv1.EmitUsageRequest) (*meshv1.EmitUsageResponse, error) {
	m.batches <- req
	return &meshv1.EmitUsageResponse{}, nil
}

func TestEmitComputeSamples(t *testing.T) {
	srv := grpc.NewServer()
	m := &loopbackMeter{batches: make(chan *meshv1.EmitUsageRequest, 2)}
	meshv1.RegisterMeterServiceServer(srv, m)
	conn := dialTest(t, serveGRPC(t, srv), insecure.NewCredentials())
	b := &computeMeter{tenant: "team", client: meshv1.NewMeterServiceClient(conn)}
	s := ComputeSample{ActorUID: "a", ActivationID: "run", SessionID: "s", TraceID: "tr", Subjects: []*meshv1.Subject{{Kind: "tenant", Id: "team"}, {Kind: "user", Id: "opaque"}}, WallSec: 1, CPUMs: 2, MemoryMiBSec: 3, SnapshotMiB: 4, EgressBytes: 5, PoolClass: "small"}
	next := s
	next.CPUMs++
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, batch := range [][]ComputeSample{{s, next}, {next, s}} {
		if err := b.EmitComputeSamples(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	first, second := (<-m.batches).UsageEvents, (<-m.batches).UsageEvents
	if len(first) != 2 || len(second) != 2 || first[0].UsageEventId == "" || first[0].UsageEventId == first[1].UsageEventId || first[0].UsageEventId != second[1].UsageEventId || first[1].UsageEventId != second[0].UsageEventId {
		t.Fatal(first, second)
	}
	e := first[0]
	u := e.GetInfra()
	if e.ActorUid != "a" || e.ActivationId != "run" || e.SessionId != "s" || e.TraceId != "tr" || len(e.Subjects) != 2 || e.Subjects[1].Id != "opaque" || u == nil || u.WallSec != 1 || u.CpuMs != 2 || u.MemoryMibSec != 3 || u.SnapshotMib != 4 || u.EgressBytes != 5 || u.PoolClass != "small" {
		t.Fatal(e)
	}
	input := strings.NewReader(`{"actor_uid":"a","activation_id":"run","session_id":"s","trace_id":"tr",
		"subjects":[{"kind":"tenant","id":"team"},{"kind":"user","id":"opaque"}],
		"wall_sec":1,"cpu_ms":2,"memory_mib_sec":3,"snapshot_mib":4,"egress_bytes":5,"pool_class":"small"}`)
	if err := b.streamComputeSamples(ctx, input); err != nil {
		t.Fatal(err)
	}
	if got := (<-m.batches).UsageEvents[0].UsageEventId; got != e.UsageEventId {
		t.Fatalf("stream replay changed sample ID to %q", got)
	}
	if err := b.streamComputeSamples(ctx, strings.NewReader("{")); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	s.Subjects[0].Id = "foreign"
	if err := b.EmitComputeSamples(ctx, []ComputeSample{s}); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
}

// flakyMeter loses the first acknowledgement.
type flakyMeter struct {
	loopbackMeter
	lost bool
}

func (m *flakyMeter) EmitUsage(ctx context.Context, req *meshv1.EmitUsageRequest) (*meshv1.EmitUsageResponse, error) {
	res, err := m.loopbackMeter.EmitUsage(ctx, req)
	if !m.lost {
		m.lost = true
		return nil, status.Error(codes.Unavailable, "lost")
	}
	return res, err
}

func TestStreamRetriesTheSameSample(t *testing.T) {
	srv := grpc.NewServer()
	m := &flakyMeter{loopbackMeter: loopbackMeter{batches: make(chan *meshv1.EmitUsageRequest, 2)}}
	meshv1.RegisterMeterServiceServer(srv, m)
	conn := dialTest(t, serveGRPC(t, srv), insecure.NewCredentials())
	b := &computeMeter{tenant: "team", client: meshv1.NewMeterServiceClient(conn)}
	input := strings.NewReader(`{"actor_uid":"a","activation_id":"run","session_id":"s","subjects":[{"kind":"tenant","id":"team"}]}`)
	if err := b.streamComputeSamples(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	if first, second := (<-m.batches).UsageEvents[0], (<-m.batches).UsageEvents[0]; first.UsageEventId != second.UsageEventId {
		t.Fatalf("the retry changed the event ID: %q, %q", first.UsageEventId, second.UsageEventId)
	}
}

func TestComputeSampleOptionalFields(t *testing.T) {
	srv := grpc.NewServer()
	m := &loopbackMeter{batches: make(chan *meshv1.EmitUsageRequest, 1)}
	meshv1.RegisterMeterServiceServer(srv, m)
	b := &computeMeter{tenant: "team", client: meshv1.NewMeterServiceClient(dialTest(t, serveGRPC(t, srv), insecure.NewCredentials()))}
	// A host knows no session. Zero is a measurement, and an absent peak is not.
	input := `{"actor_uid":"a","activation_id":"run","subjects":[{"kind":"tenant","id":"team"}]`
	ids := map[string]bool{}
	for _, tc := range []struct {
		field string
		want  *uint64
	}{{"}", nil}, {`,"memory_peak_mib":null}`, nil}, {`,"memory_peak_mib":0}`, new(uint64(0))}, {`,"memory_peak_mib":9}`, new(uint64(9))}} {
		if err := b.streamComputeSamples(t.Context(), strings.NewReader(input+tc.field)); err != nil {
			t.Fatal(err)
		}
		e := (<-m.batches).UsageEvents[0]
		got := e.GetInfra().MemoryPeakMib
		if e.SessionId != "" || (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: got %v", tc.field, e)
		}
		ids[e.UsageEventId] = true
	}
	if len(ids) != 3 {
		t.Errorf("an absent, a zero and a positive peak gave %d event IDs", len(ids))
	}
	subjects := []*meshv1.Subject{{Kind: "tenant", Id: "team"}}
	for name, s := range map[string]ComputeSample{
		"no actor":      {ActivationID: "run", Subjects: subjects},
		"no activation": {ActorUID: "a", Subjects: subjects},
		"no subjects":   {ActorUID: "a", ActivationID: "run"},
	} {
		if err := b.EmitComputeSamples(t.Context(), []ComputeSample{s}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDialMeterReadsTheTokenFileOnEachCall(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	ca, caKey, caPEM, _ := makeTestCert(t, 1, true, nil, nil, 0)
	_, _, serverPEM, serverKeyPEM := makeTestCert(t, 2, false, ca, caKey, x509.ExtKeyUsageServerAuth)
	_, _, clientPEM, clientKeyPEM := makeTestCert(t, 3, false, ca, caKey, x509.ExtKeyUsageClientAuth)
	writeFiles(t, map[string][]byte{
		path("ca"): caPEM, path("s.crt"): serverPEM, path("s.key"): serverKeyPEM, path("c.crt"): clientPEM, path("c.key"): clientKeyPEM,
	})
	srv, err := newRPCServer(nil, path("s.crt"), path("s.key"), path("ca"))
	if err != nil {
		t.Fatal(err)
	}
	meter := recordingMeter{auth: make(chan []string, 1)}
	meshv1.RegisterMeterServiceServer(srv, meter)
	o := meterOptions{
		endpoint: serveGRPC(t, srv), caFile: path("ca"), serverName: "localhost", certFile: path("c.crt"), keyFile: path("c.key"),
		tokenFile: path("token"), token: "static",
	}
	conn, err := dialMeter(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	emit := func(conn *grpc.ClientConn) error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err := meshv1.NewMeterServiceClient(conn).EmitUsage(ctx, &meshv1.EmitUsageRequest{})
		return err
	}
	for _, token := range []string{"first", "second"} {
		writeFiles(t, map[string][]byte{path("token"): []byte(token + "\n")})
		requireCode(t, emit(conn), codes.OK)
		if got := <-meter.auth; !slices.Equal(got, []string{"Bearer " + token}) {
			t.Fatalf("got credential %q, want %q", got, token)
		}
	}
	// The static token must never replace a file that holds no token.
	writeFiles(t, map[string][]byte{path("token"): nil})
	requireCode(t, emit(conn), codes.Unavailable)
	o.tokenFile = path("missing")
	if conn, err = dialMeter(o); err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	requireCode(t, emit(conn), codes.Unavailable)
	if len(meter.auth) != 0 {
		t.Fatal("a call without a token file reached the meter")
	}
	// This meter requires the client certificate.
	o.tokenFile, o.certFile, o.keyFile = "", "", ""
	anonymous, err := dialMeter(o)
	if err != nil {
		t.Fatal(err)
	}
	defer anonymous.Close()
	requireCode(t, emit(anonymous), codes.Unavailable)
	o.certFile = path("c.crt")
	if _, err := dialMeter(o); err == nil {
		t.Fatal("accepted a certificate without its key")
	}
}

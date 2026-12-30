package main

import (
	"context"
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

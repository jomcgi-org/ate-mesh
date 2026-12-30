package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// computeMeter sends the compute samples of one tenant to the meter.
type computeMeter struct {
	tenant string
	client meshv1.MeterServiceClient
}

// ComputeSample carries cumulative host counters. The meter takes the CPU
// maximum for each actor and activation across batches and replays.
type ComputeSample struct {
	ActorUID     string            `json:"actor_uid"`
	ActivationID string            `json:"activation_id"`
	SessionID    string            `json:"session_id"`
	TraceID      string            `json:"trace_id"`
	Subjects     []*meshv1.Subject `json:"subjects"`
	WallSec      uint64            `json:"wall_sec"`
	CPUMs        uint64            `json:"cpu_ms"`
	MemoryMiBSec uint64            `json:"memory_mib_sec"`
	SnapshotMiB  uint64            `json:"snapshot_mib"`
	EgressBytes  uint64            `json:"egress_bytes"`
	PoolClass    string            `json:"pool_class"`
}

func (m *computeMeter) EmitComputeSamples(ctx context.Context, samples []ComputeSample) error {
	if len(samples) == 0 {
		return nil
	}
	req := &meshv1.EmitUsageRequest{}
	for _, s := range samples {
		if s.ActorUID == "" || s.ActivationID == "" || s.SessionID == "" || len(s.Subjects) == 0 {
			return status.Error(codes.InvalidArgument, "missing compute attribution")
		}
		for _, subject := range s.Subjects {
			if subject.GetKind() == "" || subject.GetId() == "" || (subject.Kind == "tenant" && subject.Id != m.tenant) {
				return status.Error(codes.InvalidArgument, "invalid compute subject")
			}
		}
		event := &meshv1.UsageEvent{
			ActorUid: s.ActorUID, ActivationId: s.ActivationID,
			SessionId: s.SessionID, TraceId: s.TraceID, Subjects: s.Subjects,
			Kind: &meshv1.UsageEvent_Infra{Infra: &meshv1.InfraUsage{
				WallSec: s.WallSec, CpuMs: s.CPUMs, MemoryMibSec: s.MemoryMiBSec,
				SnapshotMib: s.SnapshotMiB, EgressBytes: s.EgressBytes, PoolClass: s.PoolClass,
			}},
		}
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(event)
		if err != nil {
			return err
		}
		event.UsageEventId = fmt.Sprintf("infra-%x", sha256.Sum256(append([]byte(m.tenant+"\x00"), wire...)))
		req.UsageEvents = append(req.UsageEvents, event)
	}
	_, err := m.client.EmitUsage(ctx, req, grpc.WaitForReady(true))
	return err
}

// Only the host supplies stdin. Never accept samples over the caller RPCs.
func (m *computeMeter) streamComputeSamples(ctx context.Context, in io.Reader) error {
	dec := json.NewDecoder(in)
	for {
		var s ComputeSample
		if err := dec.Decode(&s); err == io.EOF {
			return nil
		} else if err != nil {
			return status.Error(codes.InvalidArgument, "invalid compute sample")
		}
		// Apply backpressure during outages. If the acknowledgement was lost,
		// the meter deduplicates the same sample on retry.
		for {
			attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
			err := m.EmitComputeSamples(attempt, []ComputeSample{s})
			cancel()
			if err == nil {
				break
			}
			if status.Code(err) != codes.Unavailable && status.Code(err) != codes.DeadlineExceeded {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
}

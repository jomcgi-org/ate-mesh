package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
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
	// MemoryPeakMiB is nil when the host did not measure the peak.
	MemoryPeakMiB *uint64 `json:"memory_peak_mib,omitempty"`
}

func (m *computeMeter) EmitComputeSamples(ctx context.Context, samples []ComputeSample) error {
	if len(samples) == 0 {
		return nil
	}
	req := &meshv1.EmitUsageRequest{}
	for _, s := range samples {
		// Only the session can be absent: a host does not know which session uses
		// the actor, and the meter accepts infra events without one.
		if s.ActorUID == "" || s.ActivationID == "" || len(s.Subjects) == 0 {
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
				MemoryPeakMib: s.MemoryPeakMiB,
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

// meterOptions selects and authenticates the connection to the meter.
type meterOptions struct {
	endpoint, caFile, serverName string
	certFile, keyFile            string
	tokenFile, token             string // the file has precedence
}

func dialMeter(o meterOptions) (*grpc.ClientConn, error) {
	files := &clientTLSFiles{
		name:       "meter",
		opts:       ateClientOptions{serverName: o.serverName, caFile: o.caFile, certFile: o.certFile, keyFile: o.keyFile},
		minVersion: tls.VersionTLS13,
	}
	config, err := files.load()
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(o.endpoint,
		grpc.WithTransportCredentials(reloadingClientTLS{credentials.NewTLS(config), files}),
		grpc.WithPerRPCCredentials(meterCredentials{o}))
}

// meterCredentials authenticates the adapter to the meter.
type meterCredentials struct{ opts meterOptions }

func (meterCredentials) RequireTransportSecurity() bool { return true }

// GetRequestMetadata reads the projected token on every call, so its rotation
// needs no restart. Without a valid token in the file, no call leaves. The code
// Unavailable makes the sample stream try again.
func (c meterCredentials) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	token := c.opts.token
	if c.opts.tokenFile != "" {
		var err error
		if token, err = readTokenFile(c.opts.tokenFile); err != nil {
			log.Printf("no meter credential: %v", err)
			return nil, status.Error(codes.Unavailable, "the meter credential is unavailable")
		}
	}
	if token == "" {
		return nil, status.Error(codes.Unauthenticated, "no meter credential")
	}
	return map[string]string{"authorization": "Bearer " + token}, nil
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

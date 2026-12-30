package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// The fallback labels keep the series bounded (MESH-11). The allowlist cannot
// use these names.
const (
	unspecifiedPool = "unspecified" // The event has no pool class.
	unknownPool     = "unknown"     // The class is not on the allowlist.
)

// metricsDrainTimeout fits in the 30 s that Kubernetes gives a pod to stop.
const metricsDrainTimeout = 5 * time.Second

// parsePoolClasses reads the comma-separated allowlist. The tokens need no
// escapes in the text format.
func parsePoolClasses(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	pools := strings.Split(raw, ",")
	for _, pool := range pools {
		if pool == unspecifiedPool || pool == unknownPool {
			return nil, fmt.Errorf("pool class %q is reserved", pool)
		}
		if !opaque(pool) {
			return nil, fmt.Errorf("pool class %q is not an opaque token", pool)
		}
	}
	return pools, nil
}

// infraDelta is one committed change of an activation.
type infraDelta struct{ prev, next infraUsageRollup }

type infraTotals struct{ cpuMs, memoryMiBSec, wallSec, egressBytes uint64 }

var infraFamilies = []struct {
	name, help string
	value      func(infraTotals) uint64
}{
	{"mesh_meter_infra_cpu_ms_total", "CPU time of activations in milliseconds.", func(t infraTotals) uint64 { return t.cpuMs }},
	{"mesh_meter_infra_memory_mib_seconds_total", "Working set memory of activations over time in MiB seconds.", func(t infraTotals) uint64 { return t.memoryMiBSec }},
	{"mesh_meter_infra_wall_seconds_total", "Wall clock time of activations in seconds.", func(t infraTotals) uint64 { return t.wallSec }},
	{"mesh_meter_infra_egress_bytes_total", "Egress of activations in bytes.", func(t infraTotals) uint64 { return t.egressBytes }},
}

// infraMetrics counts the usage that this process committed. The key set is
// fixed at the start, and no label names an actor.
type infraMetrics struct {
	mu      sync.Mutex
	allowed map[string]bool
	totals  map[string]infraTotals // by pool_class
}

func newInfraMetrics(pools []string) *infraMetrics {
	m := &infraMetrics{
		allowed: make(map[string]bool, len(pools)),
		totals:  map[string]infraTotals{unspecifiedPool: {}, unknownPool: {}},
	}
	for _, pool := range pools {
		if pool == unspecifiedPool || pool == unknownPool {
			continue
		}
		m.allowed[pool] = true
		m.totals[pool] = infraTotals{}
	}
	return m
}

// add is a no-op on a nil receiver. The rollups only grow, so no difference is
// negative.
func (m *infraMetrics) add(deltas ...infraDelta) {
	if m == nil || len(deltas) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range deltas {
		pool := d.next.PoolClass
		switch {
		case pool == "":
			pool = unspecifiedPool
		case m.allowed[pool]:
			// Keep allowlisted pool_class as-is.
		default:
			pool = unknownPool
		}
		t := m.totals[pool]
		t.cpuMs = saturatingAdd(t.cpuMs, d.next.MaxCPUMs-d.prev.MaxCPUMs)
		t.memoryMiBSec = saturatingAdd(t.memoryMiBSec, d.next.MaxMemoryMiBSec-d.prev.MaxMemoryMiBSec)
		t.wallSec = saturatingAdd(t.wallSec, d.next.MaxWallSec-d.prev.MaxWallSec)
		t.egressBytes = saturatingAdd(t.egressBytes, d.next.MaxEgressBytes-d.prev.MaxEgressBytes)
		m.totals[pool] = t
	}
}

// A counter that wraps looks like a restart of the process.
func saturatingAdd(a, b uint64) uint64 { return a + min(b, math.MaxUint64-a) }

func (m *infraMetrics) snapshot() map[string]infraTotals {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.totals)
}

func (m *infraMetrics) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	totals := m.snapshot()
	pools := slices.Sorted(maps.Keys(totals))
	var body bytes.Buffer
	for _, family := range infraFamilies {
		fmt.Fprintf(&body, "# HELP %s %s\n# TYPE %s counter\n", family.name, family.help, family.name)
		for _, pool := range pools {
			fmt.Fprintf(&body, "%s{pool_class=\"%s\"} %d\n", family.name, pool, family.value(totals[pool]))
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(body.Bytes())
}

func (m *infraMetrics) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", m.serveMetrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

func newMetricsServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// serveHTTP runs the metrics server until ctx ends, and then drains it.
func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := newMetricsServer(handler)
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
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

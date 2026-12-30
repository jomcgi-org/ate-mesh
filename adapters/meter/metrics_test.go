package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func infraEvent(id, activation string, u *meshv1.InfraUsage) *meshv1.UsageEvent {
	return &meshv1.UsageEvent{
		UsageEventId: id, ActorUid: "private-actor", ActivationId: activation,
		Kind: &meshv1.UsageEvent_Infra{Infra: u},
	}
}

func emit(t *testing.T, s *server, events ...*meshv1.UsageEvent) {
	t.Helper()
	if _, err := s.EmitUsage(t.Context(), &meshv1.EmitUsageRequest{UsageEvents: events}); err != nil {
		t.Fatal(err)
	}
}

// eachStore runs the test on both ledgers.
func eachStore(t *testing.T, test func(*testing.T, *server)) {
	t.Run("memory", func(t *testing.T) { test(t, testServer(t, funded(1, 1000))) })
	t.Run("postgres", func(t *testing.T) { test(t, postgresServer(t, postgresDSN(t), funded(1, 1000))) })
}

func export(s *server, pools ...string) *infraMetrics {
	m := newInfraMetrics(pools)
	s.exportInfra(m)
	return m
}

func scrape(t *testing.T, m *infraMetrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if got := w.Header().Get("Content-Type"); w.Code != http.StatusOK || got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("scrape returned %d with content type %q", w.Code, got)
	}
	return w.Body.String()
}

func TestParsePoolClasses(t *testing.T) {
	if got, err := parsePoolClasses(""); err != nil || got != nil {
		t.Fatalf("empty flag: %v, %v", got, err)
	}
	if got, err := parsePoolClasses("small,gpu-a.1_x"); err != nil || !slices.Equal(got, []string{"small", "gpu-a.1_x"}) {
		t.Fatalf("allowlist: %v, %v", got, err)
	}
	for _, raw := range []string{
		"unknown", "small,unspecified", ",", "small,", "small, large", "a\"b", "a\nb", "a\\b", "user@example.org",
		"10.0.0.1", "é", strings.Repeat("a", 129),
	} {
		if got, err := parsePoolClasses(raw); err == nil {
			t.Errorf("%q was accepted as %v", raw, got)
		}
	}
}

func TestInfraMetricsExposition(t *testing.T) {
	const zero = `# HELP mesh_meter_infra_cpu_ms_total CPU time of activations in milliseconds.
# TYPE mesh_meter_infra_cpu_ms_total counter
mesh_meter_infra_cpu_ms_total{pool_class="large"} 0
mesh_meter_infra_cpu_ms_total{pool_class="small"} 0
mesh_meter_infra_cpu_ms_total{pool_class="unknown"} 0
mesh_meter_infra_cpu_ms_total{pool_class="unspecified"} 0
# HELP mesh_meter_infra_memory_mib_seconds_total Working set memory of activations over time in MiB seconds.
# TYPE mesh_meter_infra_memory_mib_seconds_total counter
mesh_meter_infra_memory_mib_seconds_total{pool_class="large"} 0
mesh_meter_infra_memory_mib_seconds_total{pool_class="small"} 0
mesh_meter_infra_memory_mib_seconds_total{pool_class="unknown"} 0
mesh_meter_infra_memory_mib_seconds_total{pool_class="unspecified"} 0
# HELP mesh_meter_infra_wall_seconds_total Wall clock time of activations in seconds.
# TYPE mesh_meter_infra_wall_seconds_total counter
mesh_meter_infra_wall_seconds_total{pool_class="large"} 0
mesh_meter_infra_wall_seconds_total{pool_class="small"} 0
mesh_meter_infra_wall_seconds_total{pool_class="unknown"} 0
mesh_meter_infra_wall_seconds_total{pool_class="unspecified"} 0
# HELP mesh_meter_infra_egress_bytes_total Egress of activations in bytes.
# TYPE mesh_meter_infra_egress_bytes_total counter
mesh_meter_infra_egress_bytes_total{pool_class="large"} 0
mesh_meter_infra_egress_bytes_total{pool_class="small"} 0
mesh_meter_infra_egress_bytes_total{pool_class="unknown"} 0
mesh_meter_infra_egress_bytes_total{pool_class="unspecified"} 0
`
	s := testServer(t)
	m := export(s, "small", "large", "small")
	if got := scrape(t, m); got != zero {
		t.Fatalf("baseline:\n%s", got)
	}
	emit(t, s,
		infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 1, MemoryMibSec: 2, WallSec: 3, EgressBytes: 4, PoolClass: "small"}),
		infraEvent("2", "y", &meshv1.InfraUsage{CpuMs: 10, PoolClass: "private-pool"}),
		infraEvent("3", "z", &meshv1.InfraUsage{CpuMs: 100}),
		infraEvent("4", "w", &meshv1.InfraUsage{CpuMs: 1000, PoolClass: "private\x00\"\n"}),
	)
	want := zero
	for from, to := range map[string]string{
		`cpu_ms_total{pool_class="small"} 0`:             `cpu_ms_total{pool_class="small"} 1`,
		`memory_mib_seconds_total{pool_class="small"} 0`: `memory_mib_seconds_total{pool_class="small"} 2`,
		`wall_seconds_total{pool_class="small"} 0`:       `wall_seconds_total{pool_class="small"} 3`,
		`egress_bytes_total{pool_class="small"} 0`:       `egress_bytes_total{pool_class="small"} 4`,
		`cpu_ms_total{pool_class="unknown"} 0`:           `cpu_ms_total{pool_class="unknown"} 1010`,
		`cpu_ms_total{pool_class="unspecified"} 0`:       `cpu_ms_total{pool_class="unspecified"} 100`,
	} {
		want = strings.Replace(want, from, to, 1)
	}
	got := scrape(t, m)
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "private") {
		t.Fatal("a label names an actor or an unlisted pool")
	}
}

func TestInfraCountersSaturate(t *testing.T) {
	s := testServer(t)
	m := export(s)
	emit(t, s, infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: math.MaxUint64}), infraEvent("2", "y", &meshv1.InfraUsage{CpuMs: 5}))
	if got := m.snapshot()[unspecifiedPool].cpuMs; got != math.MaxUint64 {
		t.Fatalf("the counter wrapped to %d", got)
	}
}

// The counters grow only with committed changes of the maxima.
func TestInfraUsageReplay(t *testing.T) {
	eachStore(t, func(t *testing.T, s *server) {
		m := export(s, "small")
		first := infraEvent("1", "x", &meshv1.InfraUsage{
			CpuMs: 30, MemoryMibSec: 300, WallSec: 3, EgressBytes: 7, SnapshotMib: 9, PoolClass: "small", MemoryPeakMib: proto.Uint64(64),
		})
		// An older sample arrives late, with one greater counter.
		older := infraEvent("2", "x", &meshv1.InfraUsage{
			CpuMs: 20, MemoryMibSec: 200, WallSec: 2, EgressBytes: 8, SnapshotMib: 50, MemoryPeakMib: proto.Uint64(0),
		})
		forged := infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 999, MemoryMibSec: 999, WallSec: 999, EgressBytes: 999, SnapshotMib: 999, PoolClass: "zzz"})
		for range 3 {
			emit(t, s, first, forged)
			emit(t, s, older)
			emit(t, s, forged)
		}
		key := "private-actor:x"
		want := infraUsageRollup{
			MaxCPUMs: 30, MaxMemoryMiBSec: 300, MaxWallSec: 3, MaxEgressBytes: 8, MaxMemoryPeakMiB: 64,
			SnapshotWallSec: 3, LastSnapshotMiB: 9, PoolClass: "small",
		}
		got := s.reconcile()
		if got.InfraUsage[key] != want || len(got.InfraUsage) != 1 || got.InfraCPU[key] != 30 || got.UsageEventCount != 2 {
			t.Fatalf("rollup %+v, want %+v", got, want)
		}
		totals := map[string]infraTotals{"small": {30, 300, 3, 8}, unknownPool: {}, unspecifiedPool: {}}
		if got := m.snapshot(); !maps.Equal(got, totals) {
			t.Fatalf("counters %+v, want %+v", got, totals)
		}

		// A settlement can carry the same events. A refused one adds nothing.
		r := mustReserve(t, s, request("call"), 100)
		final := settle(r, 1, 5, 5)
		final.Final = true
		final.UsageEvents = []*meshv1.UsageEvent{first, infraEvent("3", "x", &meshv1.InfraUsage{CpuMs: 31})}
		mustSettle(t, s, final)
		mustSettle(t, s, final)
		bad := settle(r, 2, 6, 6)
		bad.UsageEvents = []*meshv1.UsageEvent{infraEvent("4", "x", &meshv1.InfraUsage{CpuMs: 500})}
		_, err := s.Settle(t.Context(), bad)
		checkCode(t, err, codes.InvalidArgument)
		_, err = s.EmitUsage(t.Context(), &meshv1.EmitUsageRequest{UsageEvents: []*meshv1.UsageEvent{bad.UsageEvents[0], {}}})
		checkCode(t, err, codes.InvalidArgument)
		if got := m.snapshot()["small"]; got.cpuMs != 31 || s.reconcile().InfraUsage[key].MaxCPUMs != 31 {
			t.Fatalf("counters after settlements: %+v", got)
		}

		// The raw usage is visible, and no unit of it debits the account.
		if got := s.reconcile(); got.TotalDebited[rootKey] != 5 || got.Balances[rootKey] != "995" {
			t.Fatalf("infra usage charged the account: %+v", got)
		}
	})
}

func TestInfraSnapshotTieBreak(t *testing.T) {
	samples := []*meshv1.InfraUsage{
		{WallSec: 0, SnapshotMib: 90},
		{WallSec: 5, SnapshotMib: 40, PoolClass: "small"},
		{WallSec: 9, SnapshotMib: 10},
		{WallSec: 9, SnapshotMib: 12, PoolClass: "small"},
		{WallSec: 9, SnapshotMib: 11},
	}
	want := infraUsageRollup{MaxWallSec: 9, SnapshotWallSec: 9, LastSnapshotMiB: 12, PoolClass: "small"}
	eachStore(t, func(t *testing.T, s *server) {
		rng := rand.New(rand.NewPCG(1, 2))
		for run := range 20 {
			activation := fmt.Sprint("x", run)
			var batch []*meshv1.UsageEvent
			for i, j := range rng.Perm(len(samples)) {
				batch = append(batch, infraEvent(fmt.Sprintf("%d-%d", run, i), activation, samples[j]))
			}
			split := rng.IntN(len(batch) + 1)
			emit(t, s, batch[:split]...)
			emit(t, s, batch[split:]...)
			if got := s.reconcile().InfraUsage["private-actor:"+activation]; got != want {
				t.Fatalf("batch %v split at %d: %+v, want %+v", batch, split, got, want)
			}
		}
		// At an equal wall clock the greater size stays. A later one replaces it.
		key := "private-actor:tie"
		for i, step := range []struct{ wall, size, want uint64 }{{0, 5, 5}, {0, 3, 5}, {2, 1, 1}, {1, 9, 1}, {2, 4, 4}, {3, 0, 0}} {
			emit(t, s, infraEvent(fmt.Sprint("tie", i), "tie", &meshv1.InfraUsage{WallSec: step.wall, SnapshotMib: step.size}))
			if got := s.reconcile().InfraUsage[key].LastSnapshotMiB; got != step.want {
				t.Fatalf("step %d: snapshot %d, want %d", i, got, step.want)
			}
		}
	})
}

func TestReconcileShowsInfraUsage(t *testing.T) {
	s := testServer(t)
	emit(t, s, infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 1, SnapshotMib: 2, MemoryPeakMib: proto.Uint64(math.MaxUint64)}))
	var got struct {
		CPU   map[string]uint64          `json:"infra_cpu_by_activation"`
		Usage map[string]json.RawMessage `json:"infra_usage_by_activation"`
	}
	if err := json.Unmarshal([]byte(admin(t, s, "reconcile", "")), &got); err != nil {
		t.Fatal(err)
	}
	const want = `{"max_cpu_ms":1,"max_memory_mib_sec":0,"max_wall_sec":0,"max_egress_bytes":0,` +
		`"max_memory_peak_mib":18446744073709551615,"snapshot_wall_sec":0,"last_snapshot_mib":2,"pool_class":""}`
	if usage := string(got.Usage["private-actor:x"]); usage != want || got.CPU["private-actor:x"] != 1 {
		t.Fatalf("usage %s and CPU %v", usage, got.CPU)
	}
}

func TestPostgresInfraRollback(t *testing.T) {
	s := postgresServer(t, postgresDSN(t))
	m := export(s)
	db := s.store.(*postgresStore).db
	large := &meshv1.InfraUsage{CpuMs: math.MaxUint64, PoolClass: "bad\x00pool", MemoryPeakMib: proto.Uint64(math.MaxUint64)}
	// The trigger runs at COMMIT, after every statement passed.
	if _, err := db.Exec(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON mesh_meter_usage_events
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()`); err != nil {
		t.Fatal(err)
	}
	_, err := s.EmitUsage(t.Context(), &meshv1.EmitUsageRequest{UsageEvents: []*meshv1.UsageEvent{infraEvent("1", "x", large)}})
	checkCode(t, err, codes.Unavailable)
	if got := s.reconcile(); len(got.InfraUsage) != 0 || got.UsageEventCount != 0 || m.snapshot()[unknownPool] != (infraTotals{}) {
		t.Fatalf("a failed commit left %+v and counters %+v", got, m.snapshot())
	}
	if _, err := db.Exec(`DROP TRIGGER refuse ON mesh_meter_usage_events`); err != nil {
		t.Fatal(err)
	}
	emit(t, s, infraEvent("1", "x", large))
	want := infraUsageRollup{MaxCPUMs: math.MaxUint64, MaxMemoryPeakMiB: math.MaxUint64, PoolClass: unknownPool}
	if got := s.reconcile().InfraUsage["private-actor:x"]; got != want || m.snapshot()[unknownPool].cpuMs != math.MaxUint64 {
		t.Fatalf("the retry stored %+v and counted %+v", got, m.snapshot())
	}
}

// Two adapters share a database. Each one exports only its own commits, so the
// sum over the adapters is the sum over the activations.
func TestPostgresInfraConcurrentAdapters(t *testing.T) {
	dsn := postgresDSN(t)
	servers := []*server{postgresServer(t, dsn), postgresServer(t, dsn)}
	metrics := []*infraMetrics{export(servers[0], "small"), export(servers[1], "small")}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 25 {
				// Two workers send the same events through different adapters.
				source := worker / 2
				n := uint64(source*25+i+1) * 3 % 211
				var batch []*meshv1.UsageEvent
				for a := range 3 {
					batch = append(batch, infraEvent(fmt.Sprintf("%d-%d-%d", source, i, a), fmt.Sprint("x", (a+source)%3), &meshv1.InfraUsage{
						CpuMs: n, MemoryMibSec: 2 * n, WallSec: n, EgressBytes: 3 * n, SnapshotMib: n, PoolClass: "small",
					}))
				}
				if _, err := servers[worker%2].EmitUsage(t.Context(), &meshv1.EmitUsageRequest{UsageEvents: batch}); err != nil {
					t.Errorf("worker %d sample %d: %v", worker, i, err)
				}
			}
		})
	}
	wg.Wait()
	var want infraTotals
	for _, r := range servers[0].reconcile().InfraUsage {
		if r.LastSnapshotMiB != r.MaxWallSec || r.MaxMemoryMiBSec != 2*r.MaxCPUMs {
			t.Errorf("lost update: %+v", r)
		}
		want.cpuMs += r.MaxCPUMs
		want.memoryMiBSec += r.MaxMemoryMiBSec
		want.wallSec += r.MaxWallSec
		want.egressBytes += r.MaxEgressBytes
	}
	a, b := metrics[0].snapshot()["small"], metrics[1].snapshot()["small"]
	got := infraTotals{a.cpuMs + b.cpuMs, a.memoryMiBSec + b.memoryMiBSec, a.wallSec + b.wallSec, a.egressBytes + b.egressBytes}
	if got != want || want.cpuMs == 0 {
		t.Fatalf("both adapters counted %+v, want %+v", got, want)
	}
}

// A ledger from before the usage table has only CPU maxima.
func TestPostgresInfraUsageUpgrade(t *testing.T) {
	dsn := postgresDSN(t)
	old := postgresServer(t, dsn)
	emit(t, old, infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 70}))
	if _, err := old.store.(*postgresStore).db.Exec("DROP TABLE mesh_meter_infra_usage"); err != nil {
		t.Fatal(err)
	}
	// The second start must not change the rollup, and event 2 is a replay.
	for _, want := range []uint64{5, 0} {
		s := postgresServer(t, dsn)
		m := export(s)
		if got := s.reconcile().InfraUsage["private-actor:x"]; got.MaxCPUMs < 70 {
			t.Fatalf("upgraded rollup: %+v", got)
		}
		emit(t, s, infraEvent("2", "x", &meshv1.InfraUsage{CpuMs: 75, WallSec: 4}))
		if got := s.reconcile().InfraUsage["private-actor:x"]; got != (infraUsageRollup{MaxCPUMs: 75, MaxWallSec: 4, SnapshotWallSec: 4}) {
			t.Fatalf("rollup after the upgrade: %+v", got)
		}
		if got := m.snapshot()[unspecifiedPool].cpuMs; got != want {
			t.Fatalf("the CPU counter is %d, want %d", got, want)
		}
	}
}

func TestMetricsServerTimeouts(t *testing.T) {
	srv := newMetricsServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 10*time.Second ||
		srv.WriteTimeout != 10*time.Second || srv.IdleTimeout != 60*time.Second {
		t.Fatalf("timeouts: %+v", srv)
	}
}

func TestMetricsRoutes(t *testing.T) {
	handler := newInfraMetrics(nil).handler()
	for _, tc := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "/metrics", http.StatusOK},
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/admin/reconcile", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code || (tc.path == "/healthz" && w.Body.String() != "ok\n") {
			t.Errorf("%s %s returned %d %q", tc.method, tc.path, w.Code, w.Body)
		}
	}
}

func localListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func waitServe(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("the adapter did not stop")
		return nil
	}
}

func TestServeStopsMetrics(t *testing.T) {
	eachStore(t, func(t *testing.T, s *server) {
		m := export(s, "small")
		rpc := grpc.NewServer()
		meshv1.RegisterMeterServiceServer(rpc, s)
		p, _ := s.store.(*postgresStore)
		web := localListener(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- serve(ctx, rpc, localListener(t), p, web, m) }()
		emit(t, s, infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 3, PoolClass: "small"}))
		get := func(path string) (string, error) {
			client := http.Client{Timeout: 5 * time.Second}
			defer client.CloseIdleConnections()
			resp, err := client.Get("http://" + web.Addr().String() + path)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			return string(body), err
		}
		if body, err := get("/healthz"); err != nil || body != "ok\n" {
			t.Fatalf("healthz: %q, %v", body, err)
		}
		if body, err := get("/metrics"); err != nil || !strings.Contains(body, "mesh_meter_infra_cpu_ms_total{pool_class=\"small\"} 3\n") {
			t.Fatalf("metrics: %q, %v", body, err)
		}
		cancel()
		if err := waitServe(t, done); err != nil {
			t.Fatal(err)
		}
		if _, err := get("/healthz"); err == nil {
			t.Fatal("the metrics listener is still open")
		}
	})
}

func TestServeStopsOnMetricsFailure(t *testing.T) {
	web := localListener(t)
	web.Close()
	done := make(chan error, 1)
	rpc, listener := grpc.NewServer(), localListener(t)
	go func() { done <- serve(t.Context(), rpc, listener, nil, web, newInfraMetrics(nil)) }()
	if err := waitServe(t, done); err == nil {
		t.Fatal("the failure of the metrics listener was lost")
	}
}

func TestInfraUsageTenantIsolation(t *testing.T) {
	eachStore(t, func(t *testing.T, s *server) {
		m := export(s, "small")
		t1 := infraEvent("t1-1", "x", &meshv1.InfraUsage{CpuMs: 70, PoolClass: "small"})
		t1.Subjects = []*meshv1.Subject{{Kind: "tenant", Id: "t1"}}
		t2 := infraEvent("t2-1", "x", &meshv1.InfraUsage{CpuMs: 30, PoolClass: "small"})
		t2.Subjects = []*meshv1.Subject{{Kind: "tenant", Id: "t2"}}
		emit(t, s, t1, t2)

		got := s.reconcile()
		if got.InfraUsage["t1/private-actor:x"].MaxCPUMs != 70 || got.InfraUsage["t2/private-actor:x"].MaxCPUMs != 30 {
			t.Fatalf("tenant rollups collided: %+v", got.InfraUsage)
		}
		if gotCPU := m.snapshot()["small"].cpuMs; gotCPU != 100 {
			t.Fatalf("exported CPU = %d, want 100", gotCPU)
		}

		bad := infraEvent("two-tenants", "x", &meshv1.InfraUsage{CpuMs: 10})
		bad.Subjects = []*meshv1.Subject{{Kind: "tenant", Id: "t1"}, {Kind: "tenant", Id: "t2"}}
		if _, err := s.EmitUsage(t.Context(), &meshv1.EmitUsageRequest{UsageEvents: []*meshv1.UsageEvent{bad}}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("two tenants = %v, want InvalidArgument", err)
		}
	})
}

func TestInfraReservedPoolClassRoutesToUnknown(t *testing.T) {
	eachStore(t, func(t *testing.T, s *server) {
		m := export(s, "small")
		emit(t, s,
			infraEvent("empty", "a", &meshv1.InfraUsage{CpuMs: 10, PoolClass: ""}),
			infraEvent("explicit-unspec", "b", &meshv1.InfraUsage{CpuMs: 20, PoolClass: "unspecified"}),
			infraEvent("explicit-unknown", "c", &meshv1.InfraUsage{CpuMs: 30, PoolClass: "unknown"}),
			infraEvent("allowlisted", "d", &meshv1.InfraUsage{CpuMs: 40, PoolClass: "small"}),
		)
		snap := m.snapshot()
		if snap[unspecifiedPool].cpuMs != 10 || snap[unknownPool].cpuMs != 50 || snap["small"].cpuMs != 40 {
			t.Fatalf("pool totals = %+v, want unspecified=10 unknown=50 small=40", snap)
		}
	})
}

func TestPostgresInfraUsageRollingUpgrade(t *testing.T) {
	dsn := postgresDSN(t)
	s := postgresServer(t, dsn)
	m := export(s)
	emit(t, s, infraEvent("1", "x", &meshv1.InfraUsage{CpuMs: 70}))

	// Simulate an older replica advancing mesh_meter_infra_cpu to 90 after backfill.
	if _, err := s.store.(*postgresStore).db.Exec(`UPDATE mesh_meter_infra_cpu SET max_cpu_ms=90 WHERE activation_key='private-actor:x'`); err != nil {
		t.Fatal(err)
	}
	// A late sample of 80 must reconcile against 90 and export 0 delta; 95 exports 5.
	emit(t, s, infraEvent("2", "x", &meshv1.InfraUsage{CpuMs: 80}))
	if got := m.snapshot()[unspecifiedPool].cpuMs; got != 70 {
		t.Fatalf("after late 80 with legacy 90: counter = %d, want 70", got)
	}
	emit(t, s, infraEvent("3", "x", &meshv1.InfraUsage{CpuMs: 95}))
	if got := m.snapshot()[unspecifiedPool].cpuMs; got != 75 {
		t.Fatalf("after 95 with legacy 90: counter = %d, want 75", got)
	}

	// Simulate another legacy advance to 120 followed by a new replica startup backfill.
	if _, err := s.store.(*postgresStore).db.Exec(`UPDATE mesh_meter_infra_cpu SET max_cpu_ms=120 WHERE activation_key='private-actor:x'`); err != nil {
		t.Fatal(err)
	}
	restarted := postgresServer(t, dsn)
	m2 := export(restarted)
	if got := restarted.reconcile().InfraUsage["private-actor:x"].MaxCPUMs; got != 120 {
		t.Fatalf("after restart backfill: max_cpu_ms = %d, want 120", got)
	}
	emit(t, restarted, infraEvent("4", "x", &meshv1.InfraUsage{CpuMs: 110}))
	if got := m2.snapshot()[unspecifiedPool].cpuMs; got != 0 {
		t.Fatalf("after restart + late 110: counter = %d, want 0", got)
	}
}

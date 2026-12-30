package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var webPool = poolRef{Namespace: "apps", Pool: "web"}

// testDemand returns a collector with a clock that the test moves.
func testDemand(pools map[string]poolRef) (*wakeDemand, *atomic.Int64) {
	var clock atomic.Int64
	return newWakeDemand(defaultWakeDemandMetric, pools, func() time.Time { return time.Unix(1999990000, clock.Load()) }), &clock
}

func httpGet(h http.Handler, method, path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w
}

// wantPoolDemand reads the endpoint. It uses Errorf, because fakes call it from
// their own goroutines.
func wantPoolDemand(t *testing.T, d *wakeDemand, pool poolRef, want int) {
	t.Helper()
	w := httpGet(d.handler(), http.MethodGet, "/metrics")
	line := fmt.Sprintf("%s{pool_namespace=%q,pool=%q,source=\"pending\"} %d", d.metric, pool.Namespace, pool.Pool, want)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "\n"+line+"\n") {
		t.Errorf("missing %q in %d:\n%s", line, w.Code, w.Body)
	}
}

func wantDemand(t *testing.T, b *ateBackend, want int) {
	t.Helper()
	wantPoolDemand(t, b.demand, webPool, want)
}

func TestMetricsEndpoint(t *testing.T) {
	// Two atespaces can share a pool, which must stay one series.
	d, _ := testDemand(map[string]poolRef{
		"dev": webPool, "two": webPool, "three": {"other", "batch"}, "four": {"apps", "batch"},
	})
	idle := `# HELP mesh_substrate_wake_demand Actors that wait for a worker of the pool, or got one a moment ago.
# TYPE mesh_substrate_wake_demand gauge
mesh_substrate_wake_demand{pool_namespace="apps",pool="batch",source="pending"} 0
mesh_substrate_wake_demand{pool_namespace="apps",pool="web",source="pending"} 0
mesh_substrate_wake_demand{pool_namespace="other",pool="batch",source="pending"} 0
`
	for range 5 {
		w := httpGet(d.handler(), http.MethodGet, "/metrics")
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || w.Body.String() != idle {
			t.Fatalf("got %d %v:\n%s", w.Code, w.Header(), w.Body)
		}
	}
	d.hold(ateActor{space: "dev", uid: "actor-a", name: "name-a"}, time.Minute)
	d.hold(ateActor{space: "two", uid: "actor-b"}, time.Minute)
	d.hold(ateActor{space: "unmapped", uid: "actor-c"}, time.Minute)
	want := strings.Replace(idle, `pool="web",source="pending"} 0`, `pool="web",source="pending"} 2`, 1)
	// The exact body also proves that no label names an actor.
	if got := httpGet(d.handler(), http.MethodGet, "/metrics").Body.String(); got != want {
		t.Fatalf("got:\n%s", got)
	}

	if w := httpGet(d.handler(), http.MethodGet, "/healthz"); w.Code != http.StatusOK || w.Body.String() != "ok\n" {
		t.Fatalf("healthz: %d %q", w.Code, w.Body)
	}
	if w := httpGet(d.handler(), http.MethodPost, "/metrics"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
	if w := httpGet(d.handler(), http.MethodGet, "/"); w.Code != http.StatusNotFound {
		t.Fatalf("other path: %d", w.Code)
	}
}

func TestDemandHasAHardLimit(t *testing.T) {
	d, clock := testDemand(map[string]poolRef{"dev": webPool})
	for i := range maxDemandEntries + 5 {
		d.hold(ateActor{space: "dev", uid: strconv.Itoa(i)}, time.Minute)
	}
	wantPoolDemand(t, d, webPool, maxDemandEntries)
	// A known actor can still renew its demand.
	d.hold(ateActor{space: "dev", uid: "0"}, time.Hour)
	wantPoolDemand(t, d, webPool, maxDemandEntries)
	// Expired entries make room without a scrape.
	clock.Store(int64(time.Minute))
	d.hold(ateActor{space: "dev", uid: "late"}, time.Minute)
	if n := len(d.entries); n != 2 {
		t.Fatalf("got %d entries", n)
	}
	wantPoolDemand(t, d, webPool, 2)
}

func TestHoldPrunesAtMostOncePerInterval(t *testing.T) {
	d, clock := testDemand(map[string]poolRef{"dev": webPool})
	hold := func(uid string, wantEntries int) {
		t.Helper()
		d.hold(ateActor{space: "dev", uid: uid}, time.Millisecond)
		if n := len(d.entries); n != wantEntries {
			t.Fatalf("after %s: %d entries, want %d", uid, n, wantEntries)
		}
	}
	hold("a", 1)
	clock.Store(int64(pruneInterval - 1))
	hold("b", 2)
	clock.Store(int64(pruneInterval + time.Millisecond))
	hold("c", 1)
}

func TestDemandIsSafeForConcurrentUse(t *testing.T) {
	d, _ := testDemand(map[string]poolRef{"dev": webPool})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			a := ateActor{space: "dev", uid: strconv.Itoa(i)}
			for range 200 {
				d.hold(a, time.Minute)
				httpGet(d.handler(), http.MethodGet, "/metrics")
				d.clear(a)
			}
		})
	}
	wg.Wait()
	wantPoolDemand(t, d, webPool, 0)
}

func TestPoolMapValidation(t *testing.T) {
	zones := map[string]string{"dev": "coder"}
	for raw, ok := range map[string]bool{
		`{}`: true,
		`{"dev":{"namespace":"apps","pool":"web"}}`:             true,
		`{"unknown":{"namespace":"apps","pool":"web"}}`:         false,
		`{"dev":{"pool":"web"}}`:                                false,
		`{"dev":{"namespace":"apps"}}`:                          false,
		`{"dev":null}`:                                          false,
		`{"dev":{"namespace":"apps/x","pool":"web"}}`:           false,
		`{"dev":{"namespace":"apps","pool":".."}}`:              false,
		`{"dev":{"namespace":"apps","pool":"web 2"}}`:           false,
		`{"dev":{"namespace":"apps","pool":"web\n"}}`:           false,
		`{"dev":{"namespace":"apps","pool":"web\u0000"}}`:       false,
		`{"dev":{"namespace":"apps","pool":"we\"b"}}`:           false,
		`{"dev":{"namespace":"apps","pool":"we\\b"}}`:           false,
		`{"dev":{"namespace":"apps","pool":"web","spare":"1"}}`: false,
		`{"dev":"web"}`: false,
		`[]`:            false,
		`{} {}`:         false,
		`{} }`:          false,
		``:              false,
	} {
		pools, err := parsePoolMap(raw)
		if err == nil {
			err = validatePoolMap(pools, zones)
		}
		if (err == nil) != ok {
			t.Errorf("pool map %q: %v", raw, err)
		}
	}
	if validatePoolMap(map[string]poolRef{"dev": {"apps", "web\xff"}}, zones) == nil {
		t.Error("accepted a pool that is not UTF-8")
	}
}

func TestMetricName(t *testing.T) {
	for name, ok := range map[string]bool{
		defaultWakeDemandMetric: true, "factory_worker_pool_demand": true, "_a:b9": true, ":a": true,
		"": false, "9a": false, "a-b": false, "a b": false, "a\n": false, "a{x=\"1\"}": false, "é": false,
		computeSamplesMetric: false, // a second family with this name would make /metrics invalid
	} {
		if (validateDemandMetric(name) == nil) != ok {
			t.Errorf("metric name %q: want valid=%t", name, ok)
		}
	}
}

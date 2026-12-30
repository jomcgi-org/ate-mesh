package main

import (
	"bytes"
	"cmp"
	"fmt"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultWakeDemandMetric = "mesh_substrate_wake_demand"

	// maxDemandEntries bounds the memory of the demand. It is far above the
	// number of workers that a pool can have.
	maxDemandEntries = 10_000

	// pruneInterval bounds how often hold scans the whole map.
	pruneInterval = time.Second
)

var metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

// validateDemandMetric refuses a name that would make /metrics invalid.
func validateDemandMetric(name string) error {
	if !metricName.MatchString(name) {
		return fmt.Errorf("%q is not a metric name", name)
	}
	if name == computeSamplesMetric {
		return fmt.Errorf("%s is reserved for the compute ingest", name)
	}
	return nil
}

// poolRef names the WorkerPool that runs the actors of an atespace.
type poolRef struct {
	Namespace string `json:"namespace"`
	Pool      string `json:"pool"`
}

// parsePoolMap reads a JSON object of atespace to WorkerPool. It refuses an
// unknown field, so a misspelled key stops the adapter.
func parsePoolMap(raw string) (map[string]poolRef, error) {
	var pools map[string]poolRef
	if err := decodeStrict(raw, &pools); err != nil {
		return nil, err
	}
	return pools, nil
}

func validatePoolMap(pools map[string]poolRef, zones map[string]string) error {
	for space, pool := range pools {
		if zones[space] == "" {
			return fmt.Errorf("pool map atespace %q is not in the zone map", space)
		}
		if !validLabel(pool.Namespace) || !validLabel(pool.Pool) {
			return fmt.Errorf("pool map atespace %q needs a valid namespace and pool", space)
		}
	}
	return nil
}

// validLabel accepts only values that the text format needs no escapes for.
func validLabel(value string) bool {
	return validID(value) && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool {
		return r == '"' || unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

type demandKey struct{ space, uid string }

type demandEntry struct {
	deadline time.Time
	rev      uint64
	version  int64
}

// wakeDemand holds the actors that need a worker, each until its deadline. A
// suspended actor uses no worker, so without this series an empty pool never
// gets one for a wake. The labels never name an actor (MESH-11).
type wakeDemand struct {
	metric string
	pools  map[string]poolRef // by atespace
	now    func() time.Time

	mu        sync.Mutex
	nextRev   uint64
	entries   map[demandKey]demandEntry
	nextPrune time.Time
}

func newWakeDemand(metric string, pools map[string]poolRef, now func() time.Time) *wakeDemand {
	return &wakeDemand{metric: metric, pools: maps.Clone(pools), now: now, entries: make(map[demandKey]demandEntry)}
}

// hold sets the deadline of an actor and returns the monotonic revision of the
// update, or 0 if the atespace has no pool, the map is full, or an unexpired
// entry already exists for a strictly newer actor version.
func (d *wakeDemand) hold(a ateActor, ttl time.Duration) uint64 {
	if _, ok := d.pools[a.space]; !ok {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	key := demandKey{a.space, a.uid}
	if prev, ok := d.entries[key]; ok {
		if now.Before(prev.deadline) && prev.version > a.version {
			return 0
		}
	} else {
		pruned := !now.Before(d.nextPrune)
		if pruned {
			d.prune(now)
		}
		if len(d.entries) >= maxDemandEntries {
			if pruned {
				log.Printf("wake demand is full with %d actors; new wakes raise no demand", maxDemandEntries)
			}
			return 0
		}
	}
	d.nextRev++
	d.entries[key] = demandEntry{deadline: now.Add(ttl), rev: d.nextRev, version: a.version}
	return d.nextRev
}

func (d *wakeDemand) clear(a ateActor) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.entries, demandKey{a.space, a.uid})
}

// clearIfAtMost removes the actor's demand only if no newer hold raised its
// revision above maxRev.
func (d *wakeDemand) clearIfAtMost(a ateActor, maxRev uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := demandKey{a.space, a.uid}
	if entry, ok := d.entries[key]; ok && entry.rev <= maxRev {
		delete(d.entries, key)
	}
}

// clearBeforeSuspend removes the actor's demand only if it predates stopWakes
// (rev <= maxRev) or came from an actor version strictly older than
// suspendedVersion. Equal- or higher-version demand raised after stopWakes
// (such as a newer wake retrying against the suspended version or its handoff
// grace after resuming) is preserved.
func (d *wakeDemand) clearBeforeSuspend(a ateActor, suspendedVersion int64, maxRev uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := demandKey{a.space, a.uid}
	if entry, ok := d.entries[key]; ok {
		if entry.rev <= maxRev || (suspendedVersion > 0 && entry.version < suspendedVersion) {
			delete(d.entries, key)
		}
	}
}

func (d *wakeDemand) currentRev() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.nextRev
}

// prune needs mu.
func (d *wakeDemand) prune(now time.Time) {
	d.nextPrune = now.Add(pruneInterval)
	for key, entry := range d.entries {
		if !now.Before(entry.deadline) {
			delete(d.entries, key)
		}
	}
}

// counts has a zero for each idle pool. An external metrics adapter needs the
// series to exist, or the autoscaler gets no value for the pool.
func (d *wakeDemand) counts() map[poolRef]int {
	counts := make(map[poolRef]int, len(d.pools))
	for _, pool := range d.pools {
		counts[pool] = 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.prune(d.now())
	for key := range d.entries {
		counts[d.pools[key.space]]++
	}
	return counts
}

// writeMetrics writes the gauge in the Prometheus text format.
func (d *wakeDemand) writeMetrics(body *bytes.Buffer) {
	counts := d.counts()
	pools := slices.SortedFunc(maps.Keys(counts), func(a, b poolRef) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Pool, b.Pool))
	})
	fmt.Fprintf(body, "# HELP %s Actors that wait for a worker of the pool, or got one a moment ago.\n", d.metric)
	fmt.Fprintf(body, "# TYPE %s gauge\n", d.metric)
	for _, pool := range pools {
		// validLabel makes these values safe without escapes.
		fmt.Fprintf(body, "%s{pool_namespace=\"%s\",pool=\"%s\",source=\"pending\"} %d\n", d.metric, pool.Namespace, pool.Pool, counts[pool])
	}
}

// handler serves the wake demand, and then the metrics of each other source.
func (d *wakeDemand) handler(others ...func(*bytes.Buffer)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		var body bytes.Buffer
		d.writeMetrics(&body)
		for _, write := range others {
			write(&body)
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(body.Bytes())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

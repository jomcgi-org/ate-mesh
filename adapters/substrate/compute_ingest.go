package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	computeSamplesPath   = "/v1/compute-samples"
	computeSamplesMetric = "mesh_substrate_compute_samples_total"

	maxIngestBody     = 1 << 20
	maxIngestSamples  = 256
	maxIngestRequests = 32
	// maxActorLookups bounds the ATE calls of all requests together, so new
	// leaves cannot take the capacity of the live RPCs (MESH-12).
	maxActorLookups = 4

	// The lookups end before the request does, so samples of known leaves still
	// reach the meter. The collector waits 10 s for the answer.
	ingestTimeout  = 9 * time.Second
	resolveTimeout = 6 * time.Second
	lookupTimeout  = 5 * time.Second

	maxIncarnations = 20_000
	incarnationIdle = time.Hour
	// retiredTTL is far above maxBindAge, after which no sample can bind.
	retiredTTL = time.Hour

	// maxGapSec bounds the time that one sample can add, so an outage of the
	// collector does not count its last memory reading for hours.
	maxGapSec = 60.0

	// maxBindAge bounds the age of a sample that can bind a new leaf. The live
	// actor says nothing about an older leaf. It also bounds clock skew.
	maxBindAge = time.Minute

	mib            = 1 << 20
	maxMemoryBytes = 1 << 50 // no host has more, and the integral stays in range
)

// meterID is the alphabet that the meter accepts for identifiers.
var meterID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func opaqueID(id string) bool { return validID(id) && meterID.MatchString(id) }

var nodeNames = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

func validNodeName(name string) bool { return validID(name) && nodeNames.MatchString(name) }

// RawComputeSample holds the cgroup counters of one sandbox leaf. The host reads
// them; the sandbox never reports its own usage (MESH-10).
type RawComputeSample struct {
	NodeName        string  `json:"node_name"`
	PodUID          string  `json:"pod_uid"`
	LeafInode       uint64  `json:"leaf_inode"`
	ActorUID        string  `json:"actor_uid"`
	CPUMs           uint64  `json:"cpu_ms"`
	WorkingSetBytes *uint64 `json:"working_set_bytes,omitempty"` // nil when not measured
	MemoryPeakBytes *uint64 `json:"memory_peak_bytes,omitempty"` // nil when not measured
	ObservedUnixMs  int64   `json:"observed_unix_ms"`
	// Final marks the last counters of a leaf that no longer exists.
	Final bool `json:"final,omitempty"`
}

type computeSampleBatch struct {
	Samples []RawComputeSample `json:"samples"`
}

// computeSampleReply counts the samples by result. Retry holds the indexes of
// the samples with the result "error", which the collector can send again.
type computeSampleReply struct {
	Accepted  int   `json:"accepted"`
	Ambiguous int   `json:"ambiguous"`
	Rejected  int   `json:"rejected"`
	Error     int   `json:"error"`
	Retry     []int `json:"retry,omitempty"`
}

type sampleResult int

const (
	sampleAccepted  sampleResult = iota // the meter has it
	sampleAmbiguous                     // no safe attribution to an activation
	sampleRejected                      // malformed, or from another node
	sampleError                         // ATE or the meter did not answer
	sampleResults
)

var sampleResultNames = [sampleResults]string{"accepted", "ambiguous", "rejected", "error"}

// ingestOptions holds the flags of the compute ingest listener.
type ingestOptions struct {
	listen, tlsCert, tlsKey, tlsCA string
	token                          string
	callers                        map[string]string // namespace/serviceaccount; the values are unused
	audience                       string
}

var ingestFlags = []string{
	"compute-ingest-tls-cert", "compute-ingest-tls-key", "compute-ingest-tls-ca",
	"collector-callers", "collector-token-audience", "collector-auth-token",
}

func (i *ingestOptions) defineFlags(fs *flag.FlagSet) (callers *string) {
	fs.StringVar(&i.listen, "compute-ingest-listen", "", "TCP address of the HTTPS server for the samples of cgroup collectors; empty disables it")
	fs.StringVar(&i.tlsCert, "compute-ingest-tls-cert", "", "server certificate chain (PEM) for --compute-ingest-listen")
	fs.StringVar(&i.tlsKey, "compute-ingest-tls-key", "", "server private key (PEM) for --compute-ingest-listen")
	fs.StringVar(&i.tlsCA, "compute-ingest-tls-ca", "", "require collector client certificates signed by this CA bundle (PEM)")
	fs.StringVar(&i.token, "collector-auth-token", "", "collector bearer token (defaults to MESH_COLLECTOR_AUTH_TOKEN)")
	fs.StringVar(&i.audience, "collector-token-audience", "", "audience of the ServiceAccount tokens of collectors")
	return fs.String("collector-callers", "", "comma-separated namespace/serviceaccount list of collectors")
}

// finish validates the flags. set names the flags on the command line.
func (i *ingestOptions) finish(set []string, callers string, o *options, getenv func(string) string) error {
	if i.listen == "" {
		for _, name := range set {
			if slices.Contains(ingestFlags, name) {
				return fmt.Errorf("--%s requires --compute-ingest-listen", name)
			}
		}
		return nil
	}
	if o.meter.endpoint == "" {
		return errors.New("--compute-ingest-listen requires --meter-endpoint")
	}
	if (i.tlsCert == "") != (i.tlsKey == "") || (i.tlsCA != "" && i.tlsCert == "") {
		return errors.New("--compute-ingest-tls-ca, --compute-ingest-tls-cert and --compute-ingest-tls-key need the certificate and its key")
	}
	i.callers = make(map[string]string)
	for _, caller := range splitList(callers) {
		ns, sa, ok := strings.Cut(caller, "/")
		if !ok || !validID(ns) || !validID(sa) {
			return fmt.Errorf("invalid --collector-callers entry %q: expected namespace/serviceaccount", caller)
		}
		i.callers[caller] = ""
	}
	if (len(i.callers) == 0) != (i.audience == "") {
		return errors.New("--collector-callers and --collector-token-audience require each other")
	}
	if i.token == "" {
		i.token = getenv("MESH_COLLECTOR_AUTH_TOKEN")
	}
	if strings.ContainsAny(i.token, " \t\r\n") {
		return errors.New("invalid collector bearer token")
	}
	if !o.dev && !i.protected() {
		return errors.New("--compute-ingest-listen requires TLS and --collector-callers, --collector-auth-token or --compute-ingest-tls-ca")
	}
	return nil
}

// protected reports whether the listener has TLS and authenticates its callers.
func (i *ingestOptions) protected() bool {
	return i.tlsCert != "" && (len(i.callers) > 0 || i.token != "" || i.tlsCA != "")
}

// collectorAuth checks the bearer token of a collector. The zero value accepts
// each caller: the TLS layer checked its certificate, or the listener is local.
type collectorAuth struct {
	token    string
	verifier serviceCallerVerifier // nil without --collector-callers
}

// verify returns the node that the token is bound to. A ServiceAccount token
// must name its node. The node is "" for a static token or without a token.
func (a collectorAuth) verify(ctx context.Context, header http.Header) (node string, err error) {
	if a.token == "" && a.verifier == nil {
		return "", nil
	}
	invalid := status.Error(codes.Unauthenticated, "invalid collector credential")
	values := header.Values("Authorization")
	if len(values) != 1 {
		return "", invalid
	}
	raw, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok {
		return "", invalid
	}
	if a.token != "" && subtle.ConstantTimeCompare([]byte(raw), []byte(a.token)) == 1 {
		return "", nil
	}
	if a.verifier == nil {
		return "", invalid
	}
	caller, err := a.verifier.VerifyService(ctx, raw)
	if err != nil {
		return "", err
	}
	if !validNodeName(caller.nodeName) {
		return "", invalid
	}
	return caller.nodeName, nil
}

// incarnationKey names one sandbox leaf. A leaf that is made again for the same
// actor and pod has a new inode.
type incarnationKey struct {
	podUID    string
	leafInode uint64
	actorUID  string
}

func (s *RawComputeSample) key() incarnationKey {
	return incarnationKey{s.PodUID, s.LeafInode, s.ActorUID}
}

// incarnation binds a leaf to the activation that ran in it when the leaf was
// first seen. The binding never changes, so the late samples of a suspended
// activation cannot count for the next one.
type incarnation struct {
	nodeName, atespace, zone string
	activationID, poolClass  string

	prevObservedMs int64
	memMiBSecAccum float64
	wallSecAccum   float64
	maxCPUMs       uint64
	hasPeak        bool
	maxPeakMiB     uint64
	lastSeen       time.Time

	// rev counts the accepted samples. After the final one, ended is set.
	rev   uint64
	ended bool
}

// add integrates the working set over the time since the previous sample. The
// memory of a sample without a working set is unknown, so only its time counts.
func (inc *incarnation) add(s *RawComputeSample, now time.Time) {
	if s.ObservedUnixMs > inc.prevObservedMs {
		dtSec := min(float64(s.ObservedUnixMs-inc.prevObservedMs)/1000, maxGapSec)
		if s.WorkingSetBytes != nil {
			inc.memMiBSecAccum += float64(*s.WorkingSetBytes) / mib * dtSec
		}
		inc.wallSecAccum += dtSec
		inc.prevObservedMs = s.ObservedUnixMs
	}
	inc.maxCPUMs = max(inc.maxCPUMs, s.CPUMs)
	if s.MemoryPeakBytes != nil {
		inc.hasPeak = true
		inc.maxPeakMiB = max(inc.maxPeakMiB, (*s.MemoryPeakBytes+mib-1)/mib)
	}
	inc.lastSeen = now
	inc.rev++
	inc.ended = inc.ended || s.Final
}

// computeIngest attributes the raw samples of the collectors and sends the
// totals of each activation to the meter.
type computeIngest struct {
	addr   net.Addr
	tenant string
	pools  map[string]poolRef
	zones  map[string]string
	lookup func(ctx context.Context, actorUID string) (ateActor, error)
	meter  *computeMeter
	auth   collectorAuth
	now    func() time.Time

	requests, lookups chan struct{} // semaphores
	counts            [sampleResults]atomic.Uint64

	mu        sync.Mutex
	bindings  map[incarnationKey]*incarnation
	nextPrune time.Time
	// retired holds the leaves whose final sample has been seen on that node.
	// Node-scoping prevents one node from poisoning a leaf on another, while
	// stopping delayed non-final samples from binding a retired inode to a
	// successor activation in the same pod.
	retired      map[leafReport]time.Time
	retiredOrder []leafReport // oldest first
}

func newComputeIngest(b *ateBackend, auth collectorAuth) *computeIngest {
	return &computeIngest{
		tenant: b.cfg.TenantID, pools: b.cfg.PoolMap, zones: b.cfg.ZoneMap, lookup: b.lookup, meter: b.meter, auth: auth,
		now:      func() time.Time { return b.now() },
		requests: make(chan struct{}, maxIngestRequests), lookups: make(chan struct{}, maxActorLookups),
		bindings: make(map[incarnationKey]*incarnation), retired: make(map[leafReport]time.Time),
	}
}

// startComputeIngest serves until ctx ends or the caller calls stop, which waits
// for the end of the server. A later failure of the listener is only logged,
// because telemetry must not stop the live RPCs (MESH-12).
func startComputeIngest(ctx context.Context, o *options, b *ateBackend) (_ *computeIngest, stop func(), err error) {
	i := o.ingest
	auth := collectorAuth{token: i.token}
	if len(i.callers) > 0 {
		cfg := o.services
		cfg.audience, cfg.allowed = i.audience, i.callers
		if auth.verifier, err = newKubeServiceVerifier(cfg); err != nil {
			return nil, nil, fmt.Errorf("invalid --collector-callers: %w", err)
		}
	}
	var reloader *tlsReloader
	if i.tlsCert != "" {
		reloader = &tlsReloader{certFile: i.tlsCert, keyFile: i.tlsKey, caFile: i.tlsCA}
		if _, err := reloader.reload(); err != nil {
			return nil, nil, fmt.Errorf("invalid TLS files of --compute-ingest-listen: %w", err)
		}
	}
	listener, err := net.Listen("tcp", i.listen)
	if err != nil {
		return nil, nil, fmt.Errorf("listen on --compute-ingest-listen: %w", err)
	}
	// Check the address that is actually bound, as callerAuth does.
	if tcp, ok := listener.Addr().(*net.TCPAddr); !i.protected() && (!o.dev || !ok || !tcp.IP.IsLoopback()) {
		listener.Close()
		return nil, nil, errors.New("--compute-ingest-listen without TLS or collector authentication needs --allow-insecure-local and a loopback address")
	}
	c := newComputeIngest(b, auth)
	c.addr = listener.Addr()
	if reloader != nil {
		listener = tls.NewListener(listener, &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: reloader.configForClient})
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := runHTTPServer(ctx, listener, c.server()); err != nil {
			log.Printf("the compute ingest stopped: %v", err)
		}
	}()
	return c, func() { cancel(); <-done }, nil
}

func (c *computeIngest) server() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+computeSamplesPath, c.serveSamples)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (c *computeIngest) serveSamples(w http.ResponseWriter, r *http.Request) {
	select {
	case c.requests <- struct{}{}:
		defer func() { <-c.requests }()
	default:
		http.Error(w, "too many requests in progress", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ingestTimeout)
	defer cancel()
	node, err := c.auth.verify(ctx, r.Header)
	if status.Code(err) == codes.Unauthenticated {
		http.Error(w, "invalid collector credential", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "cannot check the collector credential", http.StatusServiceUnavailable)
		return
	}
	samples, err := decodeSamples(http.MaxBytesReader(w, r.Body, maxIngestBody))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "the body is too large", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, errTooManySamples) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Error(w, "invalid sample batch", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c.ingest(ctx, node, samples))
}

var errTooManySamples = fmt.Errorf("a batch holds at most %d samples", maxIngestSamples)

// decodeSamples reads a computeSampleBatch one sample at a time, so a small body
// with many empty samples cannot use much memory (MESH-12).
func decodeSamples(in io.Reader) ([]RawComputeSample, error) {
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	want := func(tokens ...json.Token) error {
		for _, token := range tokens {
			if got, err := dec.Token(); err != nil {
				return err
			} else if got != token {
				return fmt.Errorf("got %v, want %v", got, token)
			}
		}
		return nil
	}
	if err := want(json.Delim('{'), "samples", json.Delim('[')); err != nil {
		return nil, err
	}
	samples := make([]RawComputeSample, 0, maxIngestSamples)
	for dec.More() {
		if len(samples) == maxIngestSamples {
			return nil, errTooManySamples
		}
		var s RawComputeSample
		if err := dec.Decode(&s); err != nil {
			return nil, err
		}
		samples = append(samples, s)
	}
	// The object has no other field, and no second list.
	if err := want(json.Delim(']'), json.Delim('}')); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("unexpected data after the JSON object")
	} else if err != io.EOF {
		return nil, err
	}
	return samples, nil
}

// valid checks one sample on its own. node is "" when the credential names none.
func (s *RawComputeSample) valid(node string, now time.Time) bool {
	return validNodeName(s.NodeName) && (node == "" || s.NodeName == node) &&
		opaqueID(s.PodUID) && opaqueID(s.ActorUID) && s.LeafInode != 0 &&
		(s.WorkingSetBytes == nil || *s.WorkingSetBytes <= maxMemoryBytes) && (s.MemoryPeakBytes == nil || *s.MemoryPeakBytes <= maxMemoryBytes) &&
		// A time in the future would stop the integration until it passes.
		s.ObservedUnixMs > 0 && s.ObservedUnixMs <= now.Add(maxBindAge).UnixMilli()
}

// canBind reports whether the live actor can identify the activation of a new
// leaf from this sample.
func (s *RawComputeSample) canBind(now time.Time) bool {
	return s.ObservedUnixMs >= now.Add(-maxBindAge).UnixMilli()
}

// leafReport names a leaf and the node that reports it. Another node can name
// the same leaf, so the end of a leaf counts only for the node that reports it.
type leafReport struct {
	key  incarnationKey
	node string
}

func (s *RawComputeSample) report() leafReport { return leafReport{s.key(), s.NodeName} }

// leafUpdate holds the accepted samples of one leaf in a batch.
type leafUpdate struct {
	key     incarnationKey
	inc     *incarnation
	samples []int  // indexes
	rev     uint64 // of the totals for the meter
}

func (c *computeIngest) ingest(ctx context.Context, node string, samples []RawComputeSample) computeSampleReply {
	now := c.now()
	results := make([]sampleResult, len(samples))
	// ending holds the leaves with a final sample in this batch. Such a leaf gets
	// no binding, because the actor can already run its next activation.
	ending := make(map[leafReport]bool)
	for i := range samples {
		if s := &samples[i]; !s.valid(node, now) {
			results[i] = sampleRejected
		} else if s.Final {
			ending[s.report()] = true
		}
	}
	found := c.resolve(ctx, samples, results, ending, now)

	// A counter is cumulative, so the meter needs only the last state of each
	// leaf in the batch.
	touched := make(map[incarnationKey]*leafUpdate)
	var order []*leafUpdate
	c.mu.Lock()
	for i := range samples {
		s := &samples[i]
		if results[i] == sampleRejected {
			continue
		}
		key := s.key()
		report := s.report()
		inc := c.bindings[key]
		if inc != nil {
			if inc.nodeName != s.NodeName {
				results[i] = sampleRejected
				continue
			}
		} else {
			if c.isRetired(report, now) {
				results[i] = sampleAmbiguous
				continue
			}
			if ending[report] {
				// Record a node-scoped tombstone even for an unbound final so a
				// delayed non-final sample for this inode cannot bind to a
				// successor activation in the same pod.
				c.recordRetired(report, now)
				results[i] = sampleAmbiguous
				continue
			}
			if !s.canBind(now) {
				results[i] = sampleAmbiguous
				continue
			}
			if inc, results[i] = c.bind(key, s, found[key], now); inc == nil {
				continue
			}
		}
		inc.add(s, now)
		u := touched[key]
		if u == nil {
			u = &leafUpdate{key: key, inc: inc}
			touched[key] = u
			order = append(order, u)
		}
		u.samples = append(u.samples, i)
	}
	totals := make([]ComputeSample, 0, len(order))
	for _, u := range order {
		u.rev = u.inc.rev
		totals = append(totals, c.total(u.key, u.inc))
	}
	c.mu.Unlock()

	if err := c.meter.EmitComputeSamples(ctx, totals); err != nil {
		log.Printf("the meter did not take %d compute samples (%s)", len(totals), status.Code(err))
		// The bindings stay, so the collector can send a final sample again.
		for _, u := range order {
			for _, i := range u.samples {
				results[i] = sampleError
			}
		}
	} else {
		c.mu.Lock()
		for _, u := range order {
			// With a newer revision, the meter does not have all usage yet. The
			// request that added it retires the leaf.
			if u.inc.ended && u.inc.rev == u.rev && c.bindings[u.key] == u.inc {
				c.retire(u.key, u.inc.nodeName, now)
			}
		}
		c.mu.Unlock()
	}

	var n [sampleResults]int
	var reply computeSampleReply
	for i, result := range results {
		n[result]++
		if result == sampleError {
			reply.Retry = append(reply.Retry, i)
		}
	}
	for result, count := range n {
		c.counts[result].Add(uint64(count))
	}
	reply.Accepted, reply.Ambiguous, reply.Rejected, reply.Error = n[sampleAccepted], n[sampleAmbiguous], n[sampleRejected], n[sampleError]
	return reply
}

type actorLookup struct {
	actor ateActor
	err   error
}

// resolve reads the live actor of each leaf that can get a binding.
func (c *computeIngest) resolve(ctx context.Context, samples []RawComputeSample, results []sampleResult, ending map[leafReport]bool, now time.Time) map[incarnationKey]*actorLookup {
	found := make(map[incarnationKey]*actorLookup)
	c.mu.Lock()
	c.expireRetired(now)
	for i := range samples {
		s := &samples[i]
		if results[i] == sampleRejected || ending[s.report()] || !s.canBind(now) {
			continue
		}
		if key := s.key(); c.bindings[key] == nil && !c.isRetired(s.report(), now) {
			found[key] = &actorLookup{}
		}
	}
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	var group errgroup.Group
	group.SetLimit(maxActorLookups)
	for key, result := range found {
		group.Go(func() error {
			select {
			case c.lookups <- struct{}{}:
				defer func() { <-c.lookups }()
			case <-ctx.Done():
				result.err = ctx.Err()
				return nil
			}
			ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			result.actor, result.err = c.lookup(ctx, key.actorUID)
			return nil
		})
	}
	_ = group.Wait()
	return found
}

// bind needs mu. It returns nil and the result of the sample when the live
// actor does not prove which activation runs in the leaf.
func (c *computeIngest) bind(key incarnationKey, s *RawComputeSample, found *actorLookup, now time.Time) (*incarnation, sampleResult) {
	if found == nil {
		return nil, sampleError // the binding expired after resolve
	}
	if code := status.Code(found.err); code == codes.NotFound || code == codes.PermissionDenied {
		return nil, sampleAmbiguous
	}
	if found.err != nil {
		return nil, sampleError
	}
	a := found.actor
	zone := c.zones[a.space]
	if !a.running() || a.workerPodUID != key.podUID || a.nodeName == "" || a.nodeName != s.NodeName || a.activation() == "" || zone == "" {
		return nil, sampleAmbiguous
	}
	c.prune(now)
	if len(c.bindings) >= maxIncarnations {
		return nil, sampleError
	}
	inc := &incarnation{
		nodeName: s.NodeName, atespace: a.space, zone: zone, activationID: a.activation(),
		// One atespace can use more than one pool, so the pool of the worker is first.
		poolClass:      cmp.Or(a.workerPool, c.pools[a.space].Pool, zone),
		prevObservedMs: s.ObservedUnixMs, lastSeen: now,
	}
	c.bindings[key] = inc
	return inc, sampleAccepted
}

// prune needs mu. It scans the map at most once each minute.
func (c *computeIngest) prune(now time.Time) {
	if now.Before(c.nextPrune) {
		return
	}
	c.nextPrune = now.Add(time.Minute)
	for key, inc := range c.bindings {
		if now.Sub(inc.lastSeen) >= incarnationIdle {
			delete(c.bindings, key)
		}
	}
	if len(c.bindings) >= maxIncarnations {
		log.Printf("the compute ingest is full with %d leaves; new leaves are not metered", maxIncarnations)
	}
}

// recordRetired needs mu. It stores a node-scoped tombstone without touching
// active bindings.
func (c *computeIngest) recordRetired(report leafReport, now time.Time) {
	c.expireRetired(now)
	if _, exists := c.retired[report]; exists {
		return
	}
	if len(c.retiredOrder) >= maxIncarnations {
		c.forgetOldestRetired()
	}
	c.retired[report] = now
	c.retiredOrder = append(c.retiredOrder, report)
}

// retire needs mu. It replaces the binding of an ended leaf with a tombstone.
func (c *computeIngest) retire(key incarnationKey, nodeName string, now time.Time) {
	delete(c.bindings, key)
	c.recordRetired(leafReport{key: key, node: nodeName}, now)
}

// expireRetired needs mu.
func (c *computeIngest) expireRetired(now time.Time) {
	for len(c.retiredOrder) > 0 && now.Sub(c.retired[c.retiredOrder[0]]) >= retiredTTL {
		c.forgetOldestRetired()
	}
}

func (c *computeIngest) forgetOldestRetired() {
	delete(c.retired, c.retiredOrder[0])
	c.retiredOrder = c.retiredOrder[1:]
}

func (c *computeIngest) isRetired(report leafReport, now time.Time) bool {
	t, ok := c.retired[report]
	return ok && now.Sub(t) < retiredTTL
}

// total needs mu. The session and user stay absent, because a host cannot know
// them.
func (c *computeIngest) total(key incarnationKey, inc *incarnation) ComputeSample {
	total := ComputeSample{
		ActorUID: key.actorUID, ActivationID: inc.activationID, PoolClass: inc.poolClass,
		Subjects: []*meshv1.Subject{{Kind: "tenant", Id: c.tenant}, {Kind: "atespace", Id: inc.atespace}, {Kind: "zone", Id: inc.zone}},
		WallSec:  uint64(inc.wallSecAccum), CPUMs: inc.maxCPUMs, MemoryMiBSec: uint64(inc.memMiBSecAccum),
	}
	if inc.hasPeak {
		peak := inc.maxPeakMiB
		total.MemoryPeakMiB = &peak
	}
	return total
}

// writeMetrics has one series for each result. No label names an actor or a
// node (MESH-11).
func (c *computeIngest) writeMetrics(body *bytes.Buffer) {
	const name = computeSamplesMetric
	fmt.Fprintf(body, "# HELP %s Raw compute samples of the cgroup collectors by result.\n# TYPE %s counter\n", name, name)
	for result, label := range sampleResultNames {
		fmt.Fprintf(body, "%s{result=\"%s\"} %d\n", name, label, c.counts[result].Load())
	}
}

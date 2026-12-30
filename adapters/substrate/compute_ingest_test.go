package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// usageMeter keeps the events that it accepts.
type usageMeter struct {
	meshv1.UnimplementedMeterServiceServer
	mu     sync.Mutex
	events []*meshv1.UsageEvent
	err    error
}

func (m *usageMeter) EmitUsage(_ context.Context, req *meshv1.EmitUsageRequest) (*meshv1.EmitUsageResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	m.events = append(m.events, req.UsageEvents...)
	return &meshv1.EmitUsageResponse{}, nil
}

func (m *usageMeter) take() []*meshv1.UsageEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	events := m.events
	m.events = nil
	return events
}

func (m *usageMeter) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

// ingestTest joins an ingest to a fake ATE and meter. clock is in milliseconds.
type ingestTest struct {
	*computeIngest
	t     *testing.T
	ate   *fakeControl
	sink  *usageMeter
	clock atomic.Int64
}

func newIngestTest(t *testing.T) *ingestTest {
	t.Helper()
	b, f := setup(t, running)
	b.cfg.PoolMap = map[string]poolRef{"dev": webPool}
	x := &ingestTest{t: t, ate: f, sink: &usageMeter{}}
	x.clock.Store(1_999_999_000_000)
	b.now = func() time.Time { return time.UnixMilli(x.clock.Load()) }
	srv := grpc.NewServer()
	meshv1.RegisterMeterServiceServer(srv, x.sink)
	b.meter = &computeMeter{tenant: "team", client: meshv1.NewMeterServiceClient(dialTest(t, serveGRPC(t, srv), insecure.NewCredentials()))}
	x.computeIngest = newComputeIngest(b, collectorAuth{})
	x.run("pod-1", "act-1")
	return x
}

// run moves the actor to a new activation. An empty pod suspends it.
func (x *ingestTest) run(pod, activation string) {
	x.ate.mu.Lock()
	defer x.ate.mu.Unlock()
	a := x.ate.actors["worker"]
	a.Metadata.Version++
	a.Status = &ateapi.ActorStatus{State: suspended}
	if pod != "" {
		a.Status = &ateapi.ActorStatus{State: running, WorkerAssignment: &ateapi.WorkerAssignment{NodeName: "n1", WorkerPodUid: pod, ActorActivationUid: activation}}
	}
}

func (x *ingestTest) sample(inode uint64) RawComputeSample {
	return RawComputeSample{
		NodeName: "n1", PodUID: "pod-1", LeafInode: inode, ActorUID: "u1", CPUMs: 10, WorkingSetBytes: new(uint64(mib)), ObservedUnixMs: x.clock.Load(),
	}
}

func (x *ingestTest) send(samples ...RawComputeSample) computeSampleReply {
	return x.ingest(x.t.Context(), "", samples)
}

func (x *ingestTest) change(f func(*ateapi.ActorStatus)) {
	x.ate.mu.Lock()
	defer x.ate.mu.Unlock()
	a := x.ate.actors["worker"]
	a.Metadata.Version++
	f(a.Status)
}

// want sends one sample and returns the event that the meter got, if any.
func (x *ingestTest) want(result sampleResult, s RawComputeSample) *meshv1.UsageEvent {
	x.t.Helper()
	before := x.counts[result].Load()
	x.send(s)
	if x.counts[result].Load() != before+1 {
		x.t.Fatalf("sample %+v: not %s", s, sampleResultNames[result])
	}
	events := x.sink.take()
	if want := map[bool]int{true: 1}[result == sampleAccepted]; len(events) != want {
		x.t.Fatalf("got events %v, want %d", events, want)
	}
	if len(events) == 0 {
		return nil
	}
	return events[0]
}

func TestIngestAttribution(t *testing.T) {
	x := newIngestTest(t)
	e := x.want(sampleAccepted, x.sample(1))
	u := e.GetInfra()
	subjects := fmt.Sprint(e.Subjects[0].Kind, e.Subjects[0].Id, e.Subjects[1].Kind, e.Subjects[1].Id, e.Subjects[2].Kind, e.Subjects[2].Id)
	if e.ActorUid != "u1" || e.ActivationId != "act-1" || e.SessionId != "" || e.TraceId != "" || len(e.Subjects) != 3 ||
		subjects != fmt.Sprint("tenant", "team", "atespace", "dev", "zone", "coder") {
		t.Fatalf("event %v", e)
	}
	// The first sample has no earlier one, so it has CPU time but no integral.
	if u.CpuMs != 10 || u.WallSec != 0 || u.MemoryMibSec != 0 || u.PoolClass != "web" || u.MemoryPeakMib != nil {
		t.Fatalf("usage %v", u)
	}
	// Without a pool, the zone is the class.
	pools := x.pools
	x.pools = nil
	if e := x.want(sampleAccepted, x.sample(2)); e.GetInfra().PoolClass != "coder" {
		t.Fatalf("usage %v", e)
	}
	// The pool of the worker has precedence, because an atespace can use more
	// than one pool.
	x.pools = pools
	x.change(func(s *ateapi.ActorStatus) { s.WorkerAssignment.WorkerPool = "kvm" })
	if e := x.want(sampleAccepted, x.sample(3)); e.GetInfra().PoolClass != "kvm" {
		t.Fatalf("usage %v", e)
	}
}

func TestIngestVerifiesTheNode(t *testing.T) {
	x := newIngestTest(t)
	node := func(assignment, assigned string) {
		x.change(func(s *ateapi.ActorStatus) { s.WorkerAssignment.NodeName, s.AssignedNode = assignment, assigned })
	}
	for _, tc := range [][2]string{{"", ""}, {"n2", ""}, {"", "n2"}, {"n2", "n1"}} {
		node(tc[0], tc[1])
		x.want(sampleAmbiguous, x.sample(1))
	}
	// The final sample of another node does not end the leaf.
	stranger := x.sample(1)
	stranger.NodeName, stranger.Final = "n2", true
	node("", "n1")
	if reply := x.send(stranger, x.sample(1)); reply.Ambiguous != 1 || reply.Accepted != 1 {
		t.Fatalf("reply %+v", reply)
	}
	x.sink.take()
	x.want(sampleRejected, stranger)
	s1 := x.sample(1)
	if len(x.bindings) != 1 || x.isRetired(s1.report(), x.now()) {
		t.Fatalf("another node ended the leaf: %v, %v", x.bindings, x.retired)
	}
	x.want(sampleAccepted, x.sample(1))
}

func TestIngestIntegratesMemory(t *testing.T) {
	x := newIngestTest(t)
	x.want(sampleAccepted, x.sample(1))
	tick := func(ms int64, change func(*RawComputeSample)) *meshv1.InfraUsage {
		t.Helper()
		x.clock.Add(ms)
		s := x.sample(1)
		if change != nil {
			change(&s)
		}
		return x.want(sampleAccepted, s).GetInfra()
	}
	want := func(u *meshv1.InfraUsage, wall, memory, cpu uint64) {
		t.Helper()
		if u.WallSec != wall || u.MemoryMibSec != memory || u.CpuMs != cpu {
			t.Fatalf("got %v, want wall %d, memory %d, CPU %d", u, wall, memory, cpu)
		}
	}
	half := func(s *RawComputeSample) { s.WorkingSetBytes = new(uint64(mib / 2)) }
	// 0.5 MiB for 1.5 s is 0.75 MiB s, so the parts of a unit must add up.
	want(tick(1500, half), 1, 0, 10)
	want(tick(1500, half), 3, 1, 10)
	want(tick(1000, half), 4, 2, 10)
	// A long gap adds 60 s at most.
	want(tick(600_000, func(s *RawComputeSample) { s.CPUMs = 50 }), 64, 62, 50)
	// A replay and an old sample add nothing, and no counter goes down.
	want(tick(0, nil), 64, 62, 50)
	want(tick(0, func(s *RawComputeSample) { s.ObservedUnixMs -= 5000; s.CPUMs = 1 }), 64, 62, 50)

	// The peak stays absent until the kernel reports one, and rounds up.
	peak := func(bytes uint64) *uint64 {
		return tick(0, func(s *RawComputeSample) { s.MemoryPeakBytes = &bytes }).MemoryPeakMib
	}
	for _, tc := range [][2]uint64{{0, 0}, {1, 1}, {3 * mib, 3}, {3*mib + 1, 4}, {mib, 4}} {
		if got := peak(tc[0]); got == nil || *got != tc[1] {
			t.Fatalf("peak of %d bytes: %v, want %d", tc[0], got, tc[1])
		}
	}
	if got := tick(0, nil).MemoryPeakMib; got == nil || *got != 4 {
		t.Fatalf("the peak was lost: %v", got)
	}
}

func TestIngestCountsCPUWithoutMemory(t *testing.T) {
	x := newIngestTest(t)
	tick := func(cpu uint64, change func(*RawComputeSample)) *meshv1.InfraUsage {
		t.Helper()
		x.clock.Add(10_000)
		s := x.sample(1)
		s.CPUMs = cpu
		change(&s)
		return x.want(sampleAccepted, s).GetInfra()
	}
	none := func(s *RawComputeSample) { s.WorkingSetBytes = nil }
	tick(10, none)
	if u := tick(20, none); u.CpuMs != 20 || u.WallSec != 10 || u.MemoryMibSec != 0 || u.MemoryPeakMib != nil {
		t.Fatalf("usage %v", u)
	}
	// Memory counts from the first reading, and a later gap keeps the total.
	if u := tick(30, func(s *RawComputeSample) { s.MemoryPeakBytes = new(uint64(3 * mib)) }); u.CpuMs != 30 || u.WallSec != 20 || u.MemoryMibSec != 10 {
		t.Fatalf("usage %v", u)
	}
	if u := tick(40, none); u.CpuMs != 40 || u.WallSec != 30 || u.MemoryMibSec != 10 || u.GetMemoryPeakMib() != 3 {
		t.Fatalf("usage %v", u)
	}
}

func TestIngestBatchTotals(t *testing.T) {
	x := newIngestTest(t)
	first, second, last := x.sample(1), x.sample(1), x.sample(1)
	first.ObservedUnixMs -= 4000
	second.ObservedUnixMs -= 2000
	last.CPUMs = 99
	if reply := x.send(first, second, last); reply.Accepted != 3 || reply.Retry != nil {
		t.Fatalf("reply %+v", reply)
	}
	// One event holds the totals of the three samples.
	events := x.sink.take()
	if len(events) != 1 || events[0].GetInfra().MemoryMibSec != 4 || events[0].GetInfra().CpuMs != 99 {
		t.Fatalf("events %v", events)
	}
}

func TestIngestKeepsTheActivationOfALeaf(t *testing.T) {
	x := newIngestTest(t)
	wantActivation := func(inode uint64, final bool, want string) {
		t.Helper()
		s := x.sample(inode)
		s.Final = final
		if e := x.want(sampleAccepted, s); e.ActivationId != want {
			t.Fatalf("leaf %d counted for %q, want %q", inode, e.ActivationId, want)
		}
	}
	wantActivation(1, false, "act-1")
	x.run("", "")
	wantActivation(1, false, "act-1")
	x.run("pod-1", "act-2")
	wantActivation(1, false, "act-1")
	wantActivation(2, false, "act-2")
	wantActivation(1, true, "act-1")
	wantActivation(2, false, "act-2")
	if len(x.bindings) != 1 {
		t.Fatalf("%d bindings after the final sample", len(x.bindings))
	}

	// The live actor must never explain a leaf that ended, or an old sample.
	final := x.sample(1)
	final.Final = true
	x.want(sampleAmbiguous, final)
	old := x.sample(3)
	old.ObservedUnixMs -= maxBindAge.Milliseconds() + 1
	x.want(sampleAmbiguous, old)
	running := x.sample(3)
	final = running
	final.Final = true
	if reply := x.send(running, final); reply.Ambiguous != 2 || len(x.sink.take()) != 0 {
		t.Fatalf("an ended leaf got a binding: %+v", reply)
	}
}

// A delayed sample of an ended leaf must not count for the next activation of
// the actor in the same pod.
func TestIngestNeverBindsARetiredLeaf(t *testing.T) {
	x := newIngestTest(t)
	delayed := x.sample(100)
	x.want(sampleAccepted, x.sample(100))
	final := x.sample(100)
	final.Final = true
	if e := x.want(sampleAccepted, final); e.ActivationId != "act-1" {
		t.Fatalf("event %v", e)
	}
	x.run("pod-1", "act-2")

	lookup, lookups := x.lookup, 0
	x.lookup = func(ctx context.Context, id string) (ateActor, error) {
		lookups++
		return lookup(ctx, id)
	}
	x.want(sampleAmbiguous, delayed)
	x.want(sampleAmbiguous, final)
	if lookups != 0 || len(x.bindings) != 0 {
		t.Fatalf("a retired leaf made %d lookups and %d bindings", lookups, len(x.bindings))
	}
	if e := x.want(sampleAccepted, x.sample(200)); e.ActivationId != "act-2" {
		t.Fatalf("event %v", e)
	}
	x.want(sampleAmbiguous, delayed)

	x.clock.Add(retiredTTL.Milliseconds())
	x.want(sampleAmbiguous, delayed) // too old to bind
	if len(x.retired) != 0 || len(x.retiredOrder) != 0 {
		t.Fatalf("%d tombstones after %s", len(x.retired), retiredTTL)
	}
}

// The final sample can retire a leaf while another request looks up its actor.
func TestIngestRetiresDuringALookup(t *testing.T) {
	x := newIngestTest(t)
	delayed := x.sample(1)
	x.lookup = func(context.Context, string) (ateActor, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.retire(delayed.key(), delayed.NodeName, x.now())
		return ateActor{space: "dev", state: running, workerPodUID: "pod-1", nodeName: "n1", activationUID: "act-2"}, nil
	}
	x.want(sampleAmbiguous, delayed)
}

func TestIngestBoundsTombstones(t *testing.T) {
	x := newIngestTest(t)
	key := func(i int) incarnationKey { return incarnationKey{"pod", uint64(i), "a"} }
	for i := range maxIncarnations + 2 {
		x.retire(key(i), "n1", x.now())
	}
	if len(x.retired) != maxIncarnations || len(x.retiredOrder) != maxIncarnations || x.isRetired(leafReport{key(1), "n1"}, x.now()) || !x.isRetired(leafReport{key(2), "n1"}, x.now()) {
		t.Fatalf("%d tombstones, %d in order", len(x.retired), len(x.retiredOrder))
	}
}

// blockingMeter gives the test control over the end of each call.
type blockingMeter struct {
	meshv1.MeterServiceClient
	calls chan chan error
}

func (m blockingMeter) EmitUsage(context.Context, *meshv1.EmitUsageRequest, ...grpc.CallOption) (*meshv1.EmitUsageResponse, error) {
	end := make(chan error)
	m.calls <- end
	return &meshv1.EmitUsageResponse{}, <-end
}

// An update during the delivery of the final sample keeps the leaf until the
// meter has that update too.
func TestIngestKeepsAnUpdateDuringFinalization(t *testing.T) {
	x := newIngestTest(t)
	x.want(sampleAccepted, x.sample(1))
	calls := make(chan chan error)
	x.meter = &computeMeter{tenant: "team", client: blockingMeter{calls: calls}}
	send := func(s RawComputeSample) (end chan error, reply chan computeSampleReply) {
		reply = make(chan computeSampleReply, 1)
		go func() { reply <- x.send(s) }()
		return <-calls, reply
	}
	final, late := x.sample(1), x.sample(1)
	final.Final, late.CPUMs = true, 99

	endFinal, finalReply := send(final)
	endLate, lateReply := send(late)
	endFinal <- nil
	if reply := <-finalReply; reply.Accepted != 1 {
		t.Fatalf("final: %+v", reply)
	}
	if inc := x.bindings[final.key()]; inc == nil || inc.maxCPUMs != 99 || x.isRetired(final.report(), x.now()) {
		t.Fatalf("the update was lost: %+v", inc)
	}
	endLate <- nil
	if reply := <-lateReply; reply.Accepted != 1 {
		t.Fatalf("late: %+v", reply)
	}
	if len(x.bindings) != 0 || !x.isRetired(final.report(), x.now()) {
		t.Fatal("the leaf did not retire")
	}
}

func TestIngestRefusesAmbiguousActors(t *testing.T) {
	x := newIngestTest(t)
	other := x.sample(1)
	other.PodUID = "pod-2"
	x.want(sampleAmbiguous, other)
	unknown := x.sample(1)
	unknown.ActorUID = "u9"
	x.want(sampleAmbiguous, unknown)
	for _, state := range []ateapi.ActorState{
		suspended, ateapi.ActorState_ACTOR_STATE_RESUMING, ateapi.ActorState_ACTOR_STATE_SUSPENDING, ateapi.ActorState_ACTOR_STATE_CRASHED,
	} {
		x.change(func(s *ateapi.ActorStatus) { s.State = state })
		x.want(sampleAmbiguous, x.sample(1))
	}
	if len(x.bindings) != 0 {
		t.Fatalf("bindings %v", x.bindings)
	}
	// The same leaf can bind when the actor runs.
	x.run("pod-1", "act-2")
	x.want(sampleAccepted, x.sample(1))
}

func TestIngestRejectsInvalidSamples(t *testing.T) {
	x := newIngestTest(t)
	huge := uint64(maxMemoryBytes + 1)
	for name, change := range map[string]func(*RawComputeSample){
		"no node":        func(s *RawComputeSample) { s.NodeName = "" },
		"node path":      func(s *RawComputeSample) { s.NodeName = "a/b" },
		"node space":     func(s *RawComputeSample) { s.NodeName = "n 1" },
		"long node":      func(s *RawComputeSample) { s.NodeName = strings.Repeat("n", 254) },
		"no pod":         func(s *RawComputeSample) { s.PodUID = "" },
		"pod path":       func(s *RawComputeSample) { s.PodUID = "a/b" },
		"no inode":       func(s *RawComputeSample) { s.LeafInode = 0 },
		"no actor":       func(s *RawComputeSample) { s.ActorUID = "" },
		"actor with PII": func(s *RawComputeSample) { s.ActorUID = "user@example.com" },
		"no time":        func(s *RawComputeSample) { s.ObservedUnixMs = 0 },
		"future":         func(s *RawComputeSample) { s.ObservedUnixMs += maxBindAge.Milliseconds() + 1 },
		"huge memory":    func(s *RawComputeSample) { s.WorkingSetBytes = &huge },
		"huge peak":      func(s *RawComputeSample) { s.MemoryPeakBytes = &huge },
	} {
		s := x.sample(1)
		change(&s)
		t.Run(name, func(t *testing.T) { x.want(sampleRejected, s) })
	}
	// A leaf stays on its node.
	x.want(sampleAccepted, x.sample(1))
	moved := x.sample(1)
	moved.NodeName = "n2"
	x.want(sampleRejected, moved)
}

func TestIngestRetriesFailures(t *testing.T) {
	x := newIngestTest(t)
	x.ate.mu.Lock()
	x.ate.getErr = status.Error(codes.Unavailable, "ATE is down")
	x.ate.mu.Unlock()
	x.want(sampleError, x.sample(1))
	x.ate.mu.Lock()
	x.ate.getErr = nil
	x.ate.mu.Unlock()
	x.want(sampleAccepted, x.sample(1))

	x.clock.Add(10_000)
	x.sink.fail(status.Error(codes.Unavailable, "the meter is down"))
	final, bad := x.sample(1), x.sample(1)
	final.Final, bad.LeafInode = true, 0
	if reply := x.send(bad, final); reply.Error != 1 || reply.Rejected != 1 || len(reply.Retry) != 1 || reply.Retry[0] != 1 {
		t.Fatalf("reply %+v", reply)
	}
	// The leaf keeps its totals until the meter has them.
	x.sink.fail(nil)
	x.run("pod-1", "act-2")
	if e := x.want(sampleAccepted, final); e.ActivationId != "act-1" || e.GetInfra().MemoryMibSec != 10 {
		t.Fatalf("retried event %v", e)
	}
	if len(x.bindings) != 0 {
		t.Fatal("the final sample kept its binding")
	}
}

func TestIngestForgetsIdleLeaves(t *testing.T) {
	x := newIngestTest(t)
	for i := range uint64(maxIncarnations) {
		x.bindings[incarnationKey{"pod", i, "a"}] = &incarnation{lastSeen: x.now()}
	}
	x.want(sampleError, x.sample(1))
	x.clock.Add(incarnationIdle.Milliseconds())
	x.want(sampleAccepted, x.sample(1))
	if len(x.bindings) != 1 {
		t.Fatalf("%d bindings", len(x.bindings))
	}
}

func TestIngestBoundsActorLookups(t *testing.T) {
	x := newIngestTest(t)
	var active, most, calls atomic.Int64
	x.lookup = func(context.Context, string) (ateActor, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		calls.Add(1)
		time.Sleep(time.Millisecond)
		return ateActor{}, notFound
	}
	var wg sync.WaitGroup
	for request := range 4 {
		wg.Go(func() {
			var samples []RawComputeSample
			for i := range 20 {
				s := x.sample(1)
				s.ActorUID = fmt.Sprintf("a%d-%d", request, i)
				samples = append(samples, s, s)
			}
			if reply := x.send(samples...); reply.Ambiguous != 40 {
				t.Errorf("reply %+v", reply)
			}
		})
	}
	wg.Wait()
	// The two samples of a leaf need one lookup.
	if most.Load() > maxActorLookups || calls.Load() != 80 {
		t.Fatalf("%d lookups at once, %d in total", most.Load(), calls.Load())
	}
}

func TestIngestIsSafeForConcurrentUse(t *testing.T) {
	x := newIngestTest(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 20 {
				s := x.sample(uint64(i%3) + 1)
				s.Final = i%7 == 6
				x.send(s)
				x.writeMetrics(&bytes.Buffer{})
			}
		})
	}
	wg.Wait()
	var total uint64
	for i := range x.counts {
		total += x.counts[i].Load()
	}
	if total != 160 || x.counts[sampleError].Load() != 0 || x.counts[sampleRejected].Load() != 0 {
		t.Fatalf("%d samples counted", total)
	}
}

type brokenReader struct{ t *testing.T }

func (r brokenReader) Read([]byte) (int, error) {
	r.t.Error("read past the sample limit")
	return 0, io.ErrUnexpectedEOF
}

type fakeServiceVerifier func(raw string) (serviceCaller, error)

func (f fakeServiceVerifier) VerifyService(_ context.Context, raw string) (serviceCaller, error) {
	return f(raw)
}

func TestIngestHTTP(t *testing.T) {
	x := newIngestTest(t)
	handler := x.server().Handler
	post := func(body io.Reader, credentials ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, computeSamplesPath, body)
		for _, credential := range credentials {
			r.Header.Add("Authorization", credential)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	batch := func(samples ...RawComputeSample) io.Reader {
		raw, err := json.Marshal(computeSampleBatch{samples})
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(raw)
	}
	wantReply := func(w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("got %d %s, want %s", w.Code, w.Body, want)
		}
	}
	const accepted, rejected = `{"accepted":1,"ambiguous":0,"rejected":0,"error":0}`, `{"accepted":0,"ambiguous":0,"rejected":1,"error":0}`

	unknown := make([]RawComputeSample, maxIngestSamples)
	wantReply(post(batch(unknown...)), `{"accepted":0,"ambiguous":0,"rejected":256,"error":0}`)
	for name, tc := range map[string]struct {
		body io.Reader
		code int
	}{
		"too many samples": {batch(append(unknown, RawComputeSample{})...), http.StatusBadRequest},
		"many empty":       {strings.NewReader(`{"samples":[` + strings.Repeat("{},", 300_000) + `{}]}`), http.StatusBadRequest},
		// The decoder must not read the body after the start of sample 257.
		"sample 257":       {io.MultiReader(strings.NewReader(`{"samples":[`+strings.Repeat("{},", maxIngestSamples)+`{`), brokenReader{t}), http.StatusBadRequest},
		"top-level field":  {strings.NewReader(`{"samples":[],"tenant_id":"t"}`), http.StatusBadRequest},
		"first field":      {strings.NewReader(`{"tenant_id":"t","samples":[]}`), http.StatusBadRequest},
		"second list":      {strings.NewReader(`{"samples":[],"samples":[]}`), http.StatusBadRequest},
		"no list":          {strings.NewReader(`{"samples":{}}`), http.StatusBadRequest},
		"open list":        {strings.NewReader(`{"samples":[{}`), http.StatusBadRequest},
		"body too large":   {strings.NewReader(`{"samples":[` + strings.Repeat(" ", maxIngestBody) + `]}`), http.StatusRequestEntityTooLarge},
		"unknown field":    {strings.NewReader(`{"samples":[{"tenant_id":"t"}]}`), http.StatusBadRequest},
		"negative counter": {strings.NewReader(`{"samples":[{"cpu_ms":-1}]}`), http.StatusBadRequest},
		"two objects":      {strings.NewReader(`{"samples":[]}{}`), http.StatusBadRequest},
		"empty body":       {strings.NewReader(""), http.StatusBadRequest},
	} {
		if w := post(tc.body); w.Code != tc.code {
			t.Errorf("%s: got %d, want %d", name, w.Code, tc.code)
		}
	}
	if w := httpGet(handler, http.MethodGet, computeSamplesPath); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", w.Code)
	}
	if w := httpGet(handler, http.MethodGet, "/healthz"); w.Code != http.StatusOK {
		t.Errorf("healthz: %d", w.Code)
	}

	x.auth = collectorAuth{token: "static", verifier: fakeServiceVerifier(func(raw string) (serviceCaller, error) {
		switch raw {
		case "node-1":
			return serviceCaller{nodeName: "n1"}, nil
		case "node-2":
			return serviceCaller{nodeName: "n2"}, nil
		case "no-node":
			return serviceCaller{}, nil
		case "bad-node":
			return serviceCaller{nodeName: "n 1"}, nil
		case "api-down":
			return serviceCaller{}, status.Error(codes.Unavailable, "down")
		}
		return serviceCaller{}, status.Error(codes.Unauthenticated, "invalid")
	})}
	for _, token := range []string{"static", "node-1"} {
		wantReply(post(batch(x.sample(1)), "Bearer "+token), accepted)
	}
	// A collector can only report the node that its token is bound to.
	wantReply(post(batch(x.sample(1)), "Bearer node-2"), rejected)
	x.sink.take()
	for name, tc := range map[string]struct {
		credentials []string
		code        int
	}{
		"none": {nil, 401}, "wrong": {[]string{"Bearer other"}, 401}, "no scheme": {[]string{"static"}, 401},
		"two": {[]string{"Bearer static", "Bearer static"}, 401}, "API down": {[]string{"Bearer api-down"}, 503},
		"no node": {[]string{"Bearer no-node"}, 401}, "invalid node": {[]string{"Bearer bad-node"}, 401},
	} {
		if w := post(batch(x.sample(1)), tc.credentials...); w.Code != tc.code {
			t.Errorf("credential %s: got %d, want %d", name, w.Code, tc.code)
		}
	}
	if events := x.sink.take(); len(events) != 0 {
		t.Fatalf("an unauthenticated sample reached the meter: %v", events)
	}
	x.auth.verifier = nil
	if w := post(batch(x.sample(1)), "Bearer node-1"); w.Code != http.StatusUnauthorized {
		t.Errorf("without TokenReview: %d", w.Code)
	}

	for range maxIngestRequests {
		x.requests <- struct{}{}
	}
	if w := post(batch(x.sample(1)), "Bearer static"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("busy: %d", w.Code)
	}
}

func TestIngestMetrics(t *testing.T) {
	x := newIngestTest(t)
	d, _ := testDemand(nil)
	metrics := func(accepted, rejected int) string {
		return `# HELP mesh_substrate_compute_samples_total Raw compute samples of the cgroup collectors by result.
# TYPE mesh_substrate_compute_samples_total counter
mesh_substrate_compute_samples_total{result="accepted"} ` + strconv.Itoa(accepted) + `
mesh_substrate_compute_samples_total{result="ambiguous"} 0
mesh_substrate_compute_samples_total{result="rejected"} ` + strconv.Itoa(rejected) + `
mesh_substrate_compute_samples_total{result="error"} 0
`
	}
	check := func(want string) {
		t.Helper()
		// The exact text also proves that no label names an actor or a node.
		if got := httpGet(d.handler(x.writeMetrics), http.MethodGet, "/metrics").Body.String(); !strings.HasSuffix(got, "gauge\n"+want) {
			t.Fatalf("got:\n%s", got)
		}
	}
	check(metrics(0, 0))
	x.send(x.sample(1), x.sample(1), RawComputeSample{})
	check(metrics(2, 1))
}

// An unbound final sample must record a node-scoped tombstone so a delayed
// non-final sample for that inode cannot bind to a successor activation in the
// same pod, while never poisoning a leaf on a different node.
func TestUnboundFinalRetiresLeafAgainstDelayedSample(t *testing.T) {
	x := newIngestTest(t)

	// Final arrives for an unknown leaf (inode 300) before any binding exists.
	final := x.sample(300)
	final.Final = true
	if r := x.send(final); r.Ambiguous != 1 || r.Accepted != 0 {
		t.Fatalf("unbound final = %+v, want ambiguous=1", r)
	}

	// A delayed non-final sample for the same retired (node, pod, inode, actor)
	// arrives within maxBindAge while a successor activation runs in the same pod.
	x.run("pod-1", "act-2")
	delayed := x.sample(300)
	delayed.Final = false
	if r := x.send(delayed); r.Ambiguous != 1 || r.Accepted != 0 {
		t.Fatalf("delayed sample after unbound final = %+v, want ambiguous=1", r)
	}
	if events := x.sink.take(); len(events) != 0 {
		t.Fatalf("retired unbound leaf emitted usage: %v", events)
	}

	// A fresh inode (301) for the successor activation on the same node still binds.
	fresh := x.sample(301)
	if r := x.send(fresh); r.Accepted != 1 {
		t.Fatalf("successor inode = %+v, want accepted=1", r)
	}
	if events := x.sink.take(); len(events) != 1 || events[0].ActivationId != "act-2" {
		t.Fatalf("successor events = %v", events)
	}

	// A tombstone on n1 must not poison inode 300 if the actor runs on n2.
	x.change(func(st *ateapi.ActorStatus) { st.WorkerAssignment.NodeName = "n2" })
	otherNode := x.sample(300)
	otherNode.NodeName = "n2"
	if r := x.send(otherNode); r.Accepted != 1 {
		t.Fatalf("other node sample = %+v, want accepted=1", r)
	}
}

// Actors in atespaces outside this adapter's RBAC (e.g. non-mesh CI pools on
// shared worker nodes) return PermissionDenied from GetActor. Treat them as
// ambiguous without retrying, while keeping Unauthenticated/Unavailable as errors.
func TestIngestTreatsPermissionDeniedAsAmbiguous(t *testing.T) {
	x := newIngestTest(t)

	x.lookup = func(context.Context, string) (ateActor, error) {
		return ateActor{}, status.Error(codes.PermissionDenied, "caller lacks atespace access")
	}
	if r := x.send(x.sample(400)); r.Ambiguous != 1 || r.Error != 0 || len(r.Retry) != 0 {
		t.Fatalf("permission denied = %+v, want ambiguous=1 without retry", r)
	}

	x.lookup = func(context.Context, string) (ateActor, error) {
		return ateActor{}, status.Error(codes.Unauthenticated, "expired token")
	}
	if r := x.send(x.sample(401)); r.Error != 1 || len(r.Retry) != 1 || r.Retry[0] != 0 {
		t.Fatalf("unauthenticated = %+v, want error=1 with retry=[0]", r)
	}
}

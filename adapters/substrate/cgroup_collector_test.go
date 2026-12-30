package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	podA = "0a1b2c3d-1111-2222-3333-0123456789ab"
	podB = "0a1b2c3d-1111-2222-3333-0123456789ac"
)

// fakeCgroups is a cgroup v2 tree of the systemd driver in a normal directory.
type fakeCgroups struct {
	t    *testing.T
	root string
	old  int
}

func newFakeCgroups(t *testing.T) *fakeCgroups {
	f := &fakeCgroups{t: t, root: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(f.root, "kubepods.slice"), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

// leafPath puts podB in the guaranteed class, whose slice has no parent slice.
func (f *fakeCgroups) leafPath(pod, name string) string {
	uid := strings.ReplaceAll(pod, "-", "_")
	parent := "kubepods-burstable.slice/kubepods-burstable-pod" + uid + ".slice"
	if pod == podB {
		parent = "kubepods-pod" + uid + ".slice"
	}
	return filepath.Join(f.root, "kubepods.slice", parent, "cri-containerd-0123.scope", name)
}

type leafFiles struct {
	usageUsec, current, inactive uint64
	peak                         string // empty for a kernel without the file
}

func (f *fakeCgroups) write(pod, actor string, files leafFiles) string {
	f.t.Helper()
	path := f.leafPath(pod, actor+sandboxLeafSuffix)
	if err := os.MkdirAll(path, 0o755); err != nil {
		f.t.Fatal(err)
	}
	contents := map[string][]byte{
		filepath.Join(path, "cpu.stat"):       fmt.Appendf(nil, "usage_usec %d\nuser_usec 1\nnr_periods 0\n", files.usageUsec),
		filepath.Join(path, "memory.current"): fmt.Appendf(nil, "%d\n", files.current),
		filepath.Join(path, "memory.stat"):    fmt.Appendf(nil, "anon 5\ninactive_anon 7\ninactive_file %d\n", files.inactive),
	}
	if files.peak != "" {
		contents[filepath.Join(path, "memory.peak")] = []byte(files.peak + "\n")
	}
	writeFiles(f.t, contents)
	return path
}

// remove keeps the directory outside the tree, so the file system cannot use its
// inode again. The kernel does not do that for a cgroup either.
func (f *fakeCgroups) remove(path string) {
	f.t.Helper()
	f.old++
	if err := os.Rename(path, filepath.Join(f.root, fmt.Sprintf("old-%d", f.old))); err != nil {
		f.t.Fatal(err)
	}
}

func testCollector(t *testing.T, f *fakeCgroups, url string) *cgroupCollector {
	t.Helper()
	c, err := newCgroupCollector(collectorOptions{cgroupRoot: f.root, nodeName: "n1", ingestURL: url})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cgroupCollector) take() []RawComputeSample {
	samples := c.pending
	c.pending = nil
	return samples
}

func TestScanFindsTheSandboxLeaves(t *testing.T) {
	f := newFakeCgroups(t)
	f.write(podA, "actor-1", leafFiles{usageUsec: 1_999_999, current: 100, inactive: 30, peak: "500"})
	f.write(podA, "actor-2", leafFiles{usageUsec: 999, current: 10, inactive: 11, peak: "0"})
	f.write(podB, "actor-3", leafFiles{usageUsec: 5000, current: 7})
	// These are not sandbox leaves of an actor.
	f.write(podA, "bad actor", leafFiles{})
	f.write(podA, "..", leafFiles{})
	f.write(podA, "", leafFiles{})
	writeFiles(t, map[string][]byte{f.leafPath(podA, "file"+sandboxLeafSuffix): nil})
	for _, path := range []string{
		f.leafPath(podA, "init"), filepath.Join(f.root, "system.slice/x"+sandboxLeafSuffix),
		filepath.Join(f.root, "kubepods.slice/kubepods-podnot_a_uid.slice/scope/actor-4"+sandboxLeafSuffix),
	} {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A leaf without the counters gives no sample with invented values.
	if err := os.MkdirAll(f.leafPath(podB, "actor-5"+sandboxLeafSuffix), 0o755); err != nil {
		t.Fatal(err)
	}

	c := testCollector(t, f, "")
	c.now = func() time.Time { return time.UnixMilli(1234) }
	c.collect()
	samples := c.take()
	slices.SortFunc(samples, func(a, b RawComputeSample) int { return strings.Compare(a.ActorUID, b.ActorUID) })
	if len(samples) != 3 {
		t.Fatalf("got %+v", samples)
	}
	for i, want := range []RawComputeSample{
		{ActorUID: "actor-1", PodUID: podA, CPUMs: 1999, WorkingSetBytes: new(uint64(70)), MemoryPeakBytes: new(uint64(500))},
		{ActorUID: "actor-2", PodUID: podA, CPUMs: 0, WorkingSetBytes: new(uint64(0)), MemoryPeakBytes: new(uint64(0))},
		{ActorUID: "actor-3", PodUID: podB, CPUMs: 5, WorkingSetBytes: new(uint64(7))},
	} {
		got := samples[i]
		info, err := os.Stat(f.leafPath(want.PodUID, want.ActorUID+sandboxLeafSuffix))
		if err != nil {
			t.Fatal(err)
		}
		inode, _ := inodeOf(info)
		want.NodeName, want.LeafInode, want.ObservedUnixMs = "n1", inode, 1234
		if inode == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

func TestCollectKeepsCPUWithoutMemory(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	f := newFakeCgroups(t)
	c := testCollector(t, f, "")
	for name, tc := range map[string]struct {
		file, content string // an empty content removes the file
		memory, peak  bool
	}{
		"no memory.current":  {"memory.current", "", false, true},
		"no memory.stat":     {"memory.stat", "", false, true},
		"no inactive_file":   {"memory.stat", "anon 5\n", false, true},
		"no memory.peak":     {"memory.peak", "", true, false},
		"max memory.peak":    {"memory.peak", "max\n", true, false},
		"broken memory.peak": {"memory.peak", "?\n", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			logged.Reset()
			path := f.write(podA, "actor-1", leafFiles{usageUsec: 7000, current: 5, peak: "9"})
			defer func() {
				f.remove(path)
				c.collect()
				if got := c.take(); len(got) != 1 || !got[0].Final || got[0].CPUMs != 7 {
					t.Errorf("final: %+v", got)
				}
			}()
			file := filepath.Join(path, tc.file)
			if tc.content != "" {
				writeFiles(t, map[string][]byte{file: []byte(tc.content)})
			} else if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				c.collect()
				got := c.take()
				if len(got) != 1 || got[0].CPUMs != 7 || (got[0].WorkingSetBytes != nil) != tc.memory || (got[0].MemoryPeakBytes != nil) != tc.peak {
					t.Fatalf("got %+v", got)
				}
			}
			// Three scans give one warning for the leaf.
			want := 1
			if tc.memory {
				want = 0
			}
			if n := strings.Count(logged.String(), "only its CPU time counts"); n != want {
				t.Fatalf("%d warnings, want %d:\n%s", n, want, &logged)
			}
		})
	}
}

func TestCollectFinishesEndedLeaves(t *testing.T) {
	f := newFakeCgroups(t)
	c := testCollector(t, f, "")
	clock := int64(1000)
	c.now = func() time.Time { return time.UnixMilli(clock) }
	scan := func() []RawComputeSample {
		clock += 1000
		c.collect()
		return c.take()
	}
	path := f.write(podA, "actor-1", leafFiles{usageUsec: 7000, current: 1, peak: "3"})
	first := scan()
	if len(first) != 1 || first[0].Final {
		t.Fatalf("first scan: %+v", first)
	}

	// The next activation of the actor in the same pod has a new inode.
	f.remove(path)
	path = f.write(podA, "actor-1", leafFiles{usageUsec: 1000, current: 1})
	second := scan()
	want := first[0]
	want.Final = true
	if len(second) != 2 || second[0] != want || second[1].Final || second[1].LeafInode == want.LeafInode || second[1].CPUMs != 1 {
		t.Fatalf("recreated leaf: %+v", second)
	}

	// A leaf that cannot be read still exists, and so does each leaf when the
	// whole tree is absent.
	counter := filepath.Join(path, "cpu.stat")
	writeFiles(t, map[string][]byte{counter: []byte("usage_usec many\n")})
	if got := scan(); len(got) != 0 {
		t.Fatalf("unreadable leaf: %+v", got)
	}
	c.opts.cgroupRoot = filepath.Join(f.root, "absent")
	if got := scan(); len(got) != 0 {
		t.Fatalf("absent tree: %+v", got)
	}
	c.opts.cgroupRoot = f.root

	// The pod ends with its leaf. The final sample is sent once.
	f.remove(filepath.Dir(filepath.Dir(path)))
	want = second[1]
	want.Final = true
	if got := scan(); len(got) != 1 || got[0] != want {
		t.Fatalf("ended pod: %+v", got)
	}
	if got := scan(); len(got) != 0 || len(c.tracked) != 0 {
		t.Fatalf("after the final sample: %+v, %v", got, c.tracked)
	}
}

func TestFlushBatchesAndRetries(t *testing.T) {
	var batches [][]RawComputeSample
	var tokens []string
	var answer func(w http.ResponseWriter, batch []RawComputeSample)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batch, err := decodeSamples(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != computeSamplesPath {
			t.Errorf("%s %s: %v", r.Method, r.URL, err)
		}
		batches, tokens = append(batches, batch), append(tokens, r.Header.Get("Authorization"))
		answer(w, batch)
	}))
	defer srv.Close()
	ok := func(w http.ResponseWriter, _ []RawComputeSample) { io.WriteString(w, "{}") }
	refuse := func(code int) func(http.ResponseWriter, []RawComputeSample) {
		return func(w http.ResponseWriter, _ []RawComputeSample) { http.Error(w, "no", code) }
	}
	c := testCollector(t, newFakeCgroups(t), srv.URL+computeSamplesPath)
	token := filepath.Join(t.TempDir(), "token")
	c.opts.tokenFile = token
	now := time.Now().UnixMilli()
	queue := func(n int) {
		c.pending = nil
		for i := range n {
			c.pending = append(c.pending, RawComputeSample{CPUMs: uint64(i), ObservedUnixMs: now, Final: i%2 == 1})
		}
	}
	flush := func() []int {
		batches = nil
		c.flush(t.Context())
		var sizes []int
		for _, batch := range batches {
			sizes = append(sizes, len(batch))
		}
		return sizes
	}

	queue(600)
	if sizes := flush(); len(sizes) != 0 || len(c.pending) != 600 {
		t.Fatalf("without a token file: %v, %d pending", sizes, len(c.pending))
	}
	writeFiles(t, map[string][]byte{token: []byte("one")})
	answer = refuse(http.StatusServiceUnavailable)
	if sizes := flush(); !slices.Equal(sizes, []int{256}) || len(c.pending) != 600 {
		t.Fatalf("ingest down: %v, %d pending", sizes, len(c.pending))
	}
	writeFiles(t, map[string][]byte{token: []byte("two")})
	answer = ok
	if sizes := flush(); !slices.Equal(sizes, []int{256, 256, 88}) || len(c.pending) != 0 || batches[2][87].CPUMs != 599 {
		t.Fatalf("recovery: %v, %d pending", sizes, len(c.pending))
	}
	if tokens[0] != "Bearer one" || tokens[1] != "Bearer two" {
		t.Fatalf("tokens %q", tokens)
	}

	// A batch that can never pass must not block the queue.
	queue(300)
	answer = refuse(http.StatusBadRequest)
	if sizes := flush(); !slices.Equal(sizes, []int{256, 44}) || len(c.pending) != 0 {
		t.Fatalf("refused batch: %v, %d pending", sizes, len(c.pending))
	}
	// Only a recent final sample needs a second try. An index can be wrong.
	queue(6)
	c.pending[5].ObservedUnixMs = 1
	answer = func(w http.ResponseWriter, _ []RawComputeSample) {
		json.NewEncoder(w).Encode(computeSampleReply{Error: 4, Retry: []int{0, 3, 5, 6, -1}})
	}
	if sizes := flush(); !slices.Equal(sizes, []int{6}) || len(c.pending) != 1 || c.pending[0].CPUMs != 3 {
		t.Fatalf("retry: %v, %+v", sizes, c.pending)
	}

	// The queue keeps the newest samples.
	queue(maxPendingSamples + 10)
	answer = refuse(http.StatusServiceUnavailable)
	flush()
	if len(c.pending) != maxPendingSamples || c.pending[0].CPUMs != 10 {
		t.Fatalf("overflow: %d pending from %d", len(c.pending), c.pending[0].CPUMs)
	}
	// A redirect would send the token to another server.
	queue(1)
	answer = func(w http.ResponseWriter, _ []RawComputeSample) {
		w.Header().Set("Location", srv.URL+computeSamplesPath)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	if sizes := flush(); len(sizes) != 1 || len(c.pending) != 1 {
		t.Fatalf("redirect: %v, %d pending", sizes, len(c.pending))
	}
}

func TestRunCollectorStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := newFakeCgroups(t)
	if err := runCollector(ctx, collectorOptions{cgroupRoot: f.root, interval: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := runCollector(ctx, collectorOptions{cgroupRoot: f.root, interval: time.Hour, tlsCA: f.root}); err == nil {
		t.Fatal("accepted a CA bundle that cannot be read")
	}
}

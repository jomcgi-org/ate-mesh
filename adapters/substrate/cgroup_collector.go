package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultCgroupRoot      = "/sys/fs/cgroup"
	defaultCollectInterval = 15 * time.Second

	pushTimeout = 10 * time.Second
	// maxPendingSamples bounds the memory of the collector while the ingest is
	// down. Each counter is cumulative, so the newest samples matter most.
	maxPendingSamples = 4096

	sandboxLeafSuffix = "-_sandbox"
)

// podSlice matches the pod cgroup of the systemd driver of the kubelet, which
// writes the pod UID with underscores.
var podSlice = regexp.MustCompile(`-pod([0-9a-f]{8}(?:_[0-9a-f]{4}){3}_[0-9a-f]{12})\.slice$`)

// collectorOptions holds the flags of --mode=cgroup-collector.
type collectorOptions struct {
	cgroupRoot, nodeName   string
	interval               time.Duration
	ingestURL              string
	tlsCA, tlsCert, tlsKey string
	tokenFile, token       string
	insecure               bool // plaintext to a loopback ingest
}

var collectorFlags = []string{
	"cgroup-root", "collect-interval", "node-name", "ingest-url", "ingest-tls-ca", "ingest-tls-cert", "ingest-tls-key",
	"ingest-token-file", "ingest-auth-token",
}

func (o *collectorOptions) defineFlags(fs *flag.FlagSet, getenv func(string) string) {
	fs.StringVar(&o.cgroupRoot, "cgroup-root", defaultCgroupRoot, "cgroup-collector: cgroup v2 tree of the host, mounted read-only")
	fs.DurationVar(&o.interval, "collect-interval", defaultCollectInterval, "cgroup-collector: time between two scans")
	fs.StringVar(&o.nodeName, "node-name", getenv("NODE_NAME"), "cgroup-collector: name of this node (env NODE_NAME)")
	fs.StringVar(&o.ingestURL, "ingest-url", "", "cgroup-collector: HTTPS URL of the compute ingest; the default path is "+computeSamplesPath)
	fs.StringVar(&o.tlsCA, "ingest-tls-ca", "", "cgroup-collector: CA bundle (PEM) of the compute ingest; default system roots")
	fs.StringVar(&o.tlsCert, "ingest-tls-cert", "", "cgroup-collector: client certificate chain (PEM) for the compute ingest")
	fs.StringVar(&o.tlsKey, "ingest-tls-key", "", "cgroup-collector: client private key (PEM) for the compute ingest")
	fs.StringVar(&o.tokenFile, "ingest-token-file", "", "cgroup-collector: bearer token file, read on each push; replaces MESH_COLLECTOR_AUTH_TOKEN")
	fs.StringVar(&o.token, "ingest-auth-token", "", "cgroup-collector: static bearer token (defaults to MESH_COLLECTOR_AUTH_TOKEN)")
}

// finish validates the flags. set names the flags on the command line.
func (o *collectorOptions) finish(set []string, insecure bool, getenv func(string) string) error {
	for _, name := range set {
		if name != "mode" && name != "allow-insecure-local" && !slices.Contains(collectorFlags, name) {
			return fmt.Errorf("--%s does not apply to --mode=%s", name, modeCollector)
		}
	}
	o.insecure = insecure
	if o.cgroupRoot == "" {
		return errors.New("--cgroup-root must not be empty")
	}
	if o.interval <= 0 {
		return errors.New("--collect-interval must be positive")
	}
	if !validNodeName(o.nodeName) {
		return fmt.Errorf("--mode=%s requires a valid --node-name or NODE_NAME", modeCollector)
	}
	u, err := url.Parse(o.ingestURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("--mode=%s requires a valid --ingest-url", modeCollector)
	}
	local := insecure && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return errors.New("--ingest-url must use https, or http to a loopback address with --allow-insecure-local")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = computeSamplesPath
	}
	o.ingestURL = u.String()
	if (o.tlsCert == "") != (o.tlsKey == "") {
		return errors.New("--ingest-tls-cert and --ingest-tls-key require each other")
	}
	if o.tokenFile != "" {
		if o.token != "" {
			return errors.New("set only one of --ingest-token-file and --ingest-auth-token")
		}
		return nil
	}
	if o.token == "" {
		o.token = getenv("MESH_COLLECTOR_AUTH_TOKEN")
	}
	if strings.ContainsAny(o.token, " \t\r\n") {
		return errors.New("invalid ingest bearer token")
	}
	if o.token == "" && o.tlsCert == "" && !local {
		return errors.New("--ingest-url requires --ingest-token-file, --ingest-auth-token or --ingest-tls-cert")
	}
	return nil
}

// trackedLeaf holds the last counters of a leaf that existed at the last scan.
type trackedLeaf struct {
	path   string
	sample RawComputeSample
	// memoryErr tells why the sample has no working set.
	memoryErr error
	// warned stays set, so the log names a leaf without memory only once.
	warned bool
}

// cgroupCollector sends the counters of the gVisor sandboxes of one node to the
// compute ingest. It only reads the cgroup tree. One goroutine uses it.
type cgroupCollector struct {
	opts    collectorOptions
	client  *http.Client
	now     func() time.Time
	tracked map[incarnationKey]trackedLeaf
	pending []RawComputeSample // oldest first
}

func newCgroupCollector(o collectorOptions) (*cgroupCollector, error) {
	files := &clientTLSFiles{name: "ingest", opts: ateClientOptions{caFile: o.tlsCA, certFile: o.tlsCert, keyFile: o.tlsKey}}
	if _, err := files.load(); err != nil {
		return nil, err
	}
	return &cgroupCollector{
		opts: o, now: time.Now, tracked: make(map[incarnationKey]trackedLeaf),
		client: &http.Client{
			Timeout: pushTimeout,
			Transport: &http.Transport{
				// Each new connection reads the CA bundle and certificate again.
				DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&tls.Dialer{Config: files.current()}).DialContext(ctx, network, addr)
				},
				MaxIdleConns:    1,
				IdleConnTimeout: 90 * time.Second,
			},
			// A redirect could forward the token.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// runCollector scans until ctx ends. A failed scan or push never stops it.
func runCollector(ctx context.Context, o collectorOptions) error {
	c, err := newCgroupCollector(o)
	if err != nil {
		return err
	}
	log.Printf("collecting sandbox cgroups below %s each %s", o.cgroupRoot, o.interval)
	ticker := time.NewTicker(o.interval)
	defer ticker.Stop()
	for {
		c.collect()
		c.flush(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// collect queues the counters of each leaf, after a final sample for each leaf
// that ended. The final samples come first, so the ingest closes a suspended
// activation before it sees the leaf of the next one.
func (c *cgroupCollector) collect() {
	leaves, err := c.scan()
	if err != nil {
		// Without a scan, nothing proves that a leaf ended.
		log.Printf("cgroup scan failed: %v", err)
		return
	}
	current := make(map[incarnationKey]bool, len(leaves))
	for i := range leaves {
		current[leaves[i].sample.key()] = true
	}
	var queue []RawComputeSample
	for key, leaf := range c.tracked {
		if !current[key] && leafEnded(leaf.path, key.leafInode) {
			// The time stays that of the last reading, because the end is unknown.
			leaf.sample.Final = true
			queue = append(queue, leaf.sample)
			delete(c.tracked, key)
		}
	}
	for _, leaf := range leaves {
		leaf.warned = c.tracked[leaf.sample.key()].warned
		if leaf.memoryErr != nil && !leaf.warned {
			log.Printf("cgroup %s has no memory usage, so only its CPU time counts: %v", leaf.path, leaf.memoryErr)
			leaf.warned = true
		}
		c.tracked[leaf.sample.key()] = leaf
		queue = append(queue, leaf.sample)
	}
	c.pending = append(c.pending, queue...)
	c.trim()
}

func (c *cgroupCollector) trim() {
	if excess := len(c.pending) - maxPendingSamples; excess > 0 {
		log.Printf("the sample queue is full; dropped the %d oldest samples", excess)
		c.pending = slices.Clone(c.pending[excess:])
	}
}

// leafEnded tells a leaf that is gone, or replaced, from one that the last scan
// could not read.
func leafEnded(path string, inode uint64) bool {
	info, err := os.Stat(path)
	if err != nil {
		return leafGone(err)
	}
	ino, ok := inodeOf(info)
	return ok && ino != inode
}

// leafGone reports whether a cgroup disappeared. A file that was open when its
// cgroup ended returns ENODEV.
func leafGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENODEV)
}

func inodeOf(info fs.FileInfo) (uint64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Ino, true
}

// scan finds each leaf kubepods.slice/**/*-pod<uid>.slice/<scope>/<actor>-_sandbox.
// It skips a leaf or directory that it cannot read.
func (c *cgroupCollector) scan() ([]trackedLeaf, error) {
	root := filepath.Join(c.opts.cgroupRoot, "kubepods.slice")
	var leaves []trackedLeaf
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			logUnreadable(path, err)
			return nil
		}
		if !entry.IsDir() {
			return nil
		}
		match := podSlice.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil
		}
		leaves = c.scanPod(leaves, path, strings.ReplaceAll(match[1], "_", "-"))
		return filepath.SkipDir // a pod slice holds only container scopes
	})
	return leaves, err
}

func (c *cgroupCollector) scanPod(leaves []trackedLeaf, pod, podUID string) []trackedLeaf {
	paths := func(dir string) []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			logUnreadable(dir, err)
		}
		var dirs []string
		for _, entry := range entries {
			if entry.IsDir() {
				dirs = append(dirs, filepath.Join(dir, entry.Name()))
			}
		}
		return dirs
	}
	for _, scope := range paths(pod) {
		for _, path := range paths(scope) {
			actorUID, ok := strings.CutSuffix(filepath.Base(path), sandboxLeafSuffix)
			if !ok || !opaqueID(actorUID) {
				continue
			}
			leaf, err := readLeaf(path)
			if err != nil {
				logUnreadable(path, err)
				continue
			}
			leaf.sample.NodeName, leaf.sample.PodUID, leaf.sample.ActorUID = c.opts.nodeName, podUID, actorUID
			leaf.sample.ObservedUnixMs = c.now().UnixMilli()
			leaves = append(leaves, leaf)
		}
	}
	return leaves
}

// logUnreadable is silent for a cgroup that ended during the scan.
func logUnreadable(path string, err error) {
	if !leafGone(err) {
		log.Printf("cannot read cgroup %s: %v", path, err)
	}
}

// readLeaf reads all files through one directory handle, so the counters always
// belong to the inode, also when the leaf is replaced during the scan. It needs
// the CPU counter; without memory counters, memoryErr is set.
func readLeaf(path string) (trackedLeaf, error) {
	leaf := trackedLeaf{path: path}
	s := &leaf.sample
	dir, err := os.OpenRoot(path)
	if err != nil {
		return leaf, err
	}
	defer dir.Close()
	info, err := dir.Stat(".")
	if err != nil {
		return leaf, err
	}
	ino, ok := inodeOf(info)
	if !ok {
		return leaf, errors.New("the file system has no inode numbers")
	}
	s.LeafInode = ino

	cpu, err := readStat(dir, "cpu.stat", "usage_usec")
	if err != nil {
		return leaf, err
	}
	s.CPUMs = cpu / 1000
	s.WorkingSetBytes, leaf.memoryErr = readWorkingSet(dir)
	if err := leaf.memoryErr; err != nil && (errors.Is(err, syscall.ENODEV) || leafEnded(path, ino)) {
		return leaf, err // the leaf ended during the scan, and has its controllers
	}
	// Older kernels have no peak, and "max" is not a measured value.
	if peak, err := readCounter(dir, "memory.peak"); err == nil {
		s.MemoryPeakBytes = &peak
	}
	return leaf, nil
}

func readWorkingSet(dir *os.Root) (*uint64, error) {
	current, err := readCounter(dir, "memory.current")
	if err != nil {
		return nil, err
	}
	inactive, err := readStat(dir, "memory.stat", "inactive_file")
	if err != nil {
		return nil, err
	}
	// The kernel updates the two files apart, so inactive can exceed current.
	return new(current - min(current, inactive)), nil
}

func readCounter(dir *os.Root, name string) (uint64, error) {
	raw, err := dir.ReadFile(name)
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return value, nil
}

func readStat(dir *os.Root, name, key string) (uint64, error) {
	raw, err := dir.ReadFile(name)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(raw)) {
		if field, value, _ := strings.Cut(strings.TrimSpace(line), " "); field == key {
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("%s: %w", name, err)
			}
			return n, nil
		}
	}
	return 0, fmt.Errorf("%s has no %s", name, key)
}

// errBatchRefused marks a batch that the ingest will never accept.
var errBatchRefused = errors.New("the ingest refused the batch")

// flush sends the queue in batches. A failed push keeps the batch and the rest
// for the next interval.
func (c *cgroupCollector) flush(ctx context.Context) {
	var again []RawComputeSample
	for len(c.pending) > 0 {
		batch := c.pending[:min(len(c.pending), maxIngestSamples)]
		retry, err := c.push(ctx, batch)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("compute sample push failed: %v", err)
			}
			if !errors.Is(err, errBatchRefused) {
				break
			}
		}
		// The next scan replaces a running sample, but a final one is the last.
		oldest := c.now().Add(-incarnationIdle).UnixMilli()
		for _, i := range retry {
			if i >= 0 && i < len(batch) && batch[i].Final && batch[i].ObservedUnixMs > oldest {
				again = append(again, batch[i])
			}
		}
		c.pending = c.pending[len(batch):]
	}
	c.pending = append(again, c.pending...)
	c.trim()
}

// push sends one batch and returns the indexes that the ingest could not
// process.
func (c *cgroupCollector) push(ctx context.Context, batch []RawComputeSample) ([]int, error) {
	body, err := json.Marshal(computeSampleBatch{Samples: batch})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.ingestURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	token := c.opts.token
	if c.opts.tokenFile != "" {
		if token, err = readTokenFile(c.opts.tokenFile); err != nil {
			return nil, err
		}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	limited := io.LimitReader(res.Body, 64<<10)
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return nil, fmt.Errorf("%w: %s", errBatchRefused, res.Status)
	default:
		_, _ = io.Copy(io.Discard, limited) // keep the connection
		return nil, fmt.Errorf("the ingest answered %s", res.Status)
	}
	var reply computeSampleReply
	if err := json.NewDecoder(limited).Decode(&reply); err != nil {
		return nil, fmt.Errorf("invalid answer of the ingest: %w", err)
	}
	if reply.Rejected > 0 || reply.Error > 0 {
		log.Printf("the ingest rejected %d and could not process %d of %d compute samples", reply.Rejected, reply.Error, len(batch))
	}
	return reply.Retry, nil
}

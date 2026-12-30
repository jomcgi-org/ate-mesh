package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type tokenVerifier interface {
	Verify(context.Context, string) (actorIdentity, error)
}

type ateConfig struct {
	TenantID      string
	RouterBaseURL string
	// RouterMode is "header", where the router reads ate-target-actor, or
	// "path", where the URL names the actor UID. Empty means "header".
	RouterMode      string
	ZoneMap         map[string]string // atespace to zone
	ServiceCallers  map[string]string // namespace/serviceaccount to zone
	TemplateMap     map[string]*ateapi.ObjectRef
	HumanAdminZones []string
	// EgressPolicyMap holds the egress rules of each actor that EnsureActor
	// starts from the template of a zone. ATE sets the policy metadata. A policy
	// without rules denies all egress.
	EgressPolicyMap map[string]*ateapi.EgressPolicy
	// ClusterDomain is appended to cluster-relative .svc hostnames in
	// EgressPolicyMap, so ATE matches both the short and the full service name.
	ClusterDomain string
	// ResumeRetryTimeout bounds the wait of one resume for a worker.
	ResumeRetryTimeout time.Duration
	// OmitPreconditions leaves the version and UID out of resume and suspend
	// requests. ATE v1.0 refuses a request that has them.
	OmitPreconditions bool
	// PoolMap names the WorkerPool of each atespace whose wakes raise demand.
	PoolMap map[string]poolRef
	// WakeDemandTTL keeps the demand of a wake that waits for a worker.
	WakeDemandTTL time.Duration
	// WakeHandoffGrace keeps the demand after a resume, until the autoscaler
	// counts the actor as a user of its worker.
	WakeHandoffGrace time.Duration
	// WakeDemandMetric is the name of the exported gauge.
	WakeDemandMetric string
}

const (
	defaultResumeRetryTimeout = 90 * time.Second
	defaultWakeDemandTTL      = 120 * time.Second
	defaultWakeHandoffGrace   = 45 * time.Second
	defaultClusterDomain      = "cluster.local"

	// humanZone never belongs to an actor or service, whatever the configuration.
	humanZone = "human_operator"

	// ATE permits one egress policy for each actor, with this name.
	egressPolicyName = "default"
)

// ateBackend serves the mesh RPCs of one tenant from the control API of Agent
// Substrate (ATE).
type ateBackend struct {
	meshv1.UnimplementedRuntimeServiceServer
	meshv1.UnimplementedProvisionerServiceServer
	cfg             ateConfig
	control         ateapi.ControlClient
	verifier        tokenVerifier
	serviceVerifier serviceCallerVerifier // nil without service callers
	demand          *wakeDemand
	meter           *computeMeter // nil without a meter endpoint
	flights         singleflight.Group
	now             func() time.Time

	// flightTimeout bounds one shared wake or ensure.
	flightTimeout                     time.Duration
	resumeBackoff, resumeBackoffLimit time.Duration

	mu    sync.Mutex
	byUID map[string]ateActor
	// suspends counts the Suspend calls, and suspendGen holds the count at the
	// last Suspend of each UID. A wake that read an older count is stale.
	suspends    uint64
	suspendGen  map[string]uint64
	activeWakes map[string]map[*activeWake]struct{}
}

// activeWake is one resume in progress. done closes when it ends.
type activeWake struct {
	cancel            context.CancelFunc
	done              chan struct{}
	sourceActivation  string
	resumedActivation string
	demandRev         uint64
}

// Index entries are snapshots. Only the name and atespace are lookup hints.
// Every use of an actor checks the live UID, including after ResumeActor.
type ateActor struct {
	uid, space, name            string
	version                     int64
	state                       ateapi.ActorState
	activationUID, workerPodUID string
	workerEpoch                 int64
	// workerPool and nodeName place the worker. nodeName can also be the node of
	// a local snapshot when the actor does not run.
	workerPool, nodeName   string
	lastAssignedGeneration int32
	// suspendedFrom holds the running activation that transitioned directly
	// into this suspension (from suspendedFromGen), so a wake holding the
	// pre-suspend binding works without letting an older wake resume a later
	// suspension.
	suspendedFrom    string
	suspendedFromGen int32
	// resumedFrom holds the fence activations that woke this running activation,
	// so a sequential wake retry stays idempotent until the next suspension.
	resumedFrom []string
}

var hexRouteID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// actorUIDFromRoute maps the 32 hex digits of a mesh hostname to the
// hyphenated UUID that ATE gives an actor. Other route IDs stay as they are.
func actorUIDFromRoute(id string) string {
	if !hexRouteID.MatchString(id) {
		return id
	}
	return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

func validID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\")
}

// parseEgressPolicyMap reads a JSON object of zone to protojson EgressPolicy.
// protojson refuses unknown fields, so a misspelled rule stops the adapter.
// "rules": [] denies all egress. A policy without the key is an error, so that
// a mistake in the values does not look like that choice.
func parseEgressPolicyMap(raw string) (map[string]*ateapi.EgressPolicy, error) {
	var zones map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &zones); err != nil {
		return nil, err
	}
	policies := make(map[string]*ateapi.EgressPolicy, len(zones))
	for zone, body := range zones {
		policy := &ateapi.EgressPolicy{}
		if err := protojson.Unmarshal(body, policy); err != nil {
			return nil, fmt.Errorf("zone %q: %w", zone, err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return nil, fmt.Errorf("zone %q: %w", zone, err)
		}
		if rules, ok := fields["rules"]; !ok || string(rules) == "null" {
			return nil, fmt.Errorf("zone %q: rules is required; use [] to deny all egress", zone)
		}
		policies[zone] = policy
	}
	return policies, nil
}

// expandClusterHostnames clones policy and adds "<host>.<domain>" next to each
// cluster-relative ".svc" hostname.
func expandClusterHostnames(policy *ateapi.EgressPolicy, domain string) *ateapi.EgressPolicy {
	cloned := proto.CloneOf(policy)
	expand := func(hosts []string) []string {
		var expanded []string
		add := func(host string) {
			if !slices.Contains(expanded, host) {
				expanded = append(expanded, host)
			}
		}
		for _, host := range hosts {
			if strings.HasSuffix(host, ".svc") {
				add(host + "." + domain)
			}
			add(host)
		}
		return expanded
	}
	for _, rule := range cloned.GetRules() {
		if r := rule.GetHttp(); r != nil {
			r.Hostnames = expand(r.Hostnames)
		}
		if r := rule.GetHttps(); r != nil {
			r.Hostnames = expand(r.Hostnames)
		}
		if r := rule.GetTlsPassthrough(); r != nil {
			r.Hostnames = expand(r.Hostnames)
		}
	}
	return cloned
}

func newATEBackend(cfg ateConfig, control ateapi.ControlClient, verifier tokenVerifier) (*ateBackend, error) {
	if strings.TrimSpace(cfg.TenantID) == "" {
		return nil, fmt.Errorf("a tenant ID is required")
	}
	if cfg.ClusterDomain = strings.Trim(cfg.ClusterDomain, "."); cfg.ClusterDomain == "" {
		cfg.ClusterDomain = defaultClusterDomain
	}
	if len(cfg.ZoneMap) == 0 {
		return nil, fmt.Errorf("an explicit atespace to zone map is required")
	}
	machineZone := func(zone string) bool {
		return validID(zone) && strings.TrimSpace(zone) == zone && zone != humanZone && !slices.Contains(cfg.HumanAdminZones, zone)
	}
	for space, zone := range cfg.ZoneMap {
		if !validID(space) || !machineZone(zone) {
			return nil, fmt.Errorf("invalid or human-only actor zone for %q", space)
		}
	}
	for caller, zone := range cfg.ServiceCallers {
		ns, sa, ok := strings.Cut(caller, "/")
		if !ok || !validID(ns) || !validID(sa) || !machineZone(zone) {
			return nil, fmt.Errorf("invalid or human-only service caller zone for %q", caller)
		}
	}
	u, err := url.Parse(cfg.RouterBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("expected an HTTP(S) router base URL")
	}
	cfg.RouterBaseURL = strings.TrimRight(cfg.RouterBaseURL, "/")
	if cfg.RouterMode == "" {
		cfg.RouterMode = "header"
	}
	if cfg.RouterMode != "path" && cfg.RouterMode != "header" {
		return nil, fmt.Errorf("invalid router mode %q: expected header or path", cfg.RouterMode)
	}
	for zone, ref := range cfg.TemplateMap {
		if zone == "" || cfg.ZoneMap[ref.GetAtespace()] != zone || ref.GetName() == "" {
			return nil, fmt.Errorf("the template of zone %q needs a name and an atespace that maps to the zone", zone)
		}
	}
	if err := validatePoolMap(cfg.PoolMap, cfg.ZoneMap); err != nil {
		return nil, err
	}
	if cfg.WakeDemandMetric == "" {
		cfg.WakeDemandMetric = defaultWakeDemandMetric
	}
	if err := validateDemandMetric(cfg.WakeDemandMetric); err != nil {
		return nil, fmt.Errorf("invalid wake demand metric: %w", err)
	}
	for _, d := range []struct {
		name     string
		value    *time.Duration
		fallback time.Duration
	}{
		{"resume retry timeout", &cfg.ResumeRetryTimeout, defaultResumeRetryTimeout},
		{"wake demand TTL", &cfg.WakeDemandTTL, defaultWakeDemandTTL},
		{"wake handoff grace", &cfg.WakeHandoffGrace, defaultWakeHandoffGrace},
	} {
		if *d.value < 0 {
			return nil, fmt.Errorf("the %s must not be negative", d.name)
		}
		if *d.value == 0 {
			*d.value = d.fallback
		}
	}
	expandedPolicies := make(map[string]*ateapi.EgressPolicy, len(cfg.EgressPolicyMap))
	for zone, policy := range cfg.EgressPolicyMap {
		// Only a zone with a template starts actors, so a policy for another
		// zone would never apply.
		if cfg.TemplateMap[zone] == nil {
			return nil, fmt.Errorf("egress policy for zone %q needs a template for that zone", zone)
		}
		// ensureEgressPolicy writes nothing for nil, so the actor would keep the
		// rules of an earlier configuration. A policy without rules removes them.
		if policy == nil {
			return nil, fmt.Errorf("egress policy for zone %q is missing", zone)
		}
		expandedPolicies[zone] = expandClusterHostnames(policy, cfg.ClusterDomain)
	}
	cfg.EgressPolicyMap = expandedPolicies
	b := &ateBackend{
		now: time.Now, cfg: cfg, control: control, verifier: verifier, byUID: make(map[string]ateActor),
		suspendGen: make(map[string]uint64), activeWakes: make(map[string]map[*activeWake]struct{}),
		flightTimeout: max(cfg.ResumeRetryTimeout+10*time.Second, 30*time.Second),
		resumeBackoff: 500 * time.Millisecond, resumeBackoffLimit: 5 * time.Second,
	}
	b.demand = newWakeDemand(cfg.WakeDemandMetric, cfg.PoolMap, func() time.Time { return b.now() })
	return b, nil
}

func (a ateActor) ref() *ateapi.ObjectRef {
	return &ateapi.ObjectRef{Atespace: a.space, Name: a.name}
}

func (a ateActor) activation() string {
	if a.activationUID != "" {
		return a.activationUID
	}
	// ATE v1.0 has no actor_activation_uid. Include the monotonic snapshot
	// generation alongside the worker assignment using meter-safe characters.
	if a.running() && a.workerPodUID != "" {
		return fmt.Sprintf("g%d-%s-%d", a.lastAssignedGeneration, a.workerPodUID, a.workerEpoch)
	}
	return fmt.Sprintf("v%d", a.version)
}

func (a ateActor) running() bool {
	return a.state == ateapi.ActorState_ACTOR_STATE_RUNNING
}

func (a ateActor) binding() *meshv1.RuntimeBinding {
	return &meshv1.RuntimeBinding{ActorUid: a.uid, ActivationId: a.activation(), RuntimeRef: a.space + "/" + a.name}
}

func (b *ateBackend) upstream(a ateActor) string {
	if b.cfg.RouterMode == "header" {
		// The mesh sets ate-target-actor from the RuntimeRef of the binding.
		return b.cfg.RouterBaseURL
	}
	return b.cfg.RouterBaseURL + "/actors/" + url.PathEscape(a.uid)
}

var errOldSnapshot = status.Error(codes.Unavailable, "ATE returned an old version of the actor")

// remember checks that live is the actor of ref and uid, and indexes it.
func (b *ateBackend) remember(live *ateapi.Actor, ref *ateapi.ObjectRef, uid string) (ateActor, error) {
	m := live.GetMetadata()
	if !validID(m.GetUid()) || (uid != "" && m.Uid != uid) || m.Atespace != ref.Atespace || m.Name != ref.Name {
		return ateActor{}, notFound
	}
	assignment := live.GetStatus().GetWorkerAssignment()
	a := ateActor{
		uid: m.Uid, space: m.Atespace, name: m.Name, version: m.Version, state: live.GetStatus().GetState(),
		activationUID:          assignment.GetActorActivationUid(),
		workerPodUID:           assignment.GetWorkerPodUid(),
		workerEpoch:            assignment.GetWorkerEpoch(),
		workerPool:             assignment.GetWorkerPool(),
		nodeName:               cmp.Or(assignment.GetNodeName(), live.GetStatus().GetAssignedNode()),
		lastAssignedGeneration: live.GetStatus().GetLastAssignedGeneration(),
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if prev, ok := b.byUID[a.uid]; ok {
		if prev.name != a.name || prev.space != a.space {
			return ateActor{}, notFound
		}
		if prev.version > a.version {
			return ateActor{}, errOldSnapshot
		}
		// ATE increments last_assigned_generation once per Suspend. Accept a
		// direct RUNNING -> [SUSPENDING ->] SUSPENDED transition only when the
		// generation advances by 1 (or stays 0 in mocks within 2 version steps).
		directSuspend := func(fromGen int32, fromVer int64) bool {
			if a.lastAssignedGeneration == fromGen+1 {
				return true
			}
			return fromGen == 0 && a.lastAssignedGeneration == 0 && a.version <= fromVer+2
		}
		switch a.state {
		case ateapi.ActorState_ACTOR_STATE_SUSPENDING:
			if prev.running() && (a.lastAssignedGeneration == prev.lastAssignedGeneration || a.lastAssignedGeneration == prev.lastAssignedGeneration+1) {
				a.suspendedFrom = prev.activation()
				a.suspendedFromGen = prev.lastAssignedGeneration
			} else if prev.state == ateapi.ActorState_ACTOR_STATE_SUSPENDING &&
				(a.lastAssignedGeneration == prev.suspendedFromGen || a.lastAssignedGeneration == prev.suspendedFromGen+1) {
				a.suspendedFrom = prev.suspendedFrom
				a.suspendedFromGen = prev.suspendedFromGen
			}
		case ateapi.ActorState_ACTOR_STATE_SUSPENDED:
			switch prev.state {
			case ateapi.ActorState_ACTOR_STATE_RUNNING:
				if directSuspend(prev.lastAssignedGeneration, prev.version) {
					a.suspendedFrom = prev.activation()
					a.suspendedFromGen = prev.lastAssignedGeneration
				}
			case ateapi.ActorState_ACTOR_STATE_SUSPENDING:
				if prev.suspendedFrom != "" && directSuspend(prev.suspendedFromGen, prev.version) {
					a.suspendedFrom = prev.suspendedFrom
					a.suspendedFromGen = prev.suspendedFromGen
				}
			case ateapi.ActorState_ACTOR_STATE_SUSPENDED:
				if prev.version == a.version && prev.lastAssignedGeneration == a.lastAssignedGeneration {
					a.suspendedFrom = prev.suspendedFrom
					a.suspendedFromGen = prev.suspendedFromGen
				}
			}
		case ateapi.ActorState_ACTOR_STATE_RESUMING:
			if (prev.state == ateapi.ActorState_ACTOR_STATE_SUSPENDED || prev.state == ateapi.ActorState_ACTOR_STATE_RESUMING) &&
				prev.lastAssignedGeneration == a.lastAssignedGeneration {
				a.suspendedFrom = prev.suspendedFrom
				a.suspendedFromGen = prev.suspendedFromGen
			}
		case ateapi.ActorState_ACTOR_STATE_RUNNING:
			if prev.running() && prev.activation() == a.activation() {
				a.resumedFrom = prev.resumedFrom
			}
		}
	}
	b.byUID[a.uid] = a
	return a, nil
}

// recordResumedFrom records the activation IDs that a wake used to reach a
// running activation, so sequential retries stay idempotent until a suspend.
func (b *ateBackend) recordResumedFrom(uid, activation string, sources ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.byUID[uid]
	if !ok || !cur.running() || cur.activation() != activation {
		return
	}
	for _, src := range sources {
		if src != "" && !slices.Contains(cur.resumedFrom, src) {
			cur.resumedFrom = append(cur.resumedFrom, src)
		}
	}
	b.byUID[uid] = cur
}

// observe is remember, but it reads the actor again when a concurrent call
// already saw a newer version. That is a race of two reads, not a missing actor.
func (b *ateBackend) observe(ctx context.Context, live *ateapi.Actor, ref *ateapi.ObjectRef, uid string) (ateActor, error) {
	a, err := b.remember(live, ref, uid)
	for range 2 {
		if !errors.Is(err, errOldSnapshot) {
			break
		}
		if live, err = b.control.GetActor(ctx, &ateapi.GetActorRequest{Actor: ref}); err != nil {
			return ateActor{}, err
		}
		a, err = b.remember(live, ref, uid)
	}
	return a, err
}

func (b *ateBackend) get(ctx context.Context, ref *ateapi.ObjectRef, uid string) (ateActor, error) {
	live, err := b.control.GetActor(ctx, &ateapi.GetActorRequest{Actor: ref})
	if err != nil {
		return ateActor{}, err
	}
	return b.observe(ctx, live, ref, uid)
}

func (b *ateBackend) VerifyCaller(ctx context.Context, req *meshv1.VerifyCallerRequest) (*meshv1.VerifyCallerResponse, error) {
	invalid := status.Error(codes.Unauthenticated, "invalid actor credential")
	raw := req.GetCredential()
	if raw == "" {
		return nil, invalid
	}
	id, err := b.verifier.Verify(ctx, raw)
	if err != nil || id.ActorUID == "" || id.Atespace == "" || id.ActorName == "" {
		if b.serviceVerifier != nil {
			res, err := b.verifyServiceCaller(ctx, raw)
			if status.Code(err) != codes.Unauthenticated {
				return res, err
			}
		}
		if rejectReason(err) == reasonKeysUnavailable {
			return nil, status.Error(codes.Unavailable, "actor JWT keys are unavailable")
		}
		return nil, invalid
	}
	zone := b.cfg.ZoneMap[id.Atespace]
	if zone == "" || !b.now().Before(id.Expiry) {
		return nil, invalid
	}
	a, err := b.get(ctx, &ateapi.ObjectRef{Atespace: id.Atespace, Name: id.ActorName}, id.ActorUID)
	switch status.Code(err) {
	case codes.OK:
	case codes.NotFound:
		return nil, invalid
	case codes.Unauthenticated, codes.PermissionDenied:
		// ATE refused this adapter. The mesh would read either code as a
		// refusal of the caller.
		log.Printf("ATE refused the adapter: %v", err)
		return nil, status.Error(codes.Internal, "ATE refused the adapter")
	default:
		return nil, err
	}
	if !b.now().Before(id.Expiry) {
		return nil, invalid
	}
	epoch := uint64(max(a.version, 1))
	return &meshv1.VerifyCallerResponse{
		SessionEpoch: &epoch,
		Principal: &meshv1.Principal{
			TenantId: b.cfg.TenantID, ActorId: a.uid, Zone: zone, RuntimeBinding: a.binding(),
			ExpiresAt: timestamppb.New(id.Expiry),
			AttestedTopics: []*meshv1.Topic{
				{Kind: "role", Key: zone, Source: meshv1.Topic_ATTESTED},
				{Kind: "atespace", Key: a.space, Source: meshv1.Topic_ATTESTED},
			},
		},
	}, nil
}

// ATE addresses actors by name. On a cold start, search the configured
// atespaces and confirm the match with GetActor before using the name.
func (b *ateBackend) lookup(ctx context.Context, id string) (ateActor, error) {
	if !validID(id) {
		return ateActor{}, notFound
	}
	b.mu.Lock()
	cached, ok := b.byUID[id]
	b.mu.Unlock()
	if ok {
		return b.get(ctx, cached.ref(), id)
	}
	// One atespace that is absent or closed to the adapter must not hide the
	// actors of the others.
	var failed error
	for _, space := range slices.Sorted(maps.Keys(b.cfg.ZoneMap)) {
		ref, err := b.findInSpace(ctx, space, id)
		switch status.Code(err) {
		case codes.OK:
			if ref != nil {
				return b.get(ctx, ref, id)
			}
		case codes.NotFound:
		case codes.PermissionDenied:
			log.Printf("actor lookup skipped atespace %s: %v", space, err)
		default:
			if failed == nil {
				failed = err
			}
		}
	}
	if failed != nil {
		return ateActor{}, failed
	}
	return ateActor{}, notFound
}

// findInSpace returns nil when the atespace has no actor with this UID.
func (b *ateBackend) findInSpace(ctx context.Context, space, id string) (*ateapi.ObjectRef, error) {
	opts := &ateapi.ListOptions{PageSize: 100}
	for range 1000 {
		page, err := b.control.ListActors(ctx, &ateapi.ListActorsRequest{Atespace: space, Options: opts})
		if err != nil {
			return nil, err
		}
		for _, item := range page.GetActors() {
			m := item.GetMetadata()
			if m.GetUid() == id && m.GetAtespace() == space && m.GetName() != "" {
				return &ateapi.ObjectRef{Atespace: m.Atespace, Name: m.Name}, nil
			}
		}
		next := page.GetNextPageToken()
		if next == "" {
			return nil, nil
		}
		if next == opts.PageToken {
			return nil, status.Error(codes.Unavailable, "ATE list did not advance")
		}
		opts.PageToken = next
	}
	return nil, status.Error(codes.Unavailable, "ATE actor list exceeded page limit")
}

func (b *ateBackend) ResolveEndpoint(ctx context.Context, req *meshv1.ResolveEndpointRequest) (*meshv1.ResolveEndpointResponse, error) {
	if req.TenantId != b.cfg.TenantID {
		return nil, notFound
	}
	a, err := b.lookup(ctx, req.ActorUid)
	if err != nil {
		return nil, err
	}
	if req.ActivationId != "" && req.ActivationId != a.activation() {
		return nil, notFound
	}
	if a.state == ateapi.ActorState_ACTOR_STATE_SUSPENDED || a.state == ateapi.ActorState_ACTOR_STATE_RESUMING {
		return &meshv1.ResolveEndpointResponse{RuntimeBinding: a.binding(), Parked: true}, nil
	}
	if !a.running() {
		return nil, notFound
	}
	return &meshv1.ResolveEndpointResponse{RuntimeBinding: a.binding(), UpstreamUri: b.upstream(a)}, nil
}

// Each UID owns one route for its lifetime. Restores change the activation,
// but neither the route ID nor its ownership epoch.
func (b *ateBackend) LookupRoute(ctx context.Context, req *meshv1.LookupRouteRequest) (*meshv1.LookupRouteResponse, error) {
	if req.TenantId != b.cfg.TenantID {
		return nil, notFound
	}
	a, err := b.lookup(ctx, actorUIDFromRoute(req.RouteId))
	if err != nil {
		return nil, err
	}
	return &meshv1.LookupRouteResponse{
		TenantId: b.cfg.TenantID, ActorUid: a.uid, Zone: b.cfg.ZoneMap[a.space], Endpoint: b.upstream(a), RouteEpoch: 1,
	}, nil
}

// A cancelled waiter must not cancel a shared resume. Bound the operation even
// if all callers leave.
func (b *ateBackend) activate(ctx context.Context, key string, fn func(context.Context) (ateActor, error)) (*meshv1.RuntimeBinding, error) {
	result := b.flights.DoChan(key, func() (any, error) {
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.flightTimeout)
		defer cancel()
		return fn(work)
	})
	select {
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(ateActor).binding(), nil
	}
}

func (b *ateBackend) egressPolicyFor(a ateActor) *ateapi.EgressPolicy {
	zone := b.cfg.ZoneMap[a.space]
	template := b.cfg.TemplateMap[zone]
	if template == nil || template.GetAtespace() != a.space {
		return nil
	}
	return b.cfg.EgressPolicyMap[zone]
}

var errSuspended = status.Error(codes.Aborted, "a suspend replaced this wake")

// suspendCount fences a wake. Read it before the lookup of the actor, so a
// Suspend between the lookup and the resume also makes the wake stale.
func (b *ateBackend) suspendCount() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.suspends
}

func (b *ateBackend) stale(uid string, gen uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.suspendGen[uid] > gen
}

// beginWake registers a resume of an inactive actor, so that Suspend can stop
// it. The caller must call end.
func (b *ateBackend) beginWake(ctx context.Context, uid, sourceActivation string, gen uint64) (_ context.Context, _ *activeWake, end func(), err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suspendGen[uid] > gen {
		return nil, nil, nil, errSuspended
	}
	ctx, cancel := context.WithCancel(ctx)
	w := &activeWake{cancel: cancel, done: make(chan struct{}), sourceActivation: sourceActivation}
	if b.activeWakes[uid] == nil {
		b.activeWakes[uid] = make(map[*activeWake]struct{})
	}
	b.activeWakes[uid][w] = struct{}{}
	return ctx, w, func() {
		cancel()
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.activeWakes[uid], w)
		if len(b.activeWakes[uid]) == 0 {
			delete(b.activeWakes, uid)
		}
		close(w.done)
	}, nil
}

// holdDemand holds mu, so a stale wake cannot restore demand that a Suspend
// removed.
func (b *ateBackend) holdDemand(a ateActor, w *activeWake, gen uint64, ttl time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suspendGen[a.uid] > gen {
		return errSuspended
	}
	if rev := b.demand.hold(a, ttl); rev > 0 {
		w.demandRev = rev
	}
	return nil
}

// settleDemand applies the result of a wake to its demand. After a Suspend, the
// demand can belong to a later wake, so a stale wake changes nothing.
func (b *ateBackend) settleDemand(a, current ateActor, w *activeWake, gen uint64, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suspendGen[a.uid] > gen {
		return
	}
	switch status.Code(err) {
	case codes.OK:
		if current.uid == a.uid {
			b.demand.hold(current, b.cfg.WakeHandoffGrace)
		} else {
			b.demand.hold(a, b.cfg.WakeHandoffGrace)
		}
	case codes.ResourceExhausted, codes.Unavailable, codes.DeadlineExceeded, codes.Canceled:
		// The caller tries again. The demand stays, so the pool can get its
		// first worker between the tries.
	default:
		// Another wake can still wait for a worker, or a concurrent EnsureActor
		// may have already succeeded and advanced the demand revision for grace.
		// Only clear if no other wake is active and no newer hold superseded w.
		delete(b.activeWakes[a.uid], w)
		if len(b.activeWakes[a.uid]) == 0 && w.demandRev > 0 {
			b.demand.clearIfAtMost(a, w.demandRev)
		}
	}
}

// clearIdleDemand removes demand only if no active wake exists and the stored
// demand either predates stopWakes (rev <= maxRev) or came from an actor
// version strictly older than suspendedVersion.
func (b *ateBackend) clearIdleDemand(a ateActor, suspendedVersion int64, maxRev uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.activeWakes[a.uid]) != 0 {
		return
	}
	b.demand.clearBeforeSuspend(a, suspendedVersion, maxRev)
}

// stopWakes makes each earlier wake of the actor stale, cancels those in
// progress, removes their demand and waits for their end. It returns any
// replacement activation IDs produced by stopped wakes that started from
// reqActivation, plus the demand revision immediately after clearing.
func (b *ateBackend) stopWakes(ctx context.Context, a ateActor, reqActivation string) ([]string, uint64, error) {
	b.mu.Lock()
	b.suspends++
	b.suspendGen[a.uid] = b.suspends
	stopped := slices.Collect(maps.Keys(b.activeWakes[a.uid]))
	for _, w := range stopped {
		w.cancel()
	}
	b.demand.clear(a)
	demandRev := b.demand.currentRev()
	b.mu.Unlock()
	var replaced []string
	for _, w := range stopped {
		select {
		case <-w.done:
			if w.sourceActivation == reqActivation && w.resumedActivation != "" {
				replaced = append(replaced, w.resumedActivation)
			}
		case <-ctx.Done():
			return nil, 0, status.FromContextError(ctx.Err()).Err()
		}
	}
	return replaced, demandRev, nil
}

// checkGuards refuses to change an actor without the values that fence it.
func (a ateActor) checkGuards(call string) error {
	if a.uid == "" || a.version <= 0 {
		return status.Errorf(codes.FailedPrecondition, "ATE %s requires UID and version preconditions", call)
	}
	return nil
}

// explainGuards names the flag that ATE v1.0 needs. Its server refuses each
// request that has a field it does not know, before any change. Log the
// diagnostic because the mesh reduces FailedPrecondition to unavailable.
func (b *ateBackend) explainGuards(err error) error {
	if b.cfg.OmitPreconditions || status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "unknown field") {
		return err
	}
	msg := "ATE does not know the version and UID preconditions; upgrade it to v1.1, or set --ate-preconditions=false"
	log.Printf("%s: %v", msg, err)
	return status.Error(codes.FailedPrecondition, msg)
}

// resume needs the suspendCount from before the lookup of the actor.
func (b *ateBackend) resume(ctx context.Context, a ateActor, gen uint64) (ateActor, error) {
	if err := a.checkGuards("resume"); err != nil {
		return ateActor{}, err
	}
	if b.stale(a.uid, gen) {
		return ateActor{}, errSuspended
	}
	// Reconcile the egress policy of an actor in the atespace of the template
	// before each resume. Other atespaces of the zone keep their policies.
	if err := b.ensureEgressPolicy(ctx, a.ref(), b.egressPolicyFor(a)); err != nil {
		return ateActor{}, err
	}
	if a.running() {
		// The actor already has a worker, so it raises no demand.
		if b.stale(a.uid, gen) {
			return ateActor{}, errSuspended
		}
		return a, nil
	}
	ctx, w, end, err := b.beginWake(ctx, a.uid, a.activation(), gen)
	if err != nil {
		return ateActor{}, err
	}
	defer end()
	current, resumed, err := b.resumeWithRetry(ctx, a, w, gen)
	if err == nil && resumed {
		w.resumedActivation = current.activation()
	}
	b.settleDemand(a, current, w, gen, err)
	if b.stale(a.uid, gen) {
		return ateActor{}, errSuspended
	}
	return current, err
}

// resumeWithRetry waits for a worker and for restore completion. A pool that
// scales up can have no free worker when the wake arrives, and the demand of
// this actor is what starts one in a pool that scaled to zero. Upstream ATE
// only finalizes the worker assignment when state reaches RUNNING.
func (b *ateBackend) resumeWithRetry(ctx context.Context, a ateActor, w *activeWake, gen uint64) (ateActor, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.ResumeRetryTimeout)
	defer cancel()
	backoff := b.resumeBackoff
	initialGen := a.lastAssignedGeneration
	var last error
	var owned bool
	var ownedGen int32
	var ownedVer int64
	matchesOwned := func(cur ateActor) bool {
		if !owned {
			return false
		}
		if cur.lastAssignedGeneration != ownedGen {
			return false
		}
		if ownedGen > 0 {
			return true
		}
		return cur.version == ownedVer+1
	}
	for {
		if last != nil {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ateActor{}, false, last
			case <-timer.C:
			}
			backoff = min(2*backoff, b.resumeBackoffLimit)
			// Another wake can have resumed the actor or moved its version.
			fresh, err := b.get(ctx, a.ref(), a.uid)
			if err != nil {
				if timedOut(ctx, err) {
					return ateActor{}, false, last
				}
				if !waitsForWorker(err) {
					return ateActor{}, false, err
				}
				last = err
				continue
			}
			if fresh.running() {
				return fresh, matchesOwned(fresh), nil
			}
			// A newer restore generation while still suspended means another
			// resume+suspend cycle superseded the suspension this wake targeted.
			if fresh.state == ateapi.ActorState_ACTOR_STATE_SUSPENDED && fresh.lastAssignedGeneration != initialGen {
				return ateActor{}, false, notFound
			}
			if fresh.state != ateapi.ActorState_ACTOR_STATE_RESUMING {
				owned = false
			}
			a = fresh
		}
		// Each attempt renews the demand before ATE looks for a worker.
		if err := b.holdDemand(a, w, gen, b.cfg.WakeDemandTTL); err != nil {
			return ateActor{}, false, err
		}
		req := &ateapi.ResumeActorRequest{Actor: a.ref()}
		if !b.cfg.OmitPreconditions {
			req.Options = &ateapi.ResumeActorRequest_Options{Version: a.version, Uid: a.uid}
		}
		resp, err := b.control.ResumeActor(ctx, req)
		if err == nil {
			current, err := b.observe(ctx, resp.GetActor(), a.ref(), a.uid)
			if err != nil {
				return ateActor{}, false, err
			}
			if resp.GetResumed() {
				owned = true
				ownedGen = current.lastAssignedGeneration
				ownedVer = current.version
			} else {
				owned = false
			}
			if current.running() {
				return current, resp.GetResumed(), nil
			}
			if current.state == ateapi.ActorState_ACTOR_STATE_RESUMING {
				a = current
				last = status.Error(codes.Unavailable, "ATE actor is still resuming")
				continue
			}
			return ateActor{}, false, status.Error(codes.Unavailable, "ATE actor is not active")
		}
		switch code := status.Code(err); {
		case waitsForWorker(err):
			last = err
		case code == codes.FailedPrecondition || code == codes.Aborted:
			// A concurrent wake of the same actor can have won or be restoring it.
			if fresh, getErr := b.get(ctx, a.ref(), a.uid); getErr == nil {
				if fresh.running() {
					return fresh, matchesOwned(fresh), nil
				}
				if fresh.state == ateapi.ActorState_ACTOR_STATE_RESUMING {
					a = fresh
					last = status.Error(codes.Unavailable, "ATE actor is still resuming")
					continue
				}
			}
			return ateActor{}, false, err
		case timedOut(ctx, err) && last != nil:
			// The last refusal says more than the deadline that ended the wait.
			return ateActor{}, false, last
		default:
			return ateActor{}, false, b.explainGuards(err)
		}
	}
}

// timedOut also reads the code, because gRPC can report the deadline a moment
// before ctx does.
func timedOut(ctx context.Context, err error) bool {
	return ctx.Err() != nil || status.Code(err) == codes.DeadlineExceeded
}

func waitsForWorker(err error) bool {
	code := status.Code(err)
	return code == codes.ResourceExhausted || code == codes.Unavailable
}

func (a ateActor) matchesWakeFence(activationID string) bool {
	if activationID == a.activation() {
		return true
	}
	if (a.state == ateapi.ActorState_ACTOR_STATE_SUSPENDED || a.state == ateapi.ActorState_ACTOR_STATE_RESUMING) &&
		a.suspendedFrom != "" && activationID == a.suspendedFrom {
		return true
	}
	if a.running() && slices.Contains(a.resumedFrom, activationID) {
		return true
	}
	return false
}

func (b *ateBackend) Wake(ctx context.Context, req *meshv1.WakeRequest) (*meshv1.WakeResponse, error) {
	if req.TenantId != b.cfg.TenantID || !validID(req.ActorUid) || req.ActivationId == "" {
		return nil, notFound
	}
	key := "wake/" + req.ActorUid + "/" + req.ActivationId
	binding, err := b.activate(ctx, key, func(work context.Context) (ateActor, error) {
		gen := b.suspendCount()
		a, err := b.lookup(work, req.ActorUid)
		if err != nil {
			return ateActor{}, err
		}
		if !a.matchesWakeFence(req.ActivationId) {
			return ateActor{}, notFound
		}
		sourceAct := a.activation()
		current, err := b.resume(work, a, gen)
		if err != nil {
			return ateActor{}, err
		}
		b.recordResumedFrom(current.uid, current.activation(), req.ActivationId, sourceAct, a.suspendedFrom)
		return current, nil
	})
	if err != nil {
		return nil, err
	}
	return &meshv1.WakeResponse{RuntimeBinding: binding}, nil
}

func (b *ateBackend) EnsureActor(ctx context.Context, req *meshv1.EnsureActorRequest) (*meshv1.EnsureActorResponse, error) {
	if req.TenantId != b.cfg.TenantID || req.ActorId == "" {
		return nil, notFound
	}
	binding, err := b.activate(ctx, "ensure/"+req.ActorId, func(work context.Context) (ateActor, error) {
		return b.ensure(work, req.ActorId)
	})
	if err != nil {
		return nil, err
	}
	return &meshv1.EnsureActorResponse{RuntimeBinding: binding}, nil
}

// Only a qualified zone/name can provision. Bare IDs are durable UIDs.
func (b *ateBackend) ensure(ctx context.Context, id string) (ateActor, error) {
	gen := b.suspendCount()
	zone, name, qualified := strings.Cut(id, "/")
	if !qualified {
		a, err := b.lookup(ctx, id)
		if err != nil {
			return ateActor{}, err
		}
		return b.resume(ctx, a, gen)
	}
	template := b.cfg.TemplateMap[zone]
	if template == nil || !validID(name) {
		return ateActor{}, notFound
	}
	ref := &ateapi.ObjectRef{Atespace: template.Atespace, Name: name}
	a, err := b.get(ctx, ref, "")
	if status.Code(err) == codes.NotFound {
		created, createErr := b.control.CreateActor(ctx, &ateapi.CreateActorRequest{Actor: &ateapi.Actor{
			Metadata: &ateapi.ResourceMetadata{Atespace: ref.Atespace, Name: ref.Name}, ActorTemplate: template,
		}})
		switch status.Code(createErr) {
		case codes.OK:
			a, err = b.observe(ctx, created, ref, "")
		case codes.AlreadyExists:
			a, err = b.get(ctx, ref, "")
		default:
			return ateActor{}, createErr
		}
	}
	if err != nil {
		return ateActor{}, err
	}
	return b.resume(ctx, a, gen)
}

// ensureEgressPolicy gives the actor the configured rules. An actor that has a
// policy gets the current rules, so a change of the map reaches it on the next
// resume. ATE refuses an update without the stored UID and version.
func (b *ateBackend) ensureEgressPolicy(ctx context.Context, ref *ateapi.ObjectRef, want *ateapi.EgressPolicy) error {
	if want == nil {
		return nil
	}
	policy := &ateapi.EgressPolicy{
		Metadata: &ateapi.ResourceMetadata{Atespace: ref.Atespace, Name: egressPolicyName},
		Rules:    want.Rules,
	}
	_, err := b.control.CreateActorEgressPolicy(ctx, &ateapi.CreateActorEgressPolicyRequest{Actor: ref, EgressPolicy: policy})
	if status.Code(err) != codes.AlreadyExists {
		return err
	}
	stored, err := b.control.GetActorEgressPolicy(ctx, &ateapi.GetActorEgressPolicyRequest{Actor: ref, Name: egressPolicyName})
	if err != nil {
		return err
	}
	if proto.Equal(&ateapi.EgressPolicy{Rules: stored.GetRules()}, &ateapi.EgressPolicy{Rules: want.Rules}) {
		return nil
	}
	policy.Metadata.Uid = stored.GetMetadata().GetUid()
	policy.Metadata.Version = stored.GetMetadata().GetVersion()
	_, err = b.control.UpdateActorEgressPolicy(ctx, &ateapi.UpdateActorEgressPolicyRequest{Actor: ref, EgressPolicy: policy})
	return err
}

func (b *ateBackend) Suspend(ctx context.Context, req *meshv1.SuspendRequest) (*meshv1.SuspendResponse, error) {
	if req.TenantId != b.cfg.TenantID || req.ActivationId == "" {
		return nil, notFound
	}
	a, err := b.lookup(ctx, req.ActorUid)
	if err != nil {
		return nil, err
	}
	if a.activation() != req.ActivationId {
		return nil, notFound
	}
	replaced, demandRev, err := b.stopWakes(ctx, a, req.ActivationId)
	if err != nil {
		return nil, err
	}
	// A wake can have resumed the actor before stopping. Suspend its new
	// activation only when the stopped wake itself produced it from the
	// activation named in this request.
	if a, err = b.get(ctx, a.ref(), a.uid); err != nil {
		return nil, err
	}
	if a.activation() != req.ActivationId && !slices.Contains(replaced, a.activation()) {
		return nil, notFound
	}
	if a.state == ateapi.ActorState_ACTOR_STATE_SUSPENDED {
		return &meshv1.SuspendResponse{}, nil
	}
	if err := a.checkGuards("suspend"); err != nil {
		return nil, err
	}
	options := &ateapi.SuspendOptions{Mode: ateapi.DurabilityMode_DURABILITY_MODE_ASYNCHRONOUS}
	if !b.cfg.OmitPreconditions {
		options.Version, options.Uid = a.version, a.uid
	}
	resp, err := b.control.SuspendActor(ctx, &ateapi.SuspendActorRequest{Actor: a.ref(), Options: options})
	if err != nil {
		b.clearIdleDemand(a, 0, demandRev)
		return nil, b.explainGuards(err)
	}
	// Use the version from SuspendActor's own response rather than observe(),
	// which re-reads the live actor when a subsequent wake already advanced it.
	suspendedVer := resp.GetActor().GetMetadata().GetVersion()
	if _, err := b.observe(ctx, resp.GetActor(), a.ref(), a.uid); err != nil {
		b.clearIdleDemand(a, suspendedVer, demandRev)
		return nil, err
	}
	b.clearIdleDemand(a, suspendedVer, demandRev)
	return &meshv1.SuspendResponse{}, nil
}

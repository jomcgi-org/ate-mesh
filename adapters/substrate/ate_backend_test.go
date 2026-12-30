package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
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
	"google.golang.org/protobuf/proto"
)

const suspended, running = ateapi.ActorState_ACTOR_STATE_SUSPENDED, ateapi.ActorState_ACTOR_STATE_RUNNING

var (
	validJWT        = "header." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":2000000000}`)) + ".signature"
	errUnknownField = status.Error(codes.InvalidArgument, `request: Invalid value: unknown field with protobuf tag 2`)
	noWorker        = status.Error(codes.ResourceExhausted, "no free worker")
)

type testVerifier struct{}

func (testVerifier) Verify(_ context.Context, raw string) (actorIdentity, error) {
	id := actorIdentity{Atespace: "dev", ActorName: "worker", ActorUID: "u1", Expiry: time.Unix(2000000000, 0)}
	switch raw {
	case validJWT:
	case "no-uid":
		id.ActorUID = ""
	case "no-space":
		id.Atespace = ""
	case "no-name":
		id.ActorName = ""
	case "no-keys":
		return actorIdentity{}, reject(reasonKeysUnavailable)
	default:
		return actorIdentity{}, errors.New("bad signature")
	}
	return id, nil
}

type fakeControl struct {
	ateapi.UnimplementedControlServer
	mu           sync.Mutex
	actors       map[string]*ateapi.Actor
	resumes      int
	suspends     int
	suspendErr   error
	resumeResult *ateapi.Actor
	creates      int
	noGuards     bool  // refuse version and UID preconditions, as ATE v1.0 does
	getErr       error // for each GetActor
	resumeGate   <-chan struct{}
	// resumeErr can refuse the nth resume, from 1. It runs with mu held.
	resumeErr   func(n int, a *ateapi.Actor) error
	onGet       func(a *ateapi.Actor) // runs before each read, with mu held
	createState ateapi.ActorState     // state of a created actor; default SUSPENDED
	listErrs    map[string]error      // by atespace
	policies    map[string]*ateapi.EgressPolicy
	policyErr   error
	calls       []string // policy writes and resumes, in order
}

// The policy methods follow ATE: create refuses a second policy, and update
// needs the stored UID and version.
func (f *fakeControl) CreateActorEgressPolicy(_ context.Context, req *ateapi.CreateActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policyErr != nil {
		return nil, f.policyErr
	}
	if _, err := f.find(req.Actor); err != nil {
		return nil, status.Error(codes.FailedPrecondition, "parent Actor does not exist")
	}
	m := req.GetEgressPolicy().GetMetadata()
	if m.GetAtespace() != req.Actor.Atespace || m.GetName() != "default" {
		return nil, status.Error(codes.InvalidArgument, "bad policy metadata")
	}
	if f.policies[req.Actor.Name] != nil {
		return nil, status.Error(codes.AlreadyExists, "EgressPolicy already exists")
	}
	p := proto.CloneOf(req.EgressPolicy)
	p.Metadata.Uid, p.Metadata.Version = "policy-uid", 1
	if f.policies == nil {
		f.policies = map[string]*ateapi.EgressPolicy{}
	}
	f.policies[req.Actor.Name] = p
	f.calls = append(f.calls, "create-policy")
	return proto.CloneOf(p), nil
}

func (f *fakeControl) GetActorEgressPolicy(_ context.Context, req *ateapi.GetActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.policies[req.Actor.GetName()]
	if p == nil || req.Name != "default" {
		return nil, status.Error(codes.NotFound, "no policy")
	}
	return proto.CloneOf(p), nil
}

func (f *fakeControl) UpdateActorEgressPolicy(_ context.Context, req *ateapi.UpdateActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, m := f.policies[req.Actor.GetName()], req.GetEgressPolicy().GetMetadata()
	if p == nil {
		return nil, status.Error(codes.NotFound, "no policy")
	}
	if m.GetUid() == "" || m.GetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "EgressPolicy UID and version are required")
	}
	if m.Uid != p.Metadata.Uid || m.Version != p.Metadata.Version {
		return nil, status.Error(codes.Aborted, "EgressPolicy version conflict")
	}
	p.Rules = proto.CloneOf(req.EgressPolicy).Rules
	p.Metadata.Version++
	f.calls = append(f.calls, "update-policy")
	return proto.CloneOf(p), nil
}

func (f *fakeControl) find(ref *ateapi.ObjectRef) (*ateapi.Actor, error) {
	a := f.actors[ref.GetName()]
	if a == nil || a.Metadata.Atespace != ref.GetAtespace() {
		return nil, status.Error(codes.NotFound, "no such actor")
	}
	return a, nil
}

func (f *fakeControl) GetActor(_ context.Context, req *ateapi.GetActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.find(req.Actor)
	if err != nil {
		return nil, err
	}
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.onGet != nil {
		f.onGet(a)
	}
	return proto.Clone(a).(*ateapi.Actor), nil
}

func (f *fakeControl) ListActors(_ context.Context, req *ateapi.ListActorsRequest) (*ateapi.ListActorsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.listErrs[req.Atespace]; err != nil {
		return nil, err
	}
	// Exercise pagination even with just one actor.
	if req.GetOptions().GetPageToken() == "" {
		return &ateapi.ListActorsResponse{NextPageToken: "last"}, nil
	}
	resp := &ateapi.ListActorsResponse{}
	for _, a := range f.actors {
		if req.Atespace == "" || req.Atespace == a.Metadata.Atespace {
			resp.Actors = append(resp.Actors, proto.Clone(a).(*ateapi.Actor))
		}
	}
	return resp, nil
}

func (f *fakeControl) SuspendActor(_ context.Context, req *ateapi.SuspendActorRequest) (*ateapi.SuspendActorResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.suspends++
	a, err := f.find(req.Actor)
	if err != nil {
		return nil, err
	}
	if req.Options.GetMode() != ateapi.DurabilityMode_DURABILITY_MODE_ASYNCHRONOUS {
		return nil, status.Error(codes.InvalidArgument, "expected asynchronous suspend")
	}
	if f.noGuards {
		if req.Options.GetUid() != "" || req.Options.GetVersion() != 0 {
			return nil, errUnknownField
		}
	} else if req.Options.GetUid() != a.Metadata.Uid || req.Options.GetVersion() != a.Metadata.Version {
		return nil, status.Error(codes.Aborted, "stale actor")
	}
	if f.suspendErr != nil {
		return nil, f.suspendErr
	}
	a.Metadata.Version++
	a.Status = &ateapi.ActorStatus{
		State:                  ateapi.ActorState_ACTOR_STATE_SUSPENDED,
		LastAssignedGeneration: a.GetStatus().GetLastAssignedGeneration() + 1,
	}
	return &ateapi.SuspendActorResponse{Actor: proto.CloneOf(a)}, nil
}

func (f *fakeControl) ResumeActor(ctx context.Context, req *ateapi.ResumeActorRequest) (*ateapi.ResumeActorResponse, error) {
	f.mu.Lock()
	f.resumes++
	f.calls = append(f.calls, "resume")
	gate := f.resumeGate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.find(req.Actor)
	if err != nil {
		return nil, err
	}
	if f.noGuards {
		if req.Options != nil {
			return nil, errUnknownField
		}
	} else if a.Metadata.Uid != req.Options.GetUid() || a.Metadata.Version != req.Options.GetVersion() {
		return nil, status.Error(codes.Aborted, "stale actor")
	}
	if f.resumeErr != nil {
		if err := f.resumeErr(f.resumes, a); err != nil {
			return nil, err
		}
	}
	if f.resumeResult != nil {
		return &ateapi.ResumeActorResponse{Actor: proto.CloneOf(f.resumeResult)}, nil
	}
	a.Metadata.Version++
	a.Status.State = ateapi.ActorState_ACTOR_STATE_RUNNING
	return &ateapi.ResumeActorResponse{Actor: proto.Clone(a).(*ateapi.Actor), Resumed: true}, nil
}

func (f *fakeControl) CreateActor(_ context.Context, req *ateapi.CreateActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	a := req.GetActor()
	m := a.GetMetadata()
	if m.GetAtespace() != "dev" || m.GetName() != "new" || m.GetUid() != "" ||
		!proto.Equal(a.ActorTemplate, &ateapi.ObjectRef{Atespace: "dev", Name: "base"}) {
		return nil, status.Error(codes.InvalidArgument, "unexpected creation request")
	}
	if f.actors[m.Name] != nil {
		return nil, status.Error(codes.AlreadyExists, "name taken")
	}
	m.Uid, m.Version = "assigned-by-ate", 1
	a.Status = &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_SUSPENDED}
	if f.createState != ateapi.ActorState_ACTOR_STATE_UNSPECIFIED {
		a.Status.State = f.createState
	}
	f.actors[m.Name] = a
	return proto.Clone(a).(*ateapi.Actor), nil
}

func newFakeControl(state ateapi.ActorState) *fakeControl {
	return &fakeControl{actors: map[string]*ateapi.Actor{
		"worker": {
			Metadata: &ateapi.ResourceMetadata{Atespace: "dev", Name: "worker", Uid: "u1", Version: 7},
			Status:   &ateapi.ActorStatus{State: state},
		},
	}}
}

func setup(t *testing.T, state ateapi.ActorState) (*ateBackend, *fakeControl) {
	t.Helper()
	f := newFakeControl(state)
	s := grpc.NewServer()
	ateapi.RegisterControlServer(s, f)
	conn := dialTest(t, serveGRPC(t, s), insecure.NewCredentials())
	b, err := newATEBackend(ateConfig{
		TenantID:      "team",
		RouterBaseURL: "https://router.example/",
		ZoneMap:       map[string]string{"dev": "coder"},
		TemplateMap:   map[string]*ateapi.ObjectRef{"coder": {Atespace: "dev", Name: "base"}},
	}, ateapi.NewControlClient(conn), testVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	b.now = func() time.Time { return time.Unix(1999999900, 0) }
	return b, f
}

func requireCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func TestATEVerifyCaller(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	ctx := t.Context()

	req := &meshv1.VerifyCallerRequest{Credential: validJWT}
	res, err := b.VerifyCaller(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	p := res.Principal
	want := &meshv1.RuntimeBinding{ActorUid: "u1", ActivationId: "v7", RuntimeRef: "dev/worker"}
	if p.TenantId != "team" || p.ActorId != "u1" || p.Zone != "coder" ||
		res.GetSessionEpoch() != 7 || !proto.Equal(p.RuntimeBinding, want) ||
		!p.ExpiresAt.AsTime().Equal(time.Unix(2000000000, 0)) {
		t.Fatalf("unexpected principal or epoch: %v", res)
	}
	b.now = func() time.Time { return time.Unix(1999999999, 0) }
	again, err := b.VerifyCaller(ctx, req)
	if err != nil || !proto.Equal(again.Principal.ExpiresAt, p.ExpiresAt) {
		t.Fatalf("expiry moved: %v, %v", again, err)
	}
	b.now = func() time.Time { return time.Unix(2000000000, 0) }
	_, err = b.VerifyCaller(ctx, req)
	requireCode(t, err, codes.Unauthenticated)
	b.now = func() time.Time { return time.Unix(1999999999, 0) }
	if len(p.AttestedTopics) != 2 ||
		!proto.Equal(p.AttestedTopics[0], &meshv1.Topic{Kind: "role", Key: "coder", Source: meshv1.Topic_ATTESTED}) ||
		!proto.Equal(p.AttestedTopics[1], &meshv1.Topic{Kind: "atespace", Key: "dev", Source: meshv1.Topic_ATTESTED}) {
		t.Fatalf("unexpected topics: %v", p.AttestedTopics)
	}
	for _, token := range []string{"", "invalid", "no-uid", "no-name", "no-space"} {
		_, err := b.VerifyCaller(ctx, &meshv1.VerifyCallerRequest{Credential: token})
		requireCode(t, err, codes.Unauthenticated)
	}
	f.mu.Lock()
	f.actors["worker"].Metadata.Uid = "replacement"
	f.mu.Unlock()
	_, err = b.VerifyCaller(ctx, req)
	requireCode(t, err, codes.Unauthenticated)
	_, err = b.ResolveEndpoint(ctx, &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
	requireCode(t, err, codes.NotFound)
	_, err = b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	requireCode(t, err, codes.NotFound)
	_, err = b.EnsureActor(ctx, &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "u1"})
	requireCode(t, err, codes.NotFound)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.creates != 0 || f.resumes != 0 {
		t.Fatal("recycled name caused a create or resume")
	}
}

func TestPrivilegedZones(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	f.mu.Lock()
	f.actors["worker"].Metadata.Atespace = "intsec"
	f.mu.Unlock()
	b.verifier = spaceVerifier{"intsec"}
	_, err := b.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: validJWT})
	requireCode(t, err, codes.Unauthenticated)
	for _, zone := range []string{"human_operator", "custom_admin"} {
		_, err := newATEBackend(ateConfig{TenantID: "team", RouterBaseURL: "https://example.org", ZoneMap: map[string]string{"dev": zone}, HumanAdminZones: []string{"custom_admin"}}, nil, nil)
		if err == nil {
			t.Fatalf("accepted actor mapping to %s", zone)
		}
	}
}

type spaceVerifier struct{ space string }

func (v spaceVerifier) Verify(context.Context, string) (actorIdentity, error) {
	return actorIdentity{Atespace: v.space, ActorName: "worker", ActorUID: "u1", Expiry: time.Unix(2000000000, 0)}, nil
}

func TestRequireFencedResume(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_SUSPENDED)
	for _, id := range []string{"worker", "new", "missing-uid"} {
		_, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: id})
		requireCode(t, err, codes.NotFound)
	}
	for _, a := range []ateActor{{uid: "u1"}, {version: 7}} {
		_, err := b.resume(t.Context(), a, b.suspendCount())
		requireCode(t, err, codes.FailedPrecondition)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.creates != 0 || f.resumes != 0 {
		t.Fatal("unfenced mutation")
	}
}

func TestResumeRejectsReplacementOrNewVersion(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_SUSPENDED)
	a, err := b.lookup(t.Context(), "u1")
	requireCode(t, err, codes.OK)
	for _, m := range []*ateapi.ResourceMetadata{
		{Atespace: "dev", Name: "worker", Uid: "u2", Version: 7},
		{Atespace: "dev", Name: "worker", Uid: "u1", Version: 8},
	} {
		f.mu.Lock()
		f.actors["worker"].Metadata = m
		f.mu.Unlock()
		_, err := b.resume(t.Context(), a, b.suspendCount())
		requireCode(t, err, codes.Aborted)
	}
}

func TestResumeChecksReturnedActor(t *testing.T) {
	for _, tc := range []struct {
		uid   string
		state ateapi.ActorState
		want  codes.Code
	}{
		{"replacement", ateapi.ActorState_ACTOR_STATE_RUNNING, codes.NotFound},
		{"u1", ateapi.ActorState_ACTOR_STATE_SUSPENDED, codes.Unavailable},
	} {
		b, f := setup(t, ateapi.ActorState_ACTOR_STATE_SUSPENDED)
		f.mu.Lock()
		f.resumeResult = &ateapi.Actor{
			Metadata: &ateapi.ResourceMetadata{Atespace: "dev", Name: "worker", Uid: tc.uid, Version: 8},
			Status:   &ateapi.ActorStatus{State: tc.state},
		}
		f.mu.Unlock()
		_, err := b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
		requireCode(t, err, tc.want)
	}
}

func TestAssignmentActivation(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	for _, tc := range []struct {
		state           ateapi.ActorState
		pod, activation string
		epoch           int64
		gen             int32
		want            string
		wantParked      bool
	}{
		{ateapi.ActorState_ACTOR_STATE_RUNNING, "pod", "activation", 3, 2, "activation", false},
		{ateapi.ActorState_ACTOR_STATE_RUNNING, "pod", "", 3, 2, "g2-pod-3", false},
		{ateapi.ActorState_ACTOR_STATE_RUNNING, "pod", "", 3, 0, "g0-pod-3", false},
		{ateapi.ActorState_ACTOR_STATE_RUNNING, "", "", 3, 2, "v7", false},
		{ateapi.ActorState_ACTOR_STATE_RESUMING, "pod", "", 4, 2, "v7", true},
		{ateapi.ActorState_ACTOR_STATE_SUSPENDED, "pod", "", 4, 2, "v7", true},
		{ateapi.ActorState_ACTOR_STATE_RUNNING, "", "", 4, 0, "v7", false},
	} {
		f.mu.Lock()
		f.actors["worker"].Status = &ateapi.ActorStatus{
			State:                  tc.state,
			WorkerAssignment:       &ateapi.WorkerAssignment{WorkerPodUid: tc.pod, WorkerEpoch: tc.epoch, ActorActivationUid: tc.activation},
			LastAssignedGeneration: tc.gen,
		}
		f.mu.Unlock()
		ep, err := b.ResolveEndpoint(t.Context(), &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
		if err != nil || ep.GetRuntimeBinding().GetActivationId() != tc.want || ep.GetParked() != tc.wantParked {
			t.Fatalf("assignment %+v: got %v, %v", tc, ep, err)
		}
		if strings.Contains(ep.GetRuntimeBinding().GetActivationId(), ":") {
			t.Fatalf("activation ID %q must be meter-compatible (no colons)", ep.GetRuntimeBinding().GetActivationId())
		}
		if tc.wantParked && ep.GetUpstreamUri() != "" {
			t.Fatalf("parked/resuming actor must not return upstream URI: %v", ep)
		}
	}
}

func TestRouterMode(t *testing.T) {
	base, _ := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	for _, tc := range []struct{ mode, want string }{
		{"", "https://router.example"},
		{"path", "https://router.example/actors/u1"},
		{"header", "https://router.example"},
	} {
		cfg := base.cfg
		cfg.RouterMode = tc.mode
		b, err := newATEBackend(cfg, base.control, base.verifier)
		if err != nil {
			t.Fatalf("mode %q: %v", tc.mode, err)
		}
		ep, err := b.ResolveEndpoint(t.Context(), &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
		if err != nil || ep.GetUpstreamUri() != tc.want || ep.GetRuntimeBinding().GetRuntimeRef() != "dev/worker" {
			t.Fatalf("mode %q: endpoint %v, %v", tc.mode, ep, err)
		}
		route, err := b.LookupRoute(t.Context(), &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "u1"})
		if err != nil || route.GetEndpoint() != tc.want {
			t.Fatalf("mode %q: route %v, %v", tc.mode, route, err)
		}
	}
	cfg := base.cfg
	cfg.RouterMode = "unknown"
	if _, err := newATEBackend(cfg, base.control, base.verifier); err == nil {
		t.Fatal("accepted unknown router mode")
	}
}

func TestResolveEndpointAndRoute(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	ctx := t.Context()
	req := &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"}
	ep, err := b.ResolveEndpoint(ctx, req)
	if err != nil || ep.Parked || ep.UpstreamUri != "https://router.example" ||
		ep.RuntimeBinding.ActorUid != "u1" || ep.RuntimeBinding.ActivationId != "v7" {
		t.Fatalf("resolve on cold index: %v, %v", ep, err)
	}
	route, err := b.LookupRoute(ctx, &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "u1"})
	if err != nil || route.ActorUid != "u1" || route.Endpoint != ep.UpstreamUri || route.Zone != "coder" || route.RouteEpoch != 1 {
		t.Fatalf("route: %v, %v", route, err)
	}
	_, err = b.LookupRoute(ctx, &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "missing"})
	requireCode(t, err, codes.NotFound)
	req.ActivationId = "v6"
	_, err = b.ResolveEndpoint(ctx, req)
	requireCode(t, err, codes.NotFound)
	req.ActivationId = ""
	f.mu.Lock()
	f.actors["worker"].Status.State = ateapi.ActorState_ACTOR_STATE_CRASHED
	f.mu.Unlock()
	_, err = b.ResolveEndpoint(ctx, req)
	requireCode(t, err, codes.NotFound)
}

func TestTenantIsolation(t *testing.T) {
	b, _ := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	ctx := t.Context()
	_, err := b.ResolveEndpoint(ctx, &meshv1.ResolveEndpointRequest{TenantId: "other", ActorUid: "u1"})
	requireCode(t, err, codes.NotFound)
	_, err = b.LookupRoute(ctx, &meshv1.LookupRouteRequest{TenantId: "other", RouteId: "u1"})
	requireCode(t, err, codes.NotFound)
	_, err = b.Wake(ctx, &meshv1.WakeRequest{TenantId: "other", ActorUid: "u1", ActivationId: "v7"})
	requireCode(t, err, codes.NotFound)
	_, err = b.EnsureActor(ctx, &meshv1.EnsureActorRequest{TenantId: "other", ActorId: "u1"})
	requireCode(t, err, codes.NotFound)
	_, err = b.Suspend(ctx, &meshv1.SuspendRequest{TenantId: "other", ActorUid: "u1", ActivationId: "v7"})
	requireCode(t, err, codes.NotFound)
}

// activate checks Done after joining the flight. Hold the fake RPC until
// every caller has joined, independent of goroutine scheduling.
type waiter struct {
	context.Context
	once   sync.Once
	joined chan<- struct{}
}

func (w *waiter) Done() <-chan struct{} {
	w.once.Do(func() { w.joined <- struct{}{} })
	return w.Context.Done()
}

func TestConcurrentResume(t *testing.T) {
	for _, method := range []string{"Wake", "EnsureActor"} {
		t.Run(method, func(t *testing.T) {
			b, f := setup(t, ateapi.ActorState_ACTOR_STATE_SUSPENDED)
			gate := make(chan struct{})
			f.mu.Lock()
			f.resumeGate = gate
			f.mu.Unlock()
			const calls = 20
			joined := make(chan struct{}, calls)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			for range calls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					w := &waiter{Context: ctx, joined: joined}
					var binding *meshv1.RuntimeBinding
					var err error
					if method == "Wake" {
						var res *meshv1.WakeResponse
						res, err = b.Wake(w, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
						binding = res.GetRuntimeBinding()
					} else {
						var res *meshv1.EnsureActorResponse
						res, err = b.EnsureActor(w, &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "u1"})
						binding = res.GetRuntimeBinding()
					}
					if err != nil || binding.GetActorUid() != "u1" || binding.GetActivationId() != "v8" {
						t.Errorf("resume: %v, %v", binding, err)
					}
				}()
			}
			for range calls {
				select {
				case <-joined:
				case <-ctx.Done():
					close(gate)
					wg.Wait()
					t.Fatal("callers did not join the flight")
				}
			}
			close(gate)
			wg.Wait()
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.resumes != 1 || f.creates != 0 {
				t.Fatalf("got %d resumes and %d creates", f.resumes, f.creates)
			}
		})
	}
}

func TestEnsureActorCreatesFromTemplate(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	for _, id := range []string{"coder/new", "assigned-by-ate"} {
		res, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: id})
		if err != nil || res.RuntimeBinding.ActorUid != "assigned-by-ate" || res.RuntimeBinding.RuntimeRef != "dev/new" {
			t.Fatalf("ensure %q: %v, %v", id, res, err)
		}
	}
	_, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "other/new"})
	requireCode(t, err, codes.NotFound)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.creates != 1 || f.resumes != 1 {
		t.Fatalf("got %d creates and %d resumes", f.creates, f.resumes)
	}
}

const testPolicyMap = `{"coder":{"rules":[{"http":{
	"hostnames":["broker.apps.svc"],"ports":{"numbers":[8081]},
	"effects":{"replaceHeaders":[{"header":"authorization","prefix":"Bearer ",
		"actorJwt":{"audiences":["broker"],"expirationSeconds":900}}]}}}]}}`

func TestParseEgressPolicyMap(t *testing.T) {
	got, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	want := &ateapi.EgressPolicy{Rules: []*ateapi.EgressRule{{Http: &ateapi.HttpRule{
		Hostnames: []string{"broker.apps.svc"},
		Ports:     &ateapi.Ports{Numbers: []int32{8081}},
		Effects: &ateapi.HttpRuleEffects{ReplaceHeaders: []*ateapi.CredentialHeader{{
			Header: "authorization", Prefix: "Bearer ",
			ActorJwt: &ateapi.ActorJwtSource{Audiences: []string{"broker"}, ExpirationSeconds: 900},
		}}},
	}}}}
	if len(got) != 1 || !proto.Equal(got["coder"], want) {
		t.Fatalf("parsed %v", got)
	}
	if got, err := parseEgressPolicyMap("{}"); err != nil || len(got) != 0 {
		t.Fatalf("empty map: %v, %v", got, err)
	}
	// An explicit empty list denies all egress.
	if got, err := parseEgressPolicyMap(`{"coder":{"rules":[]}}`); err != nil || got["coder"] == nil || len(got["coder"].Rules) != 0 {
		t.Fatalf("no rules: %v, %v", got, err)
	}
	for _, raw := range []string{"", "[]", `{"coder":null}`, `{"coder":[]}`, `{"coder":{"rulez":[]}}`, `{"coder":{}}`, `{"coder":{"rules":null}}`} {
		if _, err := parseEgressPolicyMap(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestEgressPolicyMapNeedsATemplateAndAPolicy(t *testing.T) {
	base, _ := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	valid := policies["coder"]
	for name, tc := range map[string]struct {
		zones map[string]*ateapi.EgressPolicy
		ok    bool
	}{
		"template zone": {map[string]*ateapi.EgressPolicy{"coder": valid}, true},
		"unknown zone":  {map[string]*ateapi.EgressPolicy{"other": valid}, false},
		"no template":   {map[string]*ateapi.EgressPolicy{"reviewer": valid}, false},
		"empty zone":    {map[string]*ateapi.EgressPolicy{"": valid}, false},
		"no rules":      {map[string]*ateapi.EgressPolicy{"coder": {}}, true},
		"no policy":     {map[string]*ateapi.EgressPolicy{"coder": nil}, false},
	} {
		cfg := base.cfg
		cfg.ZoneMap = map[string]string{"dev": "coder", "review": "reviewer"}
		cfg.EgressPolicyMap = tc.zones
		if _, err := newATEBackend(cfg, base.control, base.verifier); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEnsureActorSetsTheEgressPolicyBeforeResume(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	b.cfg.EgressPolicyMap = policies
	ensure := func(id string, want ...string) {
		t.Helper()
		f.mu.Lock()
		f.calls = nil
		f.mu.Unlock()
		_, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: id})
		requireCode(t, err, codes.OK)
		f.mu.Lock()
		defer f.mu.Unlock()
		if !slices.Equal(f.calls, want) {
			t.Fatalf("ensure %s: calls %v, want %v", id, f.calls, want)
		}
	}
	ensure("coder/new", "create-policy", "resume")
	// The same rules need no write.
	ensure("coder/new")

	changed, err := parseEgressPolicyMap(strings.ReplaceAll(testPolicyMap, "8081", "8082"))
	if err != nil {
		t.Fatal(err)
	}
	b.cfg.EgressPolicyMap = changed
	f.mu.Lock()
	f.actors["new"].Status.State = ateapi.ActorState_ACTOR_STATE_SUSPENDED
	f.mu.Unlock()
	ensure("coder/new", "update-policy", "resume")
	f.mu.Lock()
	if got := f.policies["new"].Rules; !proto.Equal(got[0], changed["coder"].Rules[0]) {
		t.Errorf("stored rules: %v", got)
	}
	f.mu.Unlock()

	// An actor in the template atespace gets its policy on both qualified and
	// bare-UID EnsureActor. Another atespace in the same zone is left alone.
	ensure("coder/worker", "create-policy")
	f.mu.Lock()
	delete(f.policies, "worker")
	f.mu.Unlock()
	ensure("u1", "create-policy")

	b.cfg.ZoneMap["jobs"] = "coder"
	f.mu.Lock()
	f.actors["job"] = &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "jobs", Name: "job", Uid: "u-job", Version: 1},
		Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_SUSPENDED},
	}
	f.mu.Unlock()
	ensure("u-job", "resume")
}

// A zone with "rules": [] gets a stored policy without rules, which also removes
// the rules of an earlier configuration.
func TestAnEmptyEgressPolicyIsStoredBeforeResume(t *testing.T) {
	base, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(`{"coder":{"rules":[]}}`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := base.cfg
	cfg.EgressPolicyMap = policies
	b, err := newATEBackend(cfg, base.control, base.verifier)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, want ...string) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		if !slices.Equal(f.calls, want) {
			t.Fatalf("%s: calls %v, want %v", when, f.calls, want)
		}
		if stored := f.policies["new"]; stored == nil || len(stored.Rules) != 0 {
			t.Fatalf("%s: stored policy %v", when, stored)
		}
		f.calls = nil
	}
	ensure := &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "coder/new"}
	if _, err := b.EnsureActor(t.Context(), ensure); err != nil {
		t.Fatal(err)
	}
	expect("create", "create-policy", "resume")
	// The stored policy is equal, so it needs no write.
	if _, err := b.EnsureActor(t.Context(), ensure); err != nil {
		t.Fatal(err)
	}
	expect("again")

	// A wake removes the rules that an earlier configuration gave the actor.
	wider, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.policies["new"].Rules = wider["coder"].Rules
	f.actors["new"].Status.State = ateapi.ActorState_ACTOR_STATE_SUSPENDED
	uid := f.actors["new"].Metadata.Uid
	activation := fmt.Sprintf("v%d", f.actors["new"].Metadata.Version)
	f.mu.Unlock()
	if _, err := b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: uid, ActivationId: activation}); err != nil {
		t.Fatal(err)
	}
	expect("wake", "update-policy", "resume")
}

func TestWakeReconcilesEgressPolicyBeforeResume(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	b.cfg.EgressPolicyMap = policies

	// A failed initial creation leaves a suspended actor without a policy.
	f.mu.Lock()
	f.policyErr = status.Error(codes.PermissionDenied, "denied")
	f.mu.Unlock()
	_, err = b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "coder/new"})
	requireCode(t, err, codes.PermissionDenied)

	// Wake must not resume while policy creation still fails.
	f.mu.Lock()
	uid := f.actors["new"].Metadata.Uid
	f.calls = nil
	f.mu.Unlock()
	wakeReq := &meshv1.WakeRequest{TenantId: "team", ActorUid: uid, ActivationId: "v1"}
	_, err = b.Wake(t.Context(), wakeReq)
	requireCode(t, err, codes.PermissionDenied)
	f.mu.Lock()
	if f.resumes != 0 {
		f.mu.Unlock()
		t.Fatal("Wake resumed an actor whose egress policy failed")
	}
	// Once policy creation succeeds, concurrent Wake calls deduplicate and
	// reconcile the policy before resuming once.
	f.policyErr = nil
	f.calls = nil
	f.mu.Unlock()

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := b.Wake(t.Context(), wakeReq)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		requireCode(t, err, codes.OK)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.calls, []string{"create-policy", "resume"}) || f.resumes != 1 {
		t.Fatalf("calls %v resumes %d", f.calls, f.resumes)
	}
}

func TestEgressPolicyExpandsClusterDomain(t *testing.T) {
	base, _ := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(`{"coder":{"rules":[{"http":{"hostnames":["broker.apps.svc"],"ports":{"numbers":[8081]}}}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := base.cfg
	cfg.ClusterDomain = "example.test"
	cfg.EgressPolicyMap = policies
	b, err := newATEBackend(cfg, base.control, base.verifier)
	if err != nil {
		t.Fatal(err)
	}
	got := b.cfg.EgressPolicyMap["coder"].GetRules()[0].GetHttp().GetHostnames()
	want := []string{"broker.apps.svc.example.test", "broker.apps.svc"}
	if !slices.Equal(got, want) {
		t.Fatalf("expanded hostnames = %v, want %v", got, want)
	}
}

func TestEnsureActorSetsTheEgressPolicyOfAnActorCreatedActive(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	b.cfg.EgressPolicyMap = policies
	f.mu.Lock()
	f.createState = ateapi.ActorState_ACTOR_STATE_RUNNING
	f.mu.Unlock()
	_, err = b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "coder/new"})
	requireCode(t, err, codes.OK)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.calls, []string{"create-policy"}) {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestEnsureActorDoesNotResumeWithoutItsEgressPolicy(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	policies, err := parseEgressPolicyMap(testPolicyMap)
	if err != nil {
		t.Fatal(err)
	}
	b.cfg.EgressPolicyMap = policies
	f.mu.Lock()
	f.policyErr = status.Error(codes.PermissionDenied, "not an editor")
	f.mu.Unlock()
	_, err = b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "coder/new"})
	requireCode(t, err, codes.PermissionDenied)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resumes != 0 {
		t.Fatal("resumed an actor without its egress policy")
	}
}

func TestLookupRouteMapsHexToTheActorUUID(t *testing.T) {
	const uid = "0f8fad5b-d9cb-469f-a165-70867728950e"
	const hex = "0f8fad5bd9cb469fa16570867728950e"
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	f.mu.Lock()
	f.actors["worker"].Metadata.Uid = uid
	f.mu.Unlock()
	for _, id := range []string{hex, uid} {
		route, err := b.LookupRoute(t.Context(), &meshv1.LookupRouteRequest{TenantId: "team", RouteId: id})
		if err != nil || route.GetActorUid() != uid {
			t.Fatalf("route %q: %v, %v", id, route, err)
		}
	}
	for _, id := range []string{"", "u1", uid, strings.ToUpper(hex), hex[1:], hex + "0", "g" + hex[1:], hex + "\n"} {
		if got := actorUIDFromRoute(id); got != id {
			t.Errorf("changed %q to %q", id, got)
		}
	}
}

func TestLookupContinuesPastAFailedAtespace(t *testing.T) {
	denied := status.Error(codes.PermissionDenied, "no access")
	missing := status.Error(codes.NotFound, "no atespace")
	down := status.Error(codes.Unavailable, "down")
	for name, tc := range map[string]struct {
		id   string
		errs map[string]error
		want codes.Code
	}{
		"denied and missing before a match": {"u1", map[string]error{"a": denied, "b": missing}, codes.OK},
		"unavailable before a match":        {"u1", map[string]error{"a": down}, codes.OK},
		"unavailable and no match":          {"u2", map[string]error{"b": down, "z": denied}, codes.Unavailable},
		"denied, missing and no match":      {"u2", map[string]error{"a": denied, "b": missing}, codes.NotFound},
		"all empty":                         {"u2", nil, codes.NotFound},
	} {
		t.Run(name, func(t *testing.T) {
			b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
			b.cfg.ZoneMap = map[string]string{"a": "coder", "b": "coder", "dev": "coder", "z": "coder"}
			f.mu.Lock()
			f.listErrs = tc.errs
			f.mu.Unlock()
			_, err := b.LookupRoute(t.Context(), &meshv1.LookupRouteRequest{TenantId: "team", RouteId: tc.id})
			requireCode(t, err, tc.want)
		})
	}
}

func TestEnsureActorWithoutTemplate(t *testing.T) {
	b, _ := setup(t, ateapi.ActorState_ACTOR_STATE_SUSPENDED)
	b.cfg.TemplateMap = nil
	res, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "u1"})
	if err != nil || res.RuntimeBinding.ActorUid != "u1" || res.RuntimeBinding.ActivationId != "v8" {
		t.Fatalf("resume by UID: %v, %v", res, err)
	}
	_, err = b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "new"})
	requireCode(t, err, codes.NotFound)
}

func TestSuspendFencesActivationAndKeepsRoute(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	other, err := newATEBackend(b.cfg, b.control, testVerifier{})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.actors["worker"].Status.WorkerAssignment = &ateapi.WorkerAssignment{WorkerPodUid: "pod", WorkerEpoch: 3}
	f.mu.Unlock()
	ctx := t.Context()
	resolve := &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"}
	ep, err := other.ResolveEndpoint(ctx, resolve)
	if err != nil || ep.Parked || ep.RuntimeBinding.ActivationId != "g0-pod-3" {
		t.Fatalf("initial endpoint: %v, %v", ep, err)
	}
	stop := &meshv1.SuspendRequest{TenantId: "team", ActorUid: "u1"}
	for _, stale := range []string{"", "v7", "g0-pod-2"} {
		stop.ActivationId = stale
		_, err := b.Suspend(ctx, stop)
		requireCode(t, err, codes.NotFound)
	}
	stop.ActivationId = "g0-pod-3"
	_, err = b.Suspend(ctx, stop)
	requireCode(t, err, codes.OK)
	ep, err = other.ResolveEndpoint(ctx, resolve)
	if err != nil || !ep.Parked || ep.UpstreamUri != "" || ep.RuntimeBinding.ActivationId != "v8" {
		t.Fatalf("parked endpoint on second adapter: %v, %v", ep, err)
	}
	_, err = other.Suspend(ctx, stop)
	requireCode(t, err, codes.NotFound)
	stop.ActivationId = "v8"
	_, err = other.Suspend(ctx, stop)
	requireCode(t, err, codes.OK)
	route := &meshv1.LookupRouteRequest{TenantId: "team", RouteId: "u1"}
	before, err := b.LookupRoute(ctx, route)
	requireCode(t, err, codes.OK)
	wake := &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v8"}
	res, err := other.Wake(ctx, wake)
	if err != nil || res.RuntimeBinding.ActivationId != "v9" || res.RuntimeBinding.ActorUid != "u1" {
		t.Fatalf("wake: %v, %v", res, err)
	}
	_, err = b.Suspend(ctx, stop)
	requireCode(t, err, codes.NotFound)
	_, err = b.Wake(ctx, wake)
	requireCode(t, err, codes.NotFound)
	ep, err = b.ResolveEndpoint(ctx, resolve)
	if err != nil || ep.Parked || ep.RuntimeBinding.ActivationId != "v9" {
		t.Fatalf("stale suspend changed live endpoint: %v, %v", ep, err)
	}
	after, err := b.LookupRoute(ctx, route)
	if err != nil || !proto.Equal(before, after) {
		t.Fatalf("route changed: %v -> %v, %v", before, after, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.suspends != 1 || f.resumes != 1 {
		t.Fatalf("got %d suspends and %d resumes", f.suspends, f.resumes)
	}
}

func TestSuspendRejectedByATE(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	f.mu.Lock()
	f.suspendErr = status.Error(codes.Aborted, "actor changed during suspend")
	f.mu.Unlock()
	_, err := b.Suspend(t.Context(), &meshv1.SuspendRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	requireCode(t, err, codes.Aborted)
	ep, err := b.ResolveEndpoint(t.Context(), &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
	if err != nil || ep.Parked {
		t.Fatalf("rejected suspend changed endpoint: %v, %v", ep, err)
	}
}

func TestWakeResumesSuspendedActorWithPreSuspendActivation(t *testing.T) {
	b, f := setup(t, ateapi.ActorState_ACTOR_STATE_RUNNING)
	f.mu.Lock()
	f.actors["worker"].Status.WorkerAssignment = &ateapi.WorkerAssignment{WorkerPodUid: "pod-1", WorkerEpoch: 3}
	f.actors["worker"].Status.LastAssignedGeneration = 1
	f.mu.Unlock()
	ctx := t.Context()

	// Suspend with the running assignment activation ("g1-pod-1-3"); ATE drops
	// the worker assignment and bumps the suspended version to "v8".
	if _, err := b.Suspend(ctx, &meshv1.SuspendRequest{TenantId: "team", ActorUid: "u1", ActivationId: "g1-pod-1-3"}); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	// Session-mesh still holds the pre-suspend activation ("g1-pod-1-3") when waking.
	res, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "g1-pod-1-3"})
	if err != nil {
		t.Fatalf("wake with pre-suspend activation failed: %v", err)
	}
	if res.RuntimeBinding.ActorUid != "u1" || res.RuntimeBinding.ActivationId != "v9" {
		t.Fatalf("unexpected wake binding: %v", res.RuntimeBinding)
	}
	// Sequential retry of the same Wake while the resumed activation is still
	// running stays idempotent.
	retry, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "g1-pod-1-3"})
	if err != nil || retry.RuntimeBinding.ActivationId != "v9" {
		t.Fatalf("idempotent wake retry: %v, %v", retry, err)
	}
	// Suspend the new activation ("v9") to "v10". A delayed retry of the older
	// activation ("g1-pod-1-3" or "v8") must NOT resume the later suspension.
	if _, err := b.Suspend(ctx, &meshv1.SuspendRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v9"}); err != nil {
		t.Fatalf("second suspend: %v", err)
	}
	for _, stale := range []string{"g1-pod-1-3", "v8", "unknown"} {
		_, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: stale})
		requireCode(t, err, codes.NotFound)
	}
	if f.state() != suspended {
		t.Fatalf("stale wake resumed later suspension: state=%s", f.state())
	}
}

func TestWakeWaitsForResumingToReachRunning(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	ctx := t.Context()
	// First ResumeActor returns RESUMING (incomplete restore); a subsequent
	// GetActor sees RUNNING with the final activation UID.
	gets := 0
	f.mu.Lock()
	f.resumeResult = &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "dev", Name: "worker", Uid: "u1", Version: 8},
		Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_RESUMING},
	}
	f.onGet = func(a *ateapi.Actor) {
		gets++
		if gets >= 2 {
			a.Metadata.Version = 9
			a.Status = &ateapi.ActorStatus{
				State:            running,
				WorkerAssignment: &ateapi.WorkerAssignment{ActorActivationUid: "final-act"},
			}
		}
	}
	f.mu.Unlock()
	res, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	if err != nil {
		t.Fatalf("wake while resuming: %v", err)
	}
	if res.RuntimeBinding.ActivationId != "final-act" {
		t.Fatalf("expected final RUNNING activation, got %v", res.RuntimeBinding)
	}
}

type observedOnCancelControl struct {
	ateapi.ControlClient
	inResume chan struct{}
}

func (c observedOnCancelControl) ResumeActor(ctx context.Context, req *ateapi.ResumeActorRequest, opts ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
	close(c.inResume)
	<-ctx.Done()
	// Simulate another client having already resumed the actor (Resumed: false).
	resp, err := c.ControlClient.ResumeActor(context.Background(), req, opts...)
	if resp != nil {
		resp.Resumed = false
	}
	return resp, err
}

// If a cancelled wake only observed another client's activation (Resumed=false),
// Suspend must not mistake it for the cancelled wake's replacement activation.
func TestSuspendDoesNotStopActivationResumedByAnotherClient(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	inResume := make(chan struct{})
	b.control = observedOnCancelControl{ControlClient: b.control, inResume: inResume}
	done := make(chan error, 1)
	go func() { done <- wake(t.Context(), b) }()
	<-inResume
	requireCode(t, suspend(t.Context(), b, "v7"), codes.NotFound)
	requireCode(t, <-done, codes.Aborted)
	wantDemand(t, b, 0)
	if f.state() != running || f.suspends != 0 {
		t.Fatalf("state %s after %d suspends", f.state(), f.suspends)
	}
}

// retrySetup makes the wait between two resumes short, and maps atespace dev to
// a pool.
func retrySetup(t *testing.T, state ateapi.ActorState, change func(*ateConfig)) (*ateBackend, *fakeControl) {
	t.Helper()
	base, f := setup(t, state)
	cfg := base.cfg
	cfg.PoolMap = map[string]poolRef{"dev": webPool}
	if change != nil {
		change(&cfg)
	}
	b, err := newATEBackend(cfg, base.control, base.verifier)
	if err != nil {
		t.Fatal(err)
	}
	b.resumeBackoff, b.resumeBackoffLimit = time.Millisecond, 2*time.Millisecond
	return b, f
}

// demandClock replaces the clock of the demand with one that the test moves.
func demandClock(b *ateBackend) *atomic.Int64 {
	var clock atomic.Int64
	b.now = func() time.Time { return time.Unix(1999990000, clock.Load()) }
	return &clock
}

func (f *fakeControl) refuse(fn func(n int, a *ateapi.Actor) error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resumeErr = fn
}

func (f *fakeControl) resumeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resumes
}

func wake(ctx context.Context, b *ateBackend) error {
	_, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	return err
}

func TestColdWakeWaitsForAWorker(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	clock := demandClock(b)
	wantDemand(t, b, 0)
	f.refuse(func(n int, a *ateapi.Actor) error {
		// The demand must exist before ATE looks for a worker.
		wantDemand(t, b, 1)
		switch n {
		case 1:
			return noWorker
		case 2:
			// A later attempt must use the current version.
			a.Metadata.Version++
			return status.Error(codes.Unavailable, "worker starts")
		}
		return nil
	})
	if err := wake(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if n := f.resumeCount(); n != 3 {
		t.Fatalf("got %d resumes", n)
	}
	clock.Store(int64(defaultWakeHandoffGrace - 1))
	wantDemand(t, b, 1)
	clock.Store(int64(defaultWakeHandoffGrace))
	wantDemand(t, b, 0)
}

func TestRetryReturnsAnActorThatAnotherWakeResumed(t *testing.T) {
	for _, code := range []codes.Code{codes.ResourceExhausted, codes.FailedPrecondition, codes.Aborted} {
		t.Run(code.String(), func(t *testing.T) {
			b, f := retrySetup(t, suspended, nil)
			clock := demandClock(b)
			f.refuse(func(_ int, a *ateapi.Actor) error {
				a.Metadata.Version++
				a.Status.State = running
				return status.Error(code, "lost the race")
			})
			if err := wake(t.Context(), b); err != nil {
				t.Fatal(err)
			}
			if n := f.resumeCount(); n != 1 {
				t.Fatalf("got %d resumes", n)
			}
			wantDemand(t, b, 1)
			clock.Store(int64(defaultWakeHandoffGrace))
			wantDemand(t, b, 0)
		})
	}
}

func suspend(ctx context.Context, b *ateBackend, activation string) error {
	_, err := b.Suspend(ctx, &meshv1.SuspendRequest{TenantId: "team", ActorUid: "u1", ActivationId: activation})
	return err
}

func (f *fakeControl) state() ateapi.ActorState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.actors["worker"].Status.State
}

func TestSuspendStopsAWakeThatWaitsForAWorker(t *testing.T) {
	for name, id := range map[string]string{"Wake": "", "EnsureActor": "u1", "EnsureActor by name": "coder/worker"} {
		t.Run(name, func(t *testing.T) {
			b, f := retrySetup(t, suspended, nil)
			// Only Suspend can end the wait between two tries.
			b.resumeBackoff, b.resumeBackoffLimit = time.Hour, time.Hour
			refused := make(chan struct{}, 1)
			f.refuse(func(int, *ateapi.Actor) error {
				refused <- struct{}{}
				return noWorker
			})
			done := make(chan error, 1)
			go func() {
				if id == "" {
					done <- wake(t.Context(), b)
					return
				}
				_, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: id})
				done <- err
			}()
			<-refused
			wantDemand(t, b, 1)
			requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
			wantDemand(t, b, 0)
			requireCode(t, <-done, codes.Aborted)
			wantDemand(t, b, 0)
			if n := f.resumeCount(); n != 1 || f.state() != suspended {
				t.Fatalf("got %d resumes, state %s", n, f.state())
			}
			if len(b.activeWakes) != 0 {
				t.Fatal("a stopped wake stayed registered")
			}
			// The fence stops earlier wakes only.
			f.refuse(nil)
			if err := wake(t.Context(), b); err != nil {
				t.Fatal(err)
			}
			wantDemand(t, b, 1)
		})
	}
}

type commitOnCancelControl struct {
	ateapi.ControlClient
	inResume chan struct{}
}

func (c commitOnCancelControl) ResumeActor(ctx context.Context, req *ateapi.ResumeActorRequest, opts ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
	close(c.inResume)
	<-ctx.Done()
	// Simulate ATE committing the in-flight ResumeActor just as Suspend cancels it.
	return c.ControlClient.ResumeActor(context.Background(), req, opts...)
}

// ATE can commit a wake's ResumeActor just as Suspend cancels it. Because the
// cancelled wake itself returned the replacement activation from v7, Suspend
// stops that replacement activation too.
func TestSuspendAlsoStopsAnActorThatTheWakeResumed(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	inResume := make(chan struct{})
	b.control = commitOnCancelControl{ControlClient: b.control, inResume: inResume}
	done := make(chan error, 1)
	go func() { done <- wake(t.Context(), b) }()
	<-inResume
	requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
	requireCode(t, <-done, codes.Aborted)
	wantDemand(t, b, 0)
	if f.state() != suspended || f.suspends != 1 {
		t.Fatalf("state %s after %d suspends", f.state(), f.suspends)
	}
}

// A cancelled wake that did not produce the new activation must not let a stale
// Suspend stop an unrelated replacement activation.
func TestSuspendRefusesUnrelatedActivationChangeDuringWake(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	b.resumeBackoff = time.Hour
	refused := make(chan struct{}, 1)
	f.refuse(func(int, *ateapi.Actor) error {
		refused <- struct{}{}
		return noWorker
	})
	done := make(chan error, 1)
	go func() { done <- wake(t.Context(), b) }()
	<-refused
	gets := 0
	f.mu.Lock()
	f.onGet = func(a *ateapi.Actor) {
		if gets++; gets == 2 {
			a.Metadata.Version++
			a.Status.State = running
		}
	}
	f.mu.Unlock()
	requireCode(t, suspend(t.Context(), b, "v7"), codes.NotFound)
	requireCode(t, <-done, codes.Aborted)
	wantDemand(t, b, 0)
	if f.state() != running || f.suspends != 0 {
		t.Fatalf("state %s after %d suspends", f.state(), f.suspends)
	}
}

// Without a wake to stop, a newer activation is not part of the request.
func TestSuspendRefusesAnActivationThatChanged(t *testing.T) {
	b, f := retrySetup(t, running, nil)
	gets := 0
	f.onGet = func(a *ateapi.Actor) {
		if gets++; gets == 2 {
			a.Metadata.Version++
		}
	}
	requireCode(t, suspend(t.Context(), b, "v7"), codes.NotFound)
	if f.suspends != 0 {
		t.Fatal("suspended a newer activation")
	}
}

func TestAStaleWakeNeitherResumesNorHoldsDemand(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	// A Suspend between the lookup and the resume.
	gen := b.suspendCount()
	a, err := b.lookup(t.Context(), "u1")
	requireCode(t, err, codes.OK)
	requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
	_, err = b.resume(t.Context(), a, gen)
	requireCode(t, err, codes.Aborted)
	requireCode(t, b.holdDemand(a, &activeWake{}, gen, time.Minute), codes.Aborted)
	wantDemand(t, b, 0)
	if n := f.resumeCount(); n != 0 {
		t.Fatalf("got %d resumes", n)
	}
	// A Suspend with an old activation must not stop a wake.
	gen = b.suspendCount()
	requireCode(t, suspend(t.Context(), b, "v6"), codes.NotFound)
	_, err = b.resume(t.Context(), a, gen)
	requireCode(t, err, codes.OK)
}

func TestPermanentResumeErrorEndsTheWait(t *testing.T) {
	for _, code := range []codes.Code{
		codes.NotFound, codes.InvalidArgument, codes.PermissionDenied, codes.FailedPrecondition, codes.Internal,
	} {
		t.Run(code.String(), func(t *testing.T) {
			b, f := retrySetup(t, suspended, nil)
			f.refuse(func(n int, _ *ateapi.Actor) error {
				if n == 1 {
					return noWorker
				}
				return status.Error(code, "refused")
			})
			requireCode(t, wake(t.Context(), b), code)
			if n := f.resumeCount(); n != 2 {
				t.Fatalf("got %d resumes", n)
			}
			wantDemand(t, b, 0)
			if len(b.activeWakes) != 0 {
				t.Fatal("a failed wake stayed registered")
			}
		})
	}
}

func TestActorDeletedDuringTheWaitEndsTheWait(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	f.refuse(func(int, *ateapi.Actor) error {
		delete(f.actors, "worker")
		return noWorker
	})
	requireCode(t, wake(t.Context(), b), codes.NotFound)
	wantDemand(t, b, 0)
}

func TestResumeTimeout(t *testing.T) {
	b, f := retrySetup(t, suspended, func(cfg *ateConfig) { cfg.ResumeRetryTimeout = 50 * time.Millisecond })
	clock := demandClock(b)
	f.refuse(func(int, *ateapi.Actor) error { return noWorker })
	requireCode(t, wake(t.Context(), b), codes.ResourceExhausted)
	if n := f.resumeCount(); n < 2 {
		t.Fatalf("got %d resumes", n)
	}
	// The caller tries again, so the pool can get its first worker meanwhile.
	clock.Store(int64(defaultWakeDemandTTL - 1))
	wantDemand(t, b, 1)
	clock.Store(int64(defaultWakeDemandTTL))
	wantDemand(t, b, 0)
}

func TestFlightTimeout(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	b.flightTimeout = 50 * time.Millisecond
	f.mu.Lock()
	f.resumeGate = make(chan struct{})
	f.mu.Unlock()
	requireCode(t, wake(t.Context(), b), codes.DeadlineExceeded)
	wantDemand(t, b, 1)
}

// The caller of a cold wake has a shorter deadline than the resume. Its next
// call must join the wait in progress.
func TestCancelledCallerLeavesTheColdWakeRunning(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	var free atomic.Bool
	f.refuse(func(int, *ateapi.Actor) error {
		if free.Load() {
			return nil
		}
		return noWorker
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	requireCode(t, wake(ctx, b), codes.DeadlineExceeded)
	wantDemand(t, b, 1)
	joined := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- wake(&waiter{Context: t.Context(), joined: joined}, b) }()
	<-joined
	free.Store(true)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestActiveActorRaisesNoDemand(t *testing.T) {
	ensure := func(b *ateBackend, id string) error {
		_, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: id})
		return err
	}
	for name, call := range map[string]func(*ateBackend) error{
		"Wake":                func(b *ateBackend) error { return wake(t.Context(), b) },
		"EnsureActor":         func(b *ateBackend) error { return ensure(b, "u1") },
		"EnsureActor by name": func(b *ateBackend) error { return ensure(b, "coder/worker") },
	} {
		t.Run(name, func(t *testing.T) {
			b, f := retrySetup(t, running, nil)
			clock := demandClock(b)
			if err := call(b); err != nil {
				t.Fatal(err)
			}
			wantDemand(t, b, 0)
			// A warm call must not extend the grace of an earlier resume.
			b.demand.hold(ateActor{space: "dev", uid: "u1"}, defaultWakeHandoffGrace)
			clock.Store(int64(defaultWakeHandoffGrace - 1))
			if err := call(b); err != nil {
				t.Fatal(err)
			}
			wantDemand(t, b, 1)
			clock.Store(int64(defaultWakeHandoffGrace))
			wantDemand(t, b, 0)
			if n := f.resumeCount(); n != 0 {
				t.Fatalf("got %d resumes", n)
			}
		})
	}
}

func TestSuspendClearsDemand(t *testing.T) {
	b, _ := retrySetup(t, suspended, nil)
	if err := wake(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	wantDemand(t, b, 1)
	// A Suspend of an old activation changes nothing.
	requireCode(t, suspend(t.Context(), b, "v7"), codes.NotFound)
	wantDemand(t, b, 1)
	requireCode(t, suspend(t.Context(), b, "v8"), codes.OK)
	wantDemand(t, b, 0)
	// The actor is already suspended, for example after a wake that timed out.
	b.demand.hold(ateActor{space: "dev", uid: "u1"}, time.Minute)
	requireCode(t, suspend(t.Context(), b, "v9"), codes.OK)
	wantDemand(t, b, 0)
}

type beforeSuspendControl struct {
	ateapi.ControlClient
	run func()
}

func (c beforeSuspendControl) SuspendActor(ctx context.Context, req *ateapi.SuspendActorRequest, opts ...grpc.CallOption) (*ateapi.SuspendActorResponse, error) {
	c.run()
	return c.ControlClient.SuspendActor(ctx, req, opts...)
}

// A wake can begin after Suspend stopped the earlier ones. If it also ended, its
// grace must not outlive the Suspend. If it still waits, it keeps its demand.
func TestSuspendClearsOnlyIdleDemand(t *testing.T) {
	for want, name := range []string{"ended", "waits"} {
		t.Run(name, func(t *testing.T) {
			b, f := retrySetup(t, running, nil)
			a, err := b.lookup(t.Context(), "u1")
			requireCode(t, err, codes.OK)
			b.control = beforeSuspendControl{b.control, func() {
				_, _, end, err := b.beginWake(t.Context(), a.uid, a.activation(), b.suspendCount())
				if err != nil {
					t.Error(err)
					return
				}
				b.demand.hold(a, time.Minute)
				if name == "ended" {
					end()
				} else {
					t.Cleanup(end)
				}
			}}
			requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
			wantDemand(t, b, want)
			if f.state() != suspended {
				t.Fatalf("state %s", f.state())
			}
		})
	}
}

// A wake of an older generation can fail its fence while a wake of the current
// one waits for a worker. Only the last wake that fails clears the demand.
func TestFailedWakeKeepsTheDemandOfAnotherWake(t *testing.T) {
	b, _ := retrySetup(t, suspended, nil)
	a, err := b.lookup(t.Context(), "u1")
	requireCode(t, err, codes.OK)
	gen := b.suspendCount()
	var wakes []*activeWake
	for range 2 {
		_, w, end, err := b.beginWake(t.Context(), a.uid, a.activation(), gen)
		requireCode(t, err, codes.OK)
		defer end()
		wakes = append(wakes, w)
	}
	requireCode(t, b.holdDemand(a, wakes[0], gen, time.Minute), codes.OK)
	requireCode(t, b.holdDemand(a, wakes[1], gen, time.Minute), codes.OK)
	b.settleDemand(a, ateActor{}, wakes[0], gen, notFound)
	wantDemand(t, b, 1)
	b.settleDemand(a, ateActor{}, wakes[1], gen, notFound)
	wantDemand(t, b, 0)
}

// The result of a wake that a Suspend replaced must not touch the demand of a
// later wake.
func TestStaleWakeLeavesTheDemandOfALaterWake(t *testing.T) {
	for _, result := range []error{nil, noWorker, notFound} {
		b, _ := retrySetup(t, suspended, nil)
		clock := demandClock(b)
		a, err := b.lookup(t.Context(), "u1")
		requireCode(t, err, codes.OK)
		gen := b.suspendCount()
		requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
		requireCode(t, b.holdDemand(a, &activeWake{}, b.suspendCount(), time.Minute), codes.OK)
		b.settleDemand(a, ateActor{}, &activeWake{}, gen, result)
		clock.Store(int64(time.Minute - 1))
		wantDemand(t, b, 1)
		clock.Store(int64(time.Minute))
		wantDemand(t, b, 0)
	}
}

// Wakes and Suspends race on one actor. At the end, a Suspend must leave no
// demand behind.
func TestWakeAndSuspendRaceLeavesNoDemand(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	f.refuse(func(n int, _ *ateapi.Actor) error {
		if n%3 == 0 {
			return noWorker
		}
		return nil
	})
	activation := func() string {
		ep, err := b.ResolveEndpoint(t.Context(), &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
		if err != nil {
			return "unknown"
		}
		return ep.RuntimeBinding.ActivationId
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				_, _ = b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: activation()})
				_, _ = b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{TenantId: "team", ActorId: "u1"})
			}
		})
		wg.Go(func() {
			for range 25 {
				_ = suspend(t.Context(), b, activation())
			}
		})
	}
	wg.Wait()
	requireCode(t, suspend(t.Context(), b, activation()), codes.OK)
	wantDemand(t, b, 0)
	if len(b.activeWakes) != 0 {
		t.Fatalf("%d actors still have active wakes", len(b.activeWakes))
	}
}

func TestDemandCountsActorsAndNotWakes(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	f.mu.Lock()
	f.actors["second"] = &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "dev", Name: "second", Uid: "u2", Version: 3},
		Status:   &ateapi.ActorStatus{State: suspended},
	}
	f.mu.Unlock()
	var hold atomic.Bool
	hold.Store(true)
	refused := make(chan string, 100)
	f.refuse(func(_ int, a *ateapi.Actor) error {
		if !hold.Load() {
			return nil
		}
		select {
		case refused <- a.Metadata.Uid:
		default:
		}
		return noWorker
	})
	done := make(chan error, 6)
	for range 3 {
		for uid, activation := range map[string]string{"u1": "v7", "u2": "v3"} {
			go func() {
				_, err := b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: uid, ActivationId: activation})
				done <- err
			}()
		}
	}
	for seen := map[string]bool{}; len(seen) < 2; {
		seen[<-refused] = true
	}
	wantDemand(t, b, 2)
	hold.Store(false)
	for range 6 {
		requireCode(t, <-done, codes.OK)
	}
	wantDemand(t, b, 2)
}

func TestWakeWithoutAPoolRaisesNoDemand(t *testing.T) {
	b, f := retrySetup(t, suspended, func(cfg *ateConfig) { cfg.PoolMap = nil })
	f.refuse(func(n int, _ *ateapi.Actor) error {
		if n == 1 {
			return noWorker
		}
		return nil
	})
	if err := wake(t.Context(), b); err != nil {
		t.Fatal(err)
	}
	if len(b.demand.entries) != 0 {
		t.Fatal("an atespace without a pool raised demand")
	}
}

// ATE v1.0 refuses a request with a field it does not know.
func TestPreconditionsOfOldATE(t *testing.T) {
	for _, omit := range []bool{false, true} {
		t.Run(fmt.Sprintf("omit=%t", omit), func(t *testing.T) {
			b, f := retrySetup(t, suspended, func(cfg *ateConfig) { cfg.OmitPreconditions = omit })
			f.noGuards = true
			want := codes.FailedPrecondition
			if omit {
				want = codes.OK
			}
			check := func(err error) {
				t.Helper()
				requireCode(t, err, want)
				if !omit && !strings.Contains(err.Error(), "--ate-preconditions=false") {
					t.Fatalf("the error does not name the flag: %v", err)
				}
			}
			check(wake(t.Context(), b))
			f.mu.Lock()
			f.actors["worker"].Metadata.Version, f.actors["worker"].Status.State = 8, running
			f.mu.Unlock()
			check(suspend(t.Context(), b, "v8"))
			if omit && f.state() != suspended {
				t.Fatalf("state %s", f.state())
			}
		})
	}
	// Another invalid argument keeps its own message.
	b, f := retrySetup(t, suspended, nil)
	f.refuse(func(int, *ateapi.Actor) error { return status.Error(codes.InvalidArgument, "bad name") })
	requireCode(t, wake(t.Context(), b), codes.InvalidArgument)
}

func TestSuspendStopsAWakeWithoutPreconditions(t *testing.T) {
	b, f := retrySetup(t, suspended, func(cfg *ateConfig) { cfg.OmitPreconditions = true })
	b.resumeBackoff = time.Hour
	f.noGuards = true
	refused := make(chan struct{}, 1)
	f.refuse(func(int, *ateapi.Actor) error {
		refused <- struct{}{}
		return noWorker
	})
	done := make(chan error, 1)
	go func() { done <- wake(t.Context(), b) }()
	<-refused
	requireCode(t, suspend(t.Context(), b, "v7"), codes.OK)
	requireCode(t, <-done, codes.Aborted)
	if n := f.resumeCount(); n != 1 || f.state() != suspended {
		t.Fatalf("got %d resumes, state %s", n, f.state())
	}
}

// Two reads can finish out of order. The older result must neither replace the
// newer one nor look like a missing actor.
func TestObserveReadsAgainAfterAnOldSnapshot(t *testing.T) {
	b, f := setup(t, running)
	a, err := b.lookup(t.Context(), "u1")
	requireCode(t, err, codes.OK)
	f.mu.Lock()
	old := proto.CloneOf(f.actors["worker"])
	f.actors["worker"].Metadata.Version = 9
	f.mu.Unlock()
	if _, err = b.lookup(t.Context(), "u1"); err != nil {
		t.Fatal(err)
	}
	got, err := b.observe(t.Context(), old, a.ref(), a.uid)
	if err != nil || got.version != 9 {
		t.Fatalf("got %+v, %v", got, err)
	}
	// ATE that keeps an old version is unavailable, not without the actor.
	f.mu.Lock()
	f.actors["worker"].Metadata.Version = 7
	f.mu.Unlock()
	_, err = b.lookup(t.Context(), "u1")
	requireCode(t, err, codes.Unavailable)
	if b.byUID["u1"].version != 9 {
		t.Fatal("an old snapshot replaced a newer one")
	}
}

// The mesh reads Unauthenticated and PermissionDenied as a refused caller, so
// a problem of the adapter must have another code.
func TestVerifyCallerSeparatesAdapterErrors(t *testing.T) {
	b, f := setup(t, running)
	verify := func(raw string) error {
		_, err := b.VerifyCaller(t.Context(), &meshv1.VerifyCallerRequest{Credential: raw})
		return err
	}
	for from, want := range map[codes.Code]codes.Code{
		codes.Unauthenticated: codes.Internal, codes.PermissionDenied: codes.Internal,
		codes.Unavailable: codes.Unavailable, codes.NotFound: codes.Unauthenticated,
	} {
		f.mu.Lock()
		f.getErr = status.Error(from, "from ATE")
		f.mu.Unlock()
		requireCode(t, verify(validJWT), want)
	}
	requireCode(t, verify("no-keys"), codes.Unavailable)
}

func TestEgressPolicyExpandsEachKindOfRule(t *testing.T) {
	policies, err := parseEgressPolicyMap(`{"coder":{"rules":[
		{"https":{"hostnames":["a.apps.svc","example.org"]}},
		{"tlsPassthrough":{"hostnames":["b.apps.svc","b.apps.svc.cluster.local"]}}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	rules := expandClusterHostnames(policies["coder"], "cluster.local").Rules
	if got, want := rules[0].GetHttps().GetHostnames(), []string{"a.apps.svc.cluster.local", "a.apps.svc", "example.org"}; !slices.Equal(got, want) {
		t.Errorf("https: %v, want %v", got, want)
	}
	if got, want := rules[1].GetTlsPassthrough().GetHostnames(), []string{"b.apps.svc.cluster.local", "b.apps.svc"}; !slices.Equal(got, want) {
		t.Errorf("tlsPassthrough: %v, want %v", got, want)
	}
	if got := policies["coder"].Rules[0].GetHttps().GetHostnames(); len(got) != 2 {
		t.Errorf("changed the input: %v", got)
	}
}

func TestATEConfig(t *testing.T) {
	base, _ := setup(t, running)
	for name, change := range map[string]func(*ateConfig){
		"no tenant":          func(c *ateConfig) { c.TenantID = " " },
		"no zones":           func(c *ateConfig) { c.ZoneMap = nil },
		"invalid atespace":   func(c *ateConfig) { c.ZoneMap = map[string]string{"a/b": "coder"} },
		"zone with space":    func(c *ateConfig) { c.ZoneMap = map[string]string{"dev": "coder "} },
		"no router":          func(c *ateConfig) { c.RouterBaseURL = "" },
		"router scheme":      func(c *ateConfig) { c.RouterBaseURL = "grpc://router" },
		"router credentials": func(c *ateConfig) { c.RouterBaseURL = "https://u:p@router" },
		"router query":       func(c *ateConfig) { c.RouterBaseURL = "https://router?a=b" },
		"template name":      func(c *ateConfig) { c.TemplateMap = map[string]*ateapi.ObjectRef{"coder": {Atespace: "dev"}} },
		"template zone": func(c *ateConfig) {
			c.TemplateMap = map[string]*ateapi.ObjectRef{"other": {Atespace: "dev", Name: "base"}}
		},
		"service caller name":  func(c *ateConfig) { c.ServiceCallers = map[string]string{"apps": "coder"} },
		"negative retry limit": func(c *ateConfig) { c.ResumeRetryTimeout = -time.Second },
		"negative demand TTL":  func(c *ateConfig) { c.WakeDemandTTL = -time.Second },
		"negative grace":       func(c *ateConfig) { c.WakeHandoffGrace = -time.Second },
		"metric name":          func(c *ateConfig) { c.WakeDemandMetric = "wake-demand" },
		"reserved metric":      func(c *ateConfig) { c.WakeDemandMetric = computeSamplesMetric },
		"pool without a zone":  func(c *ateConfig) { c.PoolMap = map[string]poolRef{"other": webPool} },
		"pool name":            func(c *ateConfig) { c.PoolMap = map[string]poolRef{"dev": {"apps", ""}} },
	} {
		cfg := base.cfg
		change(&cfg)
		if _, err := newATEBackend(cfg, base.control, base.verifier); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if base.cfg.ResumeRetryTimeout != 90*time.Second || base.flightTimeout != 100*time.Second {
		t.Fatalf("defaults: retry %s, flight %s", base.cfg.ResumeRetryTimeout, base.flightTimeout)
	}
	if base.cfg.WakeDemandTTL != 120*time.Second || base.cfg.WakeHandoffGrace != 45*time.Second || base.cfg.WakeDemandMetric != "mesh_substrate_wake_demand" {
		t.Fatalf("demand defaults: %+v", base.cfg)
	}
	cfg := base.cfg
	cfg.ResumeRetryTimeout = time.Second
	if b, err := newATEBackend(cfg, base.control, base.verifier); err != nil || b.flightTimeout != 30*time.Second {
		t.Fatalf("short retry: %v, %v", b, err)
	}
}

// An intermediate SUSPENDING observation must preserve suspendedFrom so a
// pre-suspend Wake still works once SUSPENDING finishes, while an unseen
// suspend -> resume -> suspend cycle (generation advanced by >= 2) drops it.
func TestSuspendingPreservesFenceAndUnseenCycleDropsIt(t *testing.T) {
	b, f := setup(t, running)
	ctx := t.Context()
	f.mu.Lock()
	f.actors["worker"].Status.WorkerAssignment = &ateapi.WorkerAssignment{WorkerPodUid: "pod-1", WorkerEpoch: 3}
	f.actors["worker"].Status.LastAssignedGeneration = 1
	f.mu.Unlock()

	// Observe RUNNING (gen 1) -> SUSPENDING (gen 2) -> SUSPENDED (gen 2).
	ep, err := b.ResolveEndpoint(ctx, &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
	if err != nil || ep.RuntimeBinding.ActivationId != "g1-pod-1-3" {
		t.Fatalf("running endpoint: %v, %v", ep, err)
	}
	f.mu.Lock()
	f.actors["worker"].Metadata.Version = 8
	f.actors["worker"].Status = &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_SUSPENDING, LastAssignedGeneration: 2}
	f.mu.Unlock()
	_, err = b.ResolveEndpoint(ctx, &meshv1.ResolveEndpointRequest{TenantId: "team", ActorUid: "u1"})
	requireCode(t, err, codes.NotFound)

	f.mu.Lock()
	f.actors["worker"].Metadata.Version = 9
	f.actors["worker"].Status = &ateapi.ActorStatus{State: suspended, LastAssignedGeneration: 2}
	f.mu.Unlock()
	res, err := b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "g1-pod-1-3"})
	if err != nil || res.RuntimeBinding.ActorUid != "u1" {
		t.Fatalf("wake after SUSPENDING->SUSPENDED failed: %v, %v", res, err)
	}

	// Simulate an unseen suspend (gen 3) -> resume -> suspend (gen 4) between reads.
	f.mu.Lock()
	f.actors["worker"].Metadata.Version = 14
	f.actors["worker"].Status = &ateapi.ActorStatus{State: suspended, LastAssignedGeneration: 4}
	f.mu.Unlock()
	_, err = b.Wake(ctx, &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "g1-pod-1-3"})
	requireCode(t, err, codes.NotFound)
}

// If another resume+suspend cycle increments last_assigned_generation while a
// Wake is retrying for a worker, the retry loop must stop with NotFound.
func TestWakeRetryFencesNewerSuspendedGeneration(t *testing.T) {
	b, f := retrySetup(t, suspended, nil)
	f.mu.Lock()
	f.actors["worker"].Status.LastAssignedGeneration = 1
	f.mu.Unlock()
	f.refuse(func(_ int, a *ateapi.Actor) error {
		a.Metadata.Version += 3
		a.Status = &ateapi.ActorStatus{State: suspended, LastAssignedGeneration: 2}
		return noWorker
	})
	_, err := b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
	requireCode(t, err, codes.NotFound)
	wantDemand(t, b, 0)
	if n := f.resumeCount(); n != 1 {
		t.Fatalf("got %d resumes, want 1", n)
	}
}

// If a wake starts a restore (RESUMING, gen 1) and between polls another client
// suspends (gen 2) and resumes (RUNNING, gen 2), Suspend must not treat gen 2
// as owned by the cancelled wake.
func TestSuspendDoesNotClaimNewerGenerationDuringResumingPoll(t *testing.T) {
	b, f := retrySetup(t, ateapi.ActorState_ACTOR_STATE_RESUMING, nil)
	b.resumeBackoff, b.resumeBackoffLimit = time.Millisecond, time.Millisecond
	inPoll := make(chan struct{})
	releasePoll := make(chan struct{})
	f.mu.Lock()
	f.actors["worker"].Status.LastAssignedGeneration = 1
	f.resumeResult = &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "dev", Name: "worker", Uid: "u1", Version: 7},
		Status:   &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_RESUMING, LastAssignedGeneration: 1},
	}
	f.mu.Unlock()

	var getN atomic.Int32
	orig := b.control
	b.control = &resumingRaceControl{
		ControlClient: orig,
		onResume: func(resp *ateapi.ResumeActorResponse) {
			resp.Resumed = true
		},
		onGet: func(ctx context.Context, req *ateapi.GetActorRequest, opts ...grpc.CallOption) (*ateapi.Actor, error) {
			if getN.Add(1) == 2 {
				close(inPoll)
				<-releasePoll
				f.mu.Lock()
				f.actors["worker"].Metadata.Version = 12
				f.actors["worker"].Status = &ateapi.ActorStatus{
					State:                  running,
					LastAssignedGeneration: 2,
					WorkerAssignment:       &ateapi.WorkerAssignment{ActorActivationUid: "other-gen2"},
				}
				f.mu.Unlock()
				return orig.GetActor(context.Background(), req, opts...)
			}
			return orig.GetActor(ctx, req, opts...)
		},
	}

	wakeDone := make(chan error, 1)
	go func() { wakeDone <- wake(t.Context(), b) }()
	<-inPoll
	wantDemand(t, b, 1) // RESUMING still needs its worker.
	suspendDone := make(chan error, 1)
	go func() { suspendDone <- suspend(t.Context(), b, "v7") }()
	time.Sleep(10 * time.Millisecond)
	close(releasePoll)
	requireCode(t, <-suspendDone, codes.NotFound)
	requireCode(t, <-wakeDone, codes.Aborted)
	wantDemand(t, b, 0)
	if f.suspends != 0 {
		t.Fatalf("Suspend must not stop unrelated generation 2, got %d suspends", f.suspends)
	}
}

type resumingRaceControl struct {
	ateapi.ControlClient
	onResume func(*ateapi.ResumeActorResponse)
	onGet    func(context.Context, *ateapi.GetActorRequest, ...grpc.CallOption) (*ateapi.Actor, error)
}

func (c *resumingRaceControl) ResumeActor(ctx context.Context, req *ateapi.ResumeActorRequest, opts ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
	resp, err := c.ControlClient.ResumeActor(ctx, req, opts...)
	if err == nil && c.onResume != nil {
		c.onResume(resp)
	}
	return resp, err
}

func (c *resumingRaceControl) GetActor(ctx context.Context, req *ateapi.GetActorRequest, opts ...grpc.CallOption) (*ateapi.Actor, error) {
	if c.onGet != nil {
		return c.onGet(ctx, req, opts...)
	}
	return c.ControlClient.GetActor(ctx, req, opts...)
}

// A delayed SuspendActor response must not erase the handoff grace of a newer
// wake that ran after stopWakes and finished before SuspendActor returned.
func TestSuspendDelayedResponsePreservesNewerWakeDemand(t *testing.T) {
	b, f := retrySetup(t, running, nil)
	orig := b.control
	inSuspend := make(chan struct{})
	releaseSuspend := make(chan struct{})
	b.control = &suspendRaceControl{
		ControlClient: orig,
		onSuspend: func(ctx context.Context, req *ateapi.SuspendActorRequest, opts ...grpc.CallOption) (*ateapi.SuspendActorResponse, error) {
			resp, err := orig.SuspendActor(ctx, req, opts...)
			close(inSuspend)
			<-releaseSuspend
			return resp, err
		},
	}

	suspendDone := make(chan error, 1)
	go func() { suspendDone <- suspend(t.Context(), b, "v7") }()
	select {
	case <-inSuspend:
	case err := <-suspendDone:
		t.Fatalf("suspend returned before SuspendActor: %v", err)
	}

	// ATE has already suspended the actor while Suspend's RPC response is still
	// in flight; a newer wake succeeds and sets handoff grace.
	f.mu.Lock()
	suspendedAct := f.actors["worker"].GetMetadata().GetVersion()
	f.mu.Unlock()
	if _, err := b.Wake(t.Context(), &meshv1.WakeRequest{
		TenantId: "team", ActorUid: "u1", ActivationId: fmt.Sprintf("v%d", suspendedAct),
	}); err != nil {
		t.Fatalf("subsequent wake: %v", err)
	}
	wantDemand(t, b, 1)

	close(releaseSuspend)
	if err := <-suspendDone; err != nil {
		t.Fatalf("suspend: %v", err)
	}
	// Delayed Suspend response must preserve the newer wake's handoff grace.
	wantDemand(t, b, 1)
}

type suspendRaceControl struct {
	ateapi.ControlClient
	onSuspend func(context.Context, *ateapi.SuspendActorRequest, ...grpc.CallOption) (*ateapi.SuspendActorResponse, error)
}

func (c *suspendRaceControl) SuspendActor(ctx context.Context, req *ateapi.SuspendActorRequest, opts ...grpc.CallOption) (*ateapi.SuspendActorResponse, error) {
	if c.onSuspend != nil {
		return c.onSuspend(ctx, req, opts...)
	}
	return c.ControlClient.SuspendActor(ctx, req, opts...)
}

// A failed wake that finishes after a concurrent EnsureActor has already
// succeeded and unregistered must not clear EnsureActor's handoff grace.
func TestFailedWakePreservesConcurrentEnsureActorGrace(t *testing.T) {
	b, _ := retrySetup(t, suspended, nil)
	b.cfg.TemplateMap = map[string]*ateapi.ObjectRef{"coder": {Atespace: "dev", Name: "base"}}
	orig := b.control
	inFirstResume := make(chan struct{})
	releaseFirstResume := make(chan struct{})
	var calls atomic.Int32
	b.control = &ensureRaceControl{
		ControlClient: orig,
		onResume: func(ctx context.Context, req *ateapi.ResumeActorRequest, opts ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
			if calls.Add(1) == 1 {
				close(inFirstResume)
				<-releaseFirstResume
				return nil, status.Error(codes.PermissionDenied, "permanent failure")
			}
			return orig.ResumeActor(ctx, req, opts...)
		},
	}

	wakeDone := make(chan error, 1)
	go func() {
		_, err := b.Wake(t.Context(), &meshv1.WakeRequest{TenantId: "team", ActorUid: "u1", ActivationId: "v7"})
		wakeDone <- err
	}()
	<-inFirstResume
	wantDemand(t, b, 1)

	// EnsureActor resumes the same actor, succeeds, sets handoff grace, and
	// unregisters from activeWakes before the first Wake returns its error.
	if _, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{
		TenantId: "team", ActorId: "u1",
	}); err != nil {
		t.Fatalf("EnsureActor: %v", err)
	}
	wantDemand(t, b, 1)

	close(releaseFirstResume)
	requireCode(t, <-wakeDone, codes.PermissionDenied)
	// The older failed Wake must not erase EnsureActor's handoff grace.
	wantDemand(t, b, 1)
}

type ensureRaceControl struct {
	ateapi.ControlClient
	onResume func(context.Context, *ateapi.ResumeActorRequest, ...grpc.CallOption) (*ateapi.ResumeActorResponse, error)
}

func (c *ensureRaceControl) ResumeActor(ctx context.Context, req *ateapi.ResumeActorRequest, opts ...grpc.CallOption) (*ateapi.ResumeActorResponse, error) {
	if c.onResume != nil {
		return c.onResume(ctx, req, opts...)
	}
	return c.ControlClient.ResumeActor(ctx, req, opts...)
}

// A delayed SuspendActor response must also preserve pending demand from a
// newer wake on the suspended version that exhausted retries waiting for a
// worker and unregistered before SuspendActor returned.
func TestSuspendDelayedResponsePreservesEqualVersionPendingDemand(t *testing.T) {
	b, f := retrySetup(t, running, func(cfg *ateConfig) {
		cfg.ResumeRetryTimeout = 10 * time.Millisecond
	})
	orig := b.control
	inSuspend := make(chan struct{})
	releaseSuspend := make(chan struct{})
	b.control = &suspendRaceControl{
		ControlClient: orig,
		onSuspend: func(ctx context.Context, req *ateapi.SuspendActorRequest, opts ...grpc.CallOption) (*ateapi.SuspendActorResponse, error) {
			resp, err := orig.SuspendActor(ctx, req, opts...)
			close(inSuspend)
			<-releaseSuspend
			return resp, err
		},
	}

	suspendDone := make(chan error, 1)
	go func() { suspendDone <- suspend(t.Context(), b, "v7") }()
	select {
	case <-inSuspend:
	case err := <-suspendDone:
		t.Fatalf("suspend returned before SuspendActor: %v", err)
	}

	// ATE already suspended to v8; a newer wake retries against v8, finds no
	// worker, keeps its pending demand TTL, and returns ResourceExhausted.
	f.refuse(func(_ int, _ *ateapi.Actor) error { return noWorker })
	f.mu.Lock()
	suspendedVer := f.actors["worker"].GetMetadata().GetVersion()
	f.mu.Unlock()
	_, err := b.Wake(t.Context(), &meshv1.WakeRequest{
		TenantId: "team", ActorUid: "u1", ActivationId: fmt.Sprintf("v%d", suspendedVer),
	})
	requireCode(t, err, codes.ResourceExhausted)
	wantDemand(t, b, 1)

	close(releaseSuspend)
	if err := <-suspendDone; err != nil {
		t.Fatalf("suspend: %v", err)
	}
	// Delayed Suspend response must not erase the equal-version pending demand.
	wantDemand(t, b, 1)
}

// A stale wake that read an older suspended version before EnsureActor resumed
// the actor to a higher version must neither overwrite EnsureActor's grace with
// a higher revision nor clear it on permanent failure.
func TestStaleWakeCannotOverwriteNewerVersionGrace(t *testing.T) {
	b, _ := retrySetup(t, suspended, nil)
	clock := demandClock(b)
	gen := b.suspendCount()
	staleActor, err := b.lookup(t.Context(), "u1") // version 7, suspended
	requireCode(t, err, codes.OK)

	// EnsureActor resumes the actor to version 8 and sets handoff grace (45s).
	if _, err := b.EnsureActor(t.Context(), &meshv1.EnsureActorRequest{
		TenantId: "team", ActorId: "u1",
	}); err != nil {
		t.Fatalf("EnsureActor: %v", err)
	}
	wantDemand(t, b, 1)

	// Now the stale wake (holding version 7) attempts to holdDemand and then
	// fails permanently. It must neither extend/overwrite grace nor clear it.
	_, w, end, err := b.beginWake(t.Context(), staleActor.uid, staleActor.activation(), gen)
	requireCode(t, err, codes.OK)
	defer end()
	requireCode(t, b.holdDemand(staleActor, w, gen, time.Hour), codes.OK)
	if w.demandRev != 0 {
		t.Fatalf("stale hold should be ignored, got rev %d", w.demandRev)
	}
	b.settleDemand(staleActor, ateActor{}, w, gen, status.Error(codes.PermissionDenied, "permanent"))
	wantDemand(t, b, 1)
	// Grace still expires at WakeHandoffGrace (45s), not the stale 1h TTL.
	clock.Store(int64(b.cfg.WakeHandoffGrace - time.Second))
	wantDemand(t, b, 1)
	clock.Store(int64(b.cfg.WakeHandoffGrace))
	wantDemand(t, b, 0)
}

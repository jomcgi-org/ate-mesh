package meshv1_test

import (
	"bytes"
	"os"
	"regexp"
	"testing"

	meshv1 "github.com/jomcgi-org/ate-mesh/proto/mesh/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"gopkg.in/yaml.v3"
)

func TestHTTPMappings(t *testing.T) {
	file, err := os.Open("http_mappings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var service struct {
		Type          string
		ConfigVersion int `yaml:"config_version"`
		HTTP          struct {
			Rules []struct{ Selector, Post, Body string }
		}
	}
	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&service); err != nil {
		t.Fatal(err)
	}
	if service.Type != "google.api.Service" || service.ConfigVersion != 3 {
		t.Fatal("expected a google.api.Service v3 configuration")
	}

	missing := make(map[string]bool)
	for name, file := range map[protoreflect.Name]protoreflect.FileDescriptor{
		"RuntimeService":     meshv1.File_mesh_v1_runtime_proto,
		"ProvisionerService": meshv1.File_mesh_v1_provisioner_proto,
		"MeterService":       meshv1.File_mesh_v1_meter_proto,
	} {
		descriptor := file.Services().ByName(name)
		if descriptor == nil {
			t.Fatalf("missing service %s", name)
		}
		methods := descriptor.Methods()
		for i := 0; i < methods.Len(); i++ {
			missing[string(methods.Get(i).FullName())] = true
		}
	}

	// Keep credentials, identifiers and structured input in the JSON body.
	path := regexp.MustCompile(`^/v1/[a-z][a-z0-9-]*:[a-z][A-Za-z0-9]*$`)
	routes := make(map[string]string)
	for _, rule := range service.HTTP.Rules {
		if !missing[rule.Selector] {
			t.Errorf("unknown or duplicate selector %q", rule.Selector)
		}
		delete(missing, rule.Selector)
		if !path.MatchString(rule.Post) || rule.Body != "*" {
			t.Errorf("invalid POST mapping for %s: %+v", rule.Selector, rule)
		}
		if previous, ok := routes[rule.Post]; ok {
			t.Errorf("%s and %s share POST %s", previous, rule.Selector, rule.Post)
		}
		routes[rule.Post] = rule.Selector
	}
	for selector := range missing {
		t.Errorf("missing mapping for %s", selector)
	}
}

// The memory peak is additive. A message without it keeps the bytes that older
// builds send, and an explicit zero stays distinct from an absent value.
func TestInfraUsageWireCompatibility(t *testing.T) {
	infra := func(peak *uint64) *meshv1.InfraUsage {
		return &meshv1.InfraUsage{
			WallSec: 1, CpuMs: 2, MemoryMibSec: 3, SnapshotMib: 4, EgressBytes: 5, PoolClass: "p", MemoryPeakMib: peak,
		}
	}
	const v1 = "\x08\x01\x10\x02\x18\x03\x20\x04\x28\x05\x32\x01p"
	for name, tc := range map[string]struct {
		peak *uint64
		wire string
	}{
		"absent": {nil, v1},
		"zero":   {proto.Uint64(0), v1 + "\x38\x00"},
		"set":    {proto.Uint64(512), v1 + "\x38\x80\x04"},
	} {
		t.Run(name, func(t *testing.T) {
			want := infra(tc.peak)
			data, err := (proto.MarshalOptions{Deterministic: true}).Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, []byte(tc.wire)) {
				t.Fatalf("wire = %x, want %x", data, tc.wire)
			}
			got := new(meshv1.InfraUsage)
			if err := proto.Unmarshal([]byte(tc.wire), got); err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, want) || (got.MemoryPeakMib == nil) != (tc.peak == nil) || got.GetMemoryPeakMib() != want.GetMemoryPeakMib() {
				t.Fatalf("decoded %v, want %v", got, want)
			}
		})
	}
}

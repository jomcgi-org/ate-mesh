package ateapi_test

import (
	"encoding/hex"
	"testing"

	ateapi "github.com/jomcgi-org/ate-mesh/proto/substrate/ateapi/v1"
	"google.golang.org/protobuf/proto"
)

// Fixed wire samples catch a field number that differs from upstream. The
// server reports such a field as unknown, or reads a different one.
func TestWireSamples(t *testing.T) {
	ref := &ateapi.ObjectRef{Atespace: "s", Name: "n"}
	for name, tc := range map[string]struct {
		message proto.Message
		want    string
	}{
		"Actor": {
			&ateapi.Actor{
				Metadata:      &ateapi.ResourceMetadata{Atespace: "s", Name: "n", Uid: "u", Version: 7},
				ActorTemplate: ref,
				Status: &ateapi.ActorStatus{
					State: ateapi.ActorState_ACTOR_STATE_SUSPENDED,
					WorkerAssignment: &ateapi.WorkerAssignment{
						WorkerPool: "w", WorkerPodUid: "p", NodeName: "n", WorkerEpoch: 3, ActorActivationUid: "a",
					},
					AssignedNode:           "d",
					LastAssignedGeneration: 5,
				},
			},
			"0a0b" + "0a0173" + "12016e" + "1a0175" + "2007" +
				"1206" + "0a0173" + "12016e" +
				"2a17" + "0804" + "120e" + "120177" + "220170" + "3a016e" + "4003" + "5a0161" + "2a0164" + "3805",
		},
		"SuspendActorRequest": {
			&ateapi.SuspendActorRequest{Actor: ref, Options: &ateapi.SuspendOptions{
				Mode: ateapi.DurabilityMode_DURABILITY_MODE_ASYNCHRONOUS, Version: 7, Uid: "u",
			}},
			"0a06" + "0a0173" + "12016e" + "1207" + "0802" + "1007" + "1a0175",
		},
		"ResumeActorRequest": {
			&ateapi.ResumeActorRequest{Actor: ref, Options: &ateapi.ResumeActorRequest_Options{Version: 7, Uid: "u"}},
			"0a06" + "0a0173" + "12016e" + "1205" + "0807" + "120175",
		},
		"UpdateActorEgressPolicyRequest": {
			&ateapi.UpdateActorEgressPolicyRequest{Actor: ref, EgressPolicy: &ateapi.EgressPolicy{
				Rules: []*ateapi.EgressRule{{Http: &ateapi.HttpRule{
					Hostnames: []string{"h"}, Ports: &ateapi.Ports{Numbers: []int32{80}},
					Effects: &ateapi.HttpRuleEffects{ReplaceHeaders: []*ateapi.CredentialHeader{{
						Header: "k", Prefix: "p", ActorJwt: &ateapi.ActorJwtSource{Audiences: []string{"a"}, ExpirationSeconds: 9},
					}}},
				}}},
			}},
			"0a06" + "0a0173" + "12016e" +
				"121d" + "121b" + "0a19" + "0a0168" + "1203" + "120150" +
				"1a0f" + "0a0d" + "0a016b" + "120170" + "2205" + "0a0161" + "1009",
		},
	} {
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(tc.message)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(wire); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

package mcpserver

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/verify"
)

// A bundle that does not decode gets the verifier's own verdict, and it is not
// decoded a second time for it.
func TestRejectedBundleIsDecodedOnce(t *testing.T) {
	wire, policy := fixture(t)
	s := openService(t, Config{Root: t.TempDir(), Policy: policy})
	wire = bytes.TrimSpace(wire)
	arguments := func(data []byte) []byte {
		raw, err := json.Marshal(map[string]string{"bundle": string(data), "target": testTarget, "activity": "recon"})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	accepted := s.evaluate(t.Context(), arguments(wire), true, false)
	if accepted.Status != verify.ValidWithWarnings || accepted.OrgID == "" {
		t.Fatalf("the genuine bundle: %+v", accepted)
	}
	unknown := append(bytes.Clone(wire[:len(wire)-1]), `,"zz":1}`...)
	for name, data := range map[string][]byte{
		"empty object":   []byte(`{}`),
		"cut short":      wire[:len(wire)-1],
		"unknown member": unknown,
		"wrong grant":    bytes.Replace(wire, []byte(`"org_id":"example-org"`), []byte(`"org_id":"example org"`), 1),
	} {
		want := present(verify.VerifyBytes(t.Context(), data, testTarget, testTime, policy, nil))
		got := s.evaluate(t.Context(), arguments(data), true, false)
		if want.Status != verify.Invalid || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}

	// The version is checked after the whole grant, so this costs nearly as much
	// as a bundle that decodes.
	version := bytes.LastIndex(wire, []byte(`"v":`)) + len(`"v":`)
	late := append(bytes.Clone(wire[:version]), "99}"...)
	if _, err := bundle.Decode(late); err == nil || !json.Valid(late) {
		t.Fatalf("an unknown version: %v", err)
	}
	raw := arguments(late)
	decode := testing.AllocsPerRun(50, func() { bundle.Decode(late) })
	call := testing.AllocsPerRun(50, func() { s.evaluate(t.Context(), raw, true, false) })
	if call >= 2*decode {
		t.Errorf("%v allocations for a rejected bundle, one decoding takes %v", call, decode)
	}
}

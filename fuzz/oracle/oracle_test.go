package oracle

import (
	"strings"
	"testing"

	"github.com/magrathean-uk/scopex/internal/bundle"
	"github.com/magrathean-uk/scopex/internal/canon"
)

// The oracle must be live: a bundle that verifies but whose grant is not in the signed
// universe has to be reported as a forgery. Remove one signed grant and feed its bundle.
func TestForgeryIsDetected(t *testing.T) {
	once.Do(load)
	wire, err := universeFS.ReadFile("universe/cloud-app.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(wire); err != nil {
		t.Fatalf("pristine universe bundle is rejected: %v", err)
	}
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := b.Grant.Canonical()
	digest := canon.Sum(canonical)
	saved := universe[digest]
	delete(universe, digest)
	defer func() { universe[digest] = saved }()
	if err := Check(wire); err == nil || !strings.Contains(err.Error(), "FORGERY") {
		t.Fatalf("an authenticated grant outside the universe was not flagged: %v", err)
	}
}

func TestWrongSignerSetIsDetected(t *testing.T) {
	once.Do(load)
	wire, _ := universeFS.ReadFile("universe/two-signers.json")
	b, err := bundle.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := b.Grant.Canonical()
	digest := canon.Sum(canonical)
	saved := universe[digest]
	k := saved
	k.signers = []string{"signer-1"}
	universe[digest] = k
	defer func() { universe[digest] = saved }()
	if err := Check(wire); err == nil || !strings.Contains(err.Error(), "signer set") {
		t.Fatalf("signer set mismatch not flagged: %v", err)
	}
}

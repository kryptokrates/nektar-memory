package shingle

import (
	"reflect"
	"testing"
)

func TestManifoldVersionAndDeterministicVectors(t *testing.T) {
	mv := ManifoldVersion()
	if len(mv) != 32 {
		t.Fatalf("ManifoldVersion length = %d, want 32 (%q)", len(mv), mv)
	}
	if again := ManifoldVersion(); again != mv {
		t.Fatalf("ManifoldVersion drifted: %q != %q", again, mv)
	}

	got := SplitCodeIdentifier("HandleWebhook_v2")
	want := []string{"handle", "webhook", "v2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitCodeIdentifier = %v, want %v", got, want)
	}

	// Verify both engineering and everyday clusters are registered and deterministic.
	ensureClusters()
	if len(allConceptClusters) != len(engineeringConceptClusters)+len(everydayAssistantConceptClusters) {
		t.Fatalf("unexpected cluster count: %d", len(allConceptClusters))
	}
	cids, _ := ExpandEngineeringConcepts("Why are customers getting billed twice?")
	if len(cids) == 0 {
		t.Fatal("expected engineering concept cluster activation")
	}
	everyday, _ := ExpandEngineeringConcepts("book a flight aisle seat before our launch deadline")
	if len(everyday) == 0 {
		t.Fatal("expected everyday concept cluster activation")
	}

	v1 := ComputeVec("Deduplicated Stripe webhook event.id with atomic idempotency key.")
	v2 := ComputeVec("Deduplicated Stripe webhook event.id with atomic idempotency key.")
	if !reflect.DeepEqual(v1, v2) || len(v1) != Dim {
		t.Fatalf("ComputeVec not deterministic or wrong dim (len=%d)", len(v1))
	}
	if cos := CosineInt8(v1, v2); cos < 0.99 {
		t.Fatalf("self cosine = %f, want >= 0.99", cos)
	}
}

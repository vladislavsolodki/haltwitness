package ingest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"maps"
)

const lifecycleSample = `{
  "format":"lifecycle","version":1,"definition":"test","source":"probe","clock":"steady",
  "attempts":[{"id":"a","operations":{
    "caller":{"scope":"excluded","observed":{"cancel_initiated":5}},
    "worker":{"parent":"caller","service":"inventory","scope":"required","propagation":"unsupported",
      "observed":{"started":1,"stopped":[6,7],"active":[{"id":"ob-1","at":2},{"at":[3,4]}],
      "deadline_forwarded":{"at":2,"expectedBudgetNs":20,"forwardedBudgetNs":20}},
      "complete":{"retry_started":[1,25]}}
  }}]}`

// TestCompactLifecycleUsesExistingEngine checks that compact evidence feeds the same verification engine as normalized data.
func TestCompactLifecycleUsesExistingEngine(t *testing.T) {
	batch, err := Load([]byte(lifecycleSample))
	if err != nil {
		t.Fatal(err)
	}
	a := batch.Attempts[0]
	if len(a.Events) != 6 || len(a.Windows) != 1 || a.Operations[0].Service != "caller" {
		t.Fatalf("unexpected normalized evidence: %+v", a)
	}
	for _, event := range a.Events {
		if event.At.Clock != "steady" || event.Source != "probe" {
			t.Fatal(event)
		}
	}
	policy := evidence.DefaultPolicy()
	policy.TerminationWithin = time.Duration(10)
	incomplete, err := evidence.Analyze(batch, policy)
	if err != nil || incomplete.ExitCode() != 2 {
		t.Fatal(incomplete, err)
	}
	policy.TrustedSources = map[string]bool{"probe": true}
	verified, err := evidence.Analyze(batch, policy)
	if err != nil || verified.ExitCode() != 0 {
		t.Fatal(verified, err)
	}
}

// TestLifecycleRejectsMalformedClaims checks syntax, identity, and completeness validation for compact evidence.
func TestLifecycleRejectsMalformedClaims(t *testing.T) {
	for _, replacement := range []struct{ old, bad string }{
		{`"format":"lifecycle"`, `"format":"other"`},
		{`"clock":"steady"`, `"clock":""`},
		{`"service":"inventory"`, `"Service":"inventory"`},
		{`"parent":"caller"`, `"parent":"other"`},
		{`"started":1`, `"started":null`},
		{`"started":1`, `"started":{}`},
		{`"started":1`, `"started":[{"at":1},2]`},
		{`"started":1`, `"started":{"at":1,"other":"x"}`},
		{`"started":1`, `"started":{"at":1,"id":"ob-1"}`},
		{`"stopped":[6,7]`, `"stopped":[7,6]`},
		{`"stopped":[6,7]`, `"stopped":[null,8]`},
		{`"retry_started":[1,25]`, `"retry_started":[null,25]`},
		{`"retry_started":[1,25]`, `"retry_started":[2]`},
	} {
		t.Run(replacement.bad, func(t *testing.T) {
			input := strings.Replace(lifecycleSample, replacement.old, replacement.bad, 1)
			if _, err := Load([]byte(input)); err == nil {
				t.Fatal("accepted malformed lifecycle evidence")
			}
		})
	}
}

// TestLifecycleStableIdentityAcrossParts checks that equivalent facts delivered separately receive the same identity.
func TestLifecycleStableIdentityAcrossParts(t *testing.T) {
	part := func(facts string) evidence.Attempt {
		t.Helper()
		payload := fmt.Sprintf(`{"version":1,"format":"lifecycle","definition":"test","clock":"unix","source":"service","attempts":[{"id":"a","operations":{"child":{"observed":{%s}}}}]}`, facts)
		b, err := Lifecycle([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		return b.Attempts[0]
	}
	a, b := part(`"started":5`), part(`"started":5,"stopped":7`)
	if a.Events[0] != b.Events[0] || b.Events[0].ID == b.Events[1].ID {
		t.Fatal(a, b)
	}
}

// TestGroupedResourceEvidenceMatchesExplicitFacts checks equivalence between grouped and explicit resource observations.
func TestGroupedResourceEvidenceMatchesExplicitFacts(t *testing.T) {
	grouped := resourceOperation(t, `"resources":{"connection/7":{"acquired":1,"active":4,"released":[5,8]}}`)
	original := resourceOperation(t, `"observed":{"resource_acquired":{"at":1,"resource":"connection/7"},"active":{"at":4,"resource":"connection/7"},"resource_released":{"at":[5,8],"resource":"connection/7"}}`)
	if !maps.Equal(grouped, original) || len(grouped) != 3 {
		t.Fatal(grouped, original)
	}
}

// TestGroupedResourceEvidenceRetainsMissingRelease checks that an absent release stays absent after normalization.
func TestGroupedResourceEvidenceRetainsMissingRelease(t *testing.T) {
	facts := resourceOperation(t, `"resources":{"lease":{"acquired":1,"active":[3,4]}}`)
	if len(facts) != 2 {
		t.Fatal(facts)
	}
	for _, fact := range facts {
		if fact.Kind == evidence.Released {
			t.Fatal("missing release became an observed event")
		}
	}
}

// TestGroupedResourceRejectsMalformedObservation checks malformed resource identities and timestamps.
func TestGroupedResourceRejectsMalformedObservation(t *testing.T) {
	for _, raw := range []string{
		`{"bad resource":{"active":1}}`,
		`{"lease":{}}`,
		`{"lease":null}`,
		`{"lease":{"active":null}}`,
		`{"lease":{"active":1,"clock":"unexpected"}}`,
		`{"lease":{"released":[10,2]}}`,
	} {
		if _, err := Lifecycle(resourcePayload(`"resources":` + raw)); err == nil {
			t.Fatalf("accepted malformed grouped observation %s", raw)
		}
	}
}

// resourceOperation indexes normalized observations from a grouped-resource fixture by event ID.
func resourceOperation(t *testing.T, fields string) map[string]evidence.Event {
	t.Helper()
	report, err := Lifecycle(resourcePayload(fields))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]evidence.Event{}
	for _, fact := range report.Attempts[0].Events {
		out[fact.ID] = fact
	}
	return out
}

// resourcePayload wraps test resource fields in a compact lifecycle document.
func resourcePayload(fields string) []byte {
	return []byte(`{"version":1,"format":"lifecycle","definition":"resource-check","source":"pool","clock":"steady",
"attempts":[{"id":"attempt","operations":{"work":{` + fields + `}}}]}`)
}

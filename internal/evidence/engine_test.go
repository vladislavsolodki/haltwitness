package evidence

import (
	"slices"
	"testing"
	"time"
)

// moment creates an exact timestamp in the engine fixture's clock domain.
func moment(ns int64) Time {
	return Time{Clock: "c", Earliest: ns, Latest: ns}
}

// item builds one event with the default fixture source.
func item(id, op string, kind Kind, ns int64) Event {
	return Event{ID: id, Operation: op, Kind: kind, At: moment(ns), Source: "fixture"}
}

// testBatch places events in an attempt with a caller and a child operation.
func testBatch(events ...Event) Batch {
	list := []Event{item("root-start", "root", Started, 1), item("start", "work", Started, 2), item("cancel", "root", Initiated, 100)}
	return Batch{Version: 1, Definition: "test", Attempts: []Attempt{{
		ID: "one", Operations: []Operation{{ID: "root", Service: "caller", Scope: Excluded}, {ID: "work", Service: "worker", Parent: "root", Scope: Required}},
		Events: append(list, events...),
	}}}
}

// testPolicy sets short fixture limits and configures a trusted source.
func testPolicy() Policy {
	p := DefaultPolicy()
	p.TerminationWithin = 10
	p.PropagationWithin = 10
	p.ReleaseWithin = 10
	p.CleanupWithin = 20
	p.TrustedSources = map[string]bool{"fixture": true}
	return p
}

// req finds the requested requirement in the evaluated report.
func req(t *testing.T, b Batch, p Policy, name string) Finding {
	t.Helper()
	report, err := Analyze(b, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if f.Requirement == name && f.Operation == "work" {
			return f
		}
	}
	t.Fatalf("no matching finding %s", name)
	return Finding{}
}

// TestTermination exercises verified, late, ambiguous, and missing termination evidence.
func TestTermination(t *testing.T) {
	future := item("future", "work", Active, 111)
	closeSpan := item("close", "work", SpanEnded, 120)
	stop := item("stop", "work", Stopped, 110)
	wide := stop
	wide.At.Latest = 112
	other := stop
	other.At.Clock = "elsewhere"
	late := stop
	late.At = moment(111)
	prior := stop
	prior.At = moment(99)
	again := item("second", "work", Stopped, 111)
	cases := []struct {
		name     string
		expected Classification
		events   []Event
	}{
		{"timely", Verified, []Event{stop, stop}},
		{"activity", Confirmed, []Event{future}},
		{"span", Suspected, []Event{closeSpan}},
		{"straddles", Inconclusive, []Event{wide}},
		{"other clock", Inconclusive, []Event{other}},
		{"late", Confirmed, []Event{late}},
		{"prior", Inconclusive, []Event{prior}},
		{"contradiction", Inconclusive, []Event{stop, future}},
		{"multiple", Inconclusive, []Event{stop, again}},
		{"missing", Inconclusive, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := req(t, testBatch(tc.events...), testPolicy(), "stopped")
			if f.Classification != tc.expected {
				t.Fatalf("got %s, want %s", f.Classification, tc.expected)
			}
		})
	}
}

// TestCompleteness checks that absence requires a trusted window covering the correct interval and kind.
func TestCompleteness(t *testing.T) {
	coverage := Window{Source: "fixture", Operation: "work", Kind: Retried, Opening: moment(99), Closing: moment(110), Continuous: true, Unfiltered: true, Closed: true}
	b := testBatch(item("pre", "work", Retried, 80))
	b.Attempts[0].Windows = []Window{coverage}
	if got := req(t, b, testPolicy(), "retry").Classification; got != Verified {
		t.Fatal(got)
	}
	variants := []func(*Window){
		func(w *Window) { w.Continuous = false },
		func(w *Window) { w.Unfiltered = false },
		func(w *Window) { w.Closed = false },
		func(w *Window) { w.Opening = moment(101) },
		func(w *Window) { w.Closing = moment(109) },
		func(w *Window) { w.Source = "untrusted" },
	}
	for _, alter := range variants {
		w := coverage
		alter(&w)
		b.Attempts[0].Windows[0] = w
		if got := req(t, b, testPolicy(), "retry").Classification; got != Inconclusive {
			t.Fatal(got)
		}
	}
	coverage.Kind = Stopped
	b.Attempts[0].Windows[0] = coverage
	if got := req(t, b, testPolicy(), "stopped").Classification; got != Confirmed {
		t.Fatal(got)
	}
}

// TestLateRetries checks retry ordering and the window needed to verify that no retry occurred.
func TestLateRetries(t *testing.T) {
	first := item("retry1", "work", Retried, 101)
	second := item("retry2", "work", Retried, 102)
	unknown := item("retry3", "work", Retried, 100)
	b := testBatch(first, second, unknown)
	if result := req(t, b, testPolicy(), "retry"); result.Classification != Confirmed || result.Count != 2 {
		t.Fatal(result)
	}
	b = testBatch(unknown)
	if result := req(t, b, testPolicy(), "retry"); result.Classification != Inconclusive {
		t.Fatal(result)
	}
}

// TestPoliciesAndScope checks bounded cleanup and the cancellation boundaries of detached and excluded work.
func TestPoliciesAndScope(t *testing.T) {
	b := testBatch(item("received", "work", Received, 110), item("stop", "work", Stopped, 110))
	p := testPolicy()
	p.ProhibitRetries = false
	report, err := Analyze(b, p)
	if err != nil || report.ExitCode() != 0 {
		t.Fatal(report, err)
	}
	b.Attempts[0].Operations[1].Scope = Detached
	if f := req(t, b, p, "scope"); f.Classification != "" || f.Scope != Detached {
		t.Fatal(f)
	}
	b.Attempts[0].Operations[1].Scope = Cleanup
	b.Attempts[0].Events = append(b.Attempts[0].Events, item("cleanup", "work", CleanupDone, 119))
	if f := req(t, b, p, "cleanup_completed"); f.Classification != Verified {
		t.Fatal(f)
	}
	b.Attempts[0].Operations[1].Scope = Required
	b.Attempts[0].Operations = append(b.Attempts[0].Operations, Operation{ID: "deep", Parent: "work", Service: "child"})
	b.Attempts[0].Events = append(b.Attempts[0].Events, item("deep-start", "deep", Started, 3))
	report, err = Analyze(b, p)
	if err != nil || report.ExitCode() != 2 {
		t.Fatal(report, err)
	}
}

// TestDeadlineAndResources checks forwarded budgets and resource release as independent requirements.
func TestDeadlineAndResources(t *testing.T) {
	deadline := item("deadline", "work", Deadline, 5)
	deadline.ExpectedBudgetNS, deadline.ForwardedBudgetNS = 500, 510
	acq := item("acquire", "work", Acquired, 30)
	acq.Resource = "lease"
	rel := item("release", "work", Released, 111)
	rel.Resource = "lease"
	b := testBatch(deadline, acq, rel)
	if got := req(t, b, testPolicy(), "deadline").Classification; got != Confirmed {
		t.Fatal(got)
	}
	if got := req(t, b, testPolicy(), "release/lease").Classification; got != Confirmed {
		t.Fatal(got)
	}
	rel.At = moment(90)
	b = testBatch(acq, rel)
	if got := req(t, b, testPolicy(), "release/lease").Classification; got != Verified {
		t.Fatal(got)
	}
	b = testBatch(acq)
	if got := req(t, b, testPolicy(), "release/lease").Classification; got != Inconclusive {
		t.Fatal(got)
	}
}

// TestIncompleteBeforeStart checks that missing pre-cancellation start evidence blocks verification.
func TestIncompleteBeforeStart(t *testing.T) {
	b := testBatch(item("stop", "work", Stopped, 110))
	a := &b.Attempts[0]
	a.Events = slices.Delete(a.Events, 1, 2)
	if got := req(t, b, testPolicy(), "start").Classification; got != Inconclusive {
		t.Fatal(got)
	}
	a.Events = slices.Delete(a.Events, 1, 2)
	if got := req(t, b, testPolicy(), "cancellation").Classification; got != Inconclusive {
		t.Fatal(got)
	}
}

// TestInvalidEvidence checks malformed timing, operations, and event identities before evaluation.
func TestInvalidEvidence(t *testing.T) {
	variants := []func(*Batch){
		func(b *Batch) { b.Version = 0 },
		func(b *Batch) { b.Attempts = nil },
		func(b *Batch) { b.Attempts = append(b.Attempts, b.Attempts[0]) },
		func(b *Batch) { b.Attempts[0].Operations = nil },
		func(b *Batch) { b.Attempts[0].Operations[0].Parent = "work" },
		func(b *Batch) { b.Attempts[0].Operations[0].Scope = "invented" },
		func(b *Batch) { b.Attempts[0].Operations[1] = b.Attempts[0].Operations[0] },
		func(b *Batch) { b.Attempts[0].Operations[1].Parent = "ghost" },
		func(b *Batch) { b.Attempts[0].Events[1].Operation = "ghost" },
		func(b *Batch) { b.Attempts[0].Events[1].At.Latest = -1 },
		func(b *Batch) { b.Attempts[0].Events[1].Kind = Acquired },
		func(b *Batch) { b.Attempts[0].Events[1].ExpectedBudgetNS = -1 },
		func(b *Batch) { b.Attempts[0].Events[1].ID = b.Attempts[0].Events[0].ID },
		func(b *Batch) { b.Attempts[0].Windows = []Window{{Operation: "unknown"}} },
	}
	for i, change := range variants {
		b := testBatch()
		change(&b)
		if _, err := Analyze(b, DefaultPolicy()); err == nil {
			t.Fatalf("accepted variant %d", i)
		}
	}
}

// TestExhaustiveIntervals compares interval verdicts against a small exhaustive timing model.
func TestExhaustiveIntervals(t *testing.T) {
	for start := int64(0); start < 5; start++ {
		for end := start; end < 5; end++ {
			oracle(t, start, end)
		}
	}
}

// oracle enumerates precise timestamps for a bounded fixture to check interval verdicts.
func oracle(t *testing.T, start, end int64) {
	t.Helper()
	base := item("origin", "root", Initiated, start)
	base.At.Latest = end
	for early := int64(0); early < 5; early++ {
		for late := early; late < 5; late++ {
			sample := item("observation", "root", Stopped, early)
			sample.At.Latest = late
			bounds := interval(base.At, sample.At)
			if bounds.Lower != early-end || bounds.Upper != late-start {
				t.Fatal(bounds)
			}
			checkAllPairs(t, base, sample, 2)
		}
	}
}

// checkAllPairs compares the earliest and latest possible event differences with the engine's classification.
func checkAllPairs(t *testing.T, a, b Event, max time.Duration) {
	t.Helper()
	result := measure(a, b, max)
	for left := a.At.Earliest; left <= a.At.Latest; left++ {
		for right := b.At.Earliest; right <= b.At.Latest; right++ {
			gap := time.Duration(right - left)
			if result.class == Verified && (gap < 0 || gap > max) {
				t.Fatal("false pass", a, b)
			}
			if result.class == Confirmed && gap <= max {
				t.Fatal("false violation", a, b)
			}
		}
	}
}

// TestObservedResourceRetention checks that post-deadline ownership confirms a release violation.
func TestObservedResourceRetention(t *testing.T) {
	acquire := item("acquired", "work", Acquired, 40)
	acquire.Resource = "lease"
	active := item("busy", "work", Active, 113)
	active.Resource = acquire.Resource
	f := req(t, testBatch(acquire, active), testPolicy(), "release/lease")
	if f.Classification != Confirmed || f.Uncertainty.Lower != 13 {
		t.Fatal(f)
	}
	active.Resource = "different-lease"
	if f := req(t, testBatch(acquire, active), testPolicy(), "release/lease"); f.Classification != Inconclusive {
		t.Fatal(f)
	}
}

// TestSampledStopBounds checks how sampled stop uncertainty affects termination verification.
func TestSampledStopBounds(t *testing.T) {
	stop := item("idle", "work", Stopped, 95)
	stop.At.Latest = 108
	if f := req(t, testBatch(stop), testPolicy(), "stopped"); f.Classification != Verified {
		t.Fatal(f)
	}
}

// TestResourceActivityDoesNotExtendOperation checks that activity on a resource is not attributed to the stopped operation.
func TestResourceActivityDoesNotExtendOperation(t *testing.T) {
	stop := item("stop", "work", Stopped, 106)
	lease := item("held", "work", Active, 113)
	lease.Resource = "pool-lease"
	if f := req(t, testBatch(stop, lease), testPolicy(), "stopped"); f.Classification != Verified {
		t.Fatal(f)
	}
	if f := req(t, testBatch(lease), testPolicy(), "stopped"); f.Classification != Inconclusive {
		t.Fatal(f)
	}
}

// TestRightCensoredActivity checks that continued work at cutoff is marked right-censored.
func TestRightCensoredActivity(t *testing.T) {
	active := item("active", "work", Active, 111)
	ended := item("end", "work", ObservationEnded, 111)
	f := req(t, testBatch(active, ended), testPolicy(), "stopped")
	if !f.RightCensored || f.Classification != Confirmed {
		t.Fatal(f)
	}
}

// TestGapDoesNotProveTermination checks that observer visibility loss leaves termination inconclusive.
func TestGapDoesNotProveTermination(t *testing.T) {
	b := testBatch(item("gap", "work", ObservationGap, 120))
	f := req(t, b, testPolicy(), "stopped")
	if f.Classification != Inconclusive || len(f.Missing) != 1 || f.FromOperation != "root" {
		t.Fatal(f)
	}
}

// TestLateActivityWithUncertainLaterStop checks that positive late activity can still confirm a violation when stop time is uncertain.
func TestLateActivityWithUncertainLaterStop(t *testing.T) {
	stop := item("stop", "work", Stopped, 105)
	stop.At.Latest = 120
	b := testBatch(stop, item("still-running", "work", Active, 115))
	if f := req(t, b, testPolicy(), "stopped"); f.Classification != Confirmed {
		t.Fatal(f)
	}
}

// TestHeldAfterSupposedRelease checks that later resource activity contradicts a release.
func TestHeldAfterSupposedRelease(t *testing.T) {
	acquire := item("acquired", "work", Acquired, 40)
	release := item("release", "work", Released, 104)
	held := item("held", "work", Active, 106)
	acquire.Resource, release.Resource, held.Resource = "lease", "lease", "lease"
	if f := req(t, testBatch(acquire, release, held), testPolicy(), "release/lease"); f.Classification != Inconclusive {
		t.Fatal(f)
	}
}

// TestStopAndReleaseRemainSeparate checks that operation termination does not verify resource release.
func TestStopAndReleaseRemainSeparate(t *testing.T) {
	acquire := item("acquired", "work", Acquired, 40)
	acquire.Resource = "lease"
	b := testBatch(item("stop", "work", Stopped, 104), acquire)
	if f := req(t, b, testPolicy(), "stopped"); f.Classification != Verified {
		t.Fatal(f)
	}
	if f := req(t, b, testPolicy(), "release/lease"); f.Classification != Inconclusive {
		t.Fatal(f)
	}
}

package evidence

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"
)

// view indexes one attempt's operations, event kinds, and completeness windows for policy evaluation.
type view struct {
	attempt    Attempt
	policy     Policy
	operations map[string]Operation
	events     map[string]map[Kind][]Event
	windows    map[string][]Window
}

// verdict holds the evidence and uncertainty behind a finding before report attribution.
type verdict struct {
	class    Classification
	message  string
	ids      []string
	bounds   *Bounds
	missing  []string
	count    int
	censored bool
}

// Analyze evaluates each validated attempt against policy using the recorded evidence.
func Analyze(batch Batch, policy Policy) (Report, error) {
	if err := batch.Validate(); err != nil {
		return Report{}, err
	}
	report := Report{Version: 1, Definition: batch.Definition, Attempts: len(batch.Attempts), Policy: policy.Description(), Findings: []Finding{}, Timeline: batch.Attempts}
	for _, attempt := range batch.Attempts {
		current := makeView(attempt, policy)
		for _, operation := range attempt.Operations {
			report.Findings = append(report.Findings, current.assess(operation)...)
		}
	}
	slices.SortFunc(report.Findings, func(a, b Finding) int { return strings.Compare(a.ID, b.ID) })
	return report, nil
}

// makeView indexes a validated attempt and ignores repeated deliveries of the same event ID.
func makeView(a Attempt, policy Policy) view {
	operations := make(map[string]Operation, len(a.Operations))
	events := make(map[string]map[Kind][]Event, len(a.Operations))
	windows := make(map[string][]Window, len(a.Operations))
	for _, op := range a.Operations {
		operations[op.ID] = op
		events[op.ID] = make(map[Kind][]Event)
	}
	seen := make(map[string]bool, len(a.Events))
	for _, e := range a.Events {
		if !seen[e.ID] {
			events[e.Operation][e.Kind] = append(events[e.Operation][e.Kind], e)
			seen[e.ID] = true
		}
	}
	for _, w := range a.Windows {
		windows[w.Operation] = append(windows[w.Operation], w)
	}
	return view{attempt: a, policy: policy, operations: operations, events: events, windows: windows}
}

// scope determines which policy applies to an operation from its explicit scope and ancestors.
func (v view) scope(op Operation) Scope {
	if op.Scope != "" {
		return op.Scope
	}
	for parent := op.Parent; parent != ""; parent = v.operations[parent].Parent {
		p := v.operations[parent]
		if p.Scope == Excluded || p.Scope == Cleanup {
			return p.Scope
		}
		if p.Scope == Detached || p.Scope == Required {
			break
		}
	}
	return Required
}

// initiation finds an unambiguous cancellation origin within the operation's scope.
func (v view) initiation(op Operation) (Event, bool) {
	for {
		if event, ok := unique(v.events[op.ID][Initiated]); ok {
			return event, true
		}
		// A detached operation starts its own cancellation scope. Ambiguous origins stay unresolved.
		if len(v.events[op.ID][Initiated]) > 1 || op.Parent == "" || op.Scope == Detached {
			return Event{}, false
		}
		op = v.operations[op.Parent]
	}
}

// unique returns an event when exactly one observation is available.
func unique(items []Event) (Event, bool) {
	if len(items) == 1 {
		return items[0], true
	}
	return Event{}, false
}

// assess checks scope, cancellation origin, and positive start evidence before applying timing rules.
func (v view) assess(op Operation) []Finding {
	scope := v.scope(op)
	init, known := v.initiation(op)
	if scope == Excluded || scope == Detached && !known {
		return []Finding{v.find(op, scope, "scope", "explicit policy scope", verdict{message: string(scope)})}
	}
	if !known {
		return v.passive(op, scope)
	}
	started, ok := unique(v.events[op.ID][Started])
	if !ok || !startedBefore(started.At, init.At) {
		missing := "positive correlated start"
		if len(v.events[op.ID][ObservationGap]) > 0 {
			missing = "positive correlated start with observer visibility"
		}
		return []Finding{v.find(op, scope, "start", "operation active before cancellation", unresolved(missing))}
	}
	return v.assessStarted(op, scope, init)
}

// startedBefore checks that the first interval ends no later than the second begins in the same clock domain.
func startedBefore(a, b Time) bool {
	return a.Clock == b.Clock && a.Latest <= b.Earliest
}

// passive reports missing cancellation evidence while still evaluating forwarded deadlines.
func (v view) passive(op Operation, scope Scope) []Finding {
	findings := []Finding{v.find(op, scope, "cancellation", "confirmed originating cancellation", unresolved("one correlated cancellation initiation"))}
	return append(findings, v.deadlines(op, scope)...)
}

// assessStarted applies the policy to work observed before cancellation.
func (v view) assessStarted(op Operation, scope Scope, origin Event) []Finding {
	findings := v.deadlines(op, scope)
	if scope == Cleanup {
		return append(findings, v.timed(op, scope, origin, CleanupDone, v.policy.CleanupWithin))
	}
	if op.ID != origin.Operation && op.Propagation != "unsupported" {
		findings = append(findings, v.timed(op, scope, origin, Received, v.policy.PropagationWithin))
	}
	findings = append(findings, v.timed(op, scope, origin, Stopped, v.policy.TerminationWithin))
	if v.policy.ProhibitRetries {
		findings = append(findings, v.find(op, scope, "retry", "no post-cancellation retry within the verification window", v.retry(op, origin)))
	}
	return append(findings, v.resources(op, scope, origin)...)
}

// deadlines checks forwarded budgets against the budget available at each boundary.
func (v view) deadlines(op Operation, scope Scope) []Finding {
	out := make([]Finding, 0, len(v.events[op.ID][Deadline]))
	for _, d := range v.events[op.ID][Deadline] {
		bounds := d.ForwardedBudgetNS - d.ExpectedBudgetNS
		result := verdict{class: Verified, message: "forwarded deadline budget is within the available budget", ids: []string{d.ID}, bounds: &Bounds{Lower: bounds, Upper: bounds}}
		if bounds > 0 {
			result.class, result.message = Confirmed, "forwarded deadline budget exceeds the available budget"
		}
		out = append(out, v.find(op, scope, "deadline", "budget at forwarding does not increase", result))
	}
	return out
}

// timed converts a timing verdict into a report finding for the requested event.
func (v view) timed(op Operation, scope Scope, origin Event, kind Kind, limit time.Duration) Finding {
	result := v.termVerdict(op.ID, origin, kind, limit)
	return v.find(op, scope, string(kind), fmt.Sprintf("%s within %s of cancellation", kind, limit), result)
}

// termVerdict evaluates observed timing, continued activity, or a trustworthy completeness window.
func (v view) termVerdict(op string, origin Event, kind Kind, limit time.Duration) verdict {
	events := v.events[op][kind]
	if len(events) > 1 {
		return unresolved("unambiguous " + string(kind) + " observation")
	}
	if event, ok := unique(events); ok {
		if kind == Stopped {
			return v.observedStop(op, origin, event, limit)
		}
		return measure(origin, event, limit)
	}
	if kind == Stopped {
		if active, ok := lateActivity(v.events[op][Active], origin.At, limit); ok {
			return v.activeVerdict(op, origin, active)
		}
	}
	if w, ok := v.complete(op, kind, origin.At, limit); ok {
		return verdict{class: Confirmed, message: "required event absent in a complete observation window", ids: []string{origin.ID, w.Source}}
	}
	if kind == Stopped {
		if span, ok := lateActivity(v.events[op][SpanEnded], origin.At, limit); ok {
			return verdict{class: Suspected, message: "span stayed open beyond the termination deadline", ids: []string{origin.ID, span.ID}, bounds: interval(origin.At, span.At)}
		}
	}
	if len(v.events[op][ObservationGap]) > 0 {
		return unresolved(string(kind) + " observation with restored visibility and query identity")
	}
	return unresolved(string(kind) + " observation or complete window")
}

// observedStop checks a stop against later activity before using it as termination evidence.
func (v view) observedStop(op string, origin, stop Event, limit time.Duration) verdict {
	activities := v.events[op][Active]
	if activeAfter(activities, stop.At) {
		return unresolved("consistent stop and activity evidence")
	}
	result := endMeasure(origin, stop, limit)
	if active, ok := lateActivity(activities, origin.At, limit); result.class == Inconclusive && ok {
		return v.activeVerdict(op, origin, active)
	}
	return result
}

// activeVerdict confirms a termination violation from positively observed late activity.
func (v view) activeVerdict(op string, origin, active Event) verdict {
	return verdict{class: Confirmed, message: "work observed active beyond the termination deadline", ids: []string{origin.ID, active.ID}, bounds: interval(origin.At, active.At), censored: v.censored(op, active)}
}

// censored reports whether the last positive activity also marks the observation boundary.
func (v view) censored(op string, active Event) bool {
	for _, event := range v.events[op][ObservationEnded] {
		if event.Source == active.Source && event.At == active.At {
			return true
		}
	}
	return false
}

// activeAfter checks for operation activity observed strictly after the proposed stop.
func activeAfter(events []Event, stop Time) bool {
	for _, a := range events {
		if a.Resource == "" && a.At.Clock == stop.Clock && a.At.Earliest > stop.Latest {
			return true
		}
	}
	return false
}

// lateActivity finds same-domain activity whose earliest possible time exceeds the limit.
func lateActivity(events []Event, origin Time, limit time.Duration) (Event, bool) {
	for _, event := range events {
		if b := interval(origin, event.At); b != nil && b.Lower > int64(limit) && event.Resource == "" {
			return event, true
		}
	}
	return Event{}, false
}

// complete finds an observation window that covers the required kind and interval.
func (v view) complete(op string, kind Kind, origin Time, limit time.Duration) (Window, bool) {
	for _, window := range v.windows[op] {
		if covers(window, v.policy.TrustedSources, kind, origin, limit) {
			return window, true
		}
	}
	return Window{}, false
}

// covers requires a trusted continuous, unfiltered, and closed window with conservative time bounds.
func covers(w Window, trusted map[string]bool, kind Kind, origin Time, limit time.Duration) bool {
	// Use the latest possible opening and earliest possible closing to establish full coverage.
	return trusted[w.Source] && w.Kind == kind && w.Continuous && w.Unfiltered && w.Closed &&
		w.Opening.Clock == origin.Clock && w.Opening.Latest <= origin.Earliest &&
		w.Closing.Earliest-origin.Latest >= int64(limit)
}

// endMeasure accepts a lifecycle endpoint whose uncertain interval overlaps cancellation if its upper bound meets policy.
func endMeasure(origin, event Event, limit time.Duration) verdict {
	bounds := interval(origin.At, event.At)
	if bounds != nil && bounds.Lower < 0 && bounds.Upper >= 0 && bounds.Upper <= int64(limit) {
		return verdict{class: Verified, message: "work observed stopped by its termination deadline", ids: []string{origin.ID, event.ID}, bounds: bounds}
	}
	return measure(origin, event, limit)
}

// measure classifies elapsed-time bounds and preserves uncertainty when ordering or timing is inconclusive.
func measure(origin, event Event, limit time.Duration) verdict {
	bounds := interval(origin.At, event.At)
	if bounds == nil || bounds.Upper < 0 {
		return unresolved("comparable clock bounds and causal order")
	}
	out := verdict{ids: []string{origin.ID, event.ID}, bounds: bounds}
	switch {
	case bounds.Lower > int64(limit):
		out.class, out.message = Confirmed, "observed event exceeded its deadline"
	case bounds.Lower >= 0 && bounds.Upper <= int64(limit):
		out.class, out.message = Verified, "observed event met its deadline"
	default:
		out.class, out.message = Inconclusive, "timing uncertainty crosses a required bound"
	}
	return out
}

// interval subtracts timestamp intervals only when both observations use the same clock domain.
func interval(origin, event Time) *Bounds {
	if origin.Clock != event.Clock {
		return nil
	}
	return &Bounds{Lower: event.Earliest - origin.Latest, Upper: event.Latest - origin.Earliest}
}

// retry distinguishes known late retries, uncertain ordering, and absence within a complete window.
func (v view) retry(op Operation, origin Event) verdict {
	result := verdict{class: Confirmed, message: "retry started after cancellation", ids: []string{origin.ID}}
	uncertain := false
	for _, e := range v.events[op.ID][Retried] {
		bounds := interval(origin.At, e.At)
		switch {
		case bounds == nil || bounds.Lower <= 0 && bounds.Upper >= 0:
			uncertain = true
		case bounds.Lower > 0:
			result.count++
			result.ids = append(result.ids, e.ID)
			result.bounds = bounds
		}
	}
	if result.count > 0 {
		return result
	}
	if uncertain {
		return unresolved("ordered retry and cancellation timestamps")
	}
	if w, ok := v.complete(op.ID, Retried, origin.At, v.policy.TerminationWithin); ok {
		return verdict{class: Verified, message: "no retry in a complete observation window", ids: []string{origin.ID, w.Source}}
	}
	return unresolved("complete retry observation window")
}

// resources evaluates release separately for every observed acquisition.
func (v view) resources(op Operation, scope Scope, origin Event) []Finding {
	var findings []Finding
	for _, acquisition := range v.events[op.ID][Acquired] {
		result := v.resourceVerdict(op.ID, origin, acquisition)
		findings = append(findings, v.find(op, scope, "release/"+acquisition.Resource, "release of the acquired resource within policy", result))
	}
	return findings
}

// resourceVerdict requires a correlated release or positive evidence of continued resource ownership.
func (v view) resourceVerdict(op string, origin, acquired Event) verdict {
	// Evaluate each acquisition from correlated resource observations, independently of operation stop.
	releases := v.releases(op, acquired)
	if event, ok := unique(releases); ok {
		if heldAfter(v.events[op][Active], event) {
			return unresolved("consistent resource release and activity evidence")
		}
		if startedBefore(event.At, origin.At) && startedBefore(acquired.At, event.At) {
			return verdict{class: Verified, message: "observed release before cancellation", ids: []string{acquired.ID, event.ID}}
		}
		return endMeasure(origin, event, v.policy.ReleaseWithin)
	}
	for _, event := range v.events[op][Active] {
		if event.Resource == acquired.Resource {
			if bounds := interval(origin.At, event.At); bounds != nil && bounds.Lower > int64(v.policy.ReleaseWithin) {
				return verdict{class: Confirmed, message: "resource still held beyond its release deadline",
					ids: []string{origin.ID, acquired.ID, event.ID}, bounds: bounds}
			}
		}
	}
	return unresolved("one correlated resource release or continued resource observation")
}

// heldAfter checks for activity on the same resource strictly after an alleged release.
func heldAfter(events []Event, released Event) bool {
	for _, a := range events {
		if a.Resource == released.Resource && a.At.Clock == released.At.Clock && a.At.Earliest > released.At.Latest {
			return true
		}
	}
	return false
}

// releases selects releases that match the acquired resource and follow its acquisition.
func (v view) releases(op string, acquired Event) []Event {
	var out []Event
	for _, e := range v.events[op][Released] {
		if e.Resource == acquired.Resource && startedBefore(acquired.At, e.At) {
			out = append(out, e)
		}
	}
	return out
}

// unresolved builds an inconclusive verdict naming the missing evidence.
func unresolved(missing string) verdict {
	return verdict{class: Inconclusive, message: "insufficient evidence", missing: []string{missing}}
}

// find attributes a verdict to its attempt and operation and derives a stable finding ID.
func (v view) find(op Operation, scope Scope, rule, expected string, result verdict) Finding {
	key := v.attempt.ID + "\x00" + op.ID + "\x00" + rule + "\x00" + strings.Join(result.ids, "\x00")
	sum := sha256.Sum256([]byte(key))
	guidance := findingGuidance(rule, result.class)
	parent := v.operations[op.Parent]
	return Finding{ID: fmt.Sprintf("%x", sum[:12]), Attempt: v.attempt.ID, Operation: op.ID, Service: op.Service,
		Requirement: rule, Classification: result.class, Scope: scope, Expected: expected, Observed: result.message,
		Evidence: result.ids, Uncertainty: result.bounds, Missing: result.missing, Guidance: guidance, Count: result.count, RightCensored: result.censored, FromOperation: parent.ID, FromService: parent.Service}
}

// findingGuidance suggests what evidence to inspect for an unresolved or violated requirement.
func findingGuidance(rule string, class Classification) string {
	switch {
	case class == Verified || class == "":
		return ""
	case strings.HasPrefix(rule, "release/"):
		return "Check the pool or connection owner for release evidence tied to the same checkout."
	case rule == string(Stopped):
		return "Check the worker or database for positive stop evidence, query visibility, and clock bounds."
	case rule == string(Received):
		return "Trace the caller cancellation into the downstream handler and record when it received the signal."
	case class == Confirmed:
		return "Inspect cancellation and resource ownership at the affected boundary."
	default:
		return "Check source coverage, event identity, and clock bounds for this operation."
	}
}

// ExitCode returns 1 for a confirmed violation, 2 for incomplete verification, or 0 for verified evidence.
func (r Report) ExitCode() int {
	result, verified := 0, false
	for _, f := range r.Findings {
		switch f.Classification {
		case Confirmed:
			return 1
		case Inconclusive, Suspected:
			result = 2
		case Verified:
			verified = true
		}
	}
	if !verified {
		return 2
	}
	return result
}

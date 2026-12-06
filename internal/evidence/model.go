package evidence

import "time"

// Classification describes the outcome of an individual verification requirement.
type Classification string

const (
	Verified     Classification = "VERIFIED"
	Confirmed    Classification = "CONFIRMED_VIOLATION"
	Suspected    Classification = "SUSPECTED_VIOLATION"
	Inconclusive Classification = "INCONCLUSIVE"
)

// Kind identifies the lifecycle or observation fact recorded by an event.
type Kind string

const (
	Started          Kind = "started"
	Initiated        Kind = "cancel_initiated"
	Received         Kind = "cancel_received"
	Propagated       Kind = "cancel_propagated"
	Active           Kind = "active"
	Stopped          Kind = "stopped"
	SpanStarted      Kind = "span_started"
	SpanEnded        Kind = "span_ended"
	Retried          Kind = "retry_started"
	Acquired         Kind = "resource_acquired"
	Released         Kind = "resource_released"
	ObservationEnded Kind = "observation_ended"
	ObservationGap   Kind = "observation_gap"
	ClientDone       Kind = "client_completed"
	AppDone          Kind = "application_completed"
	CleanupStarted   Kind = "cleanup_started"
	CleanupDone      Kind = "cleanup_completed"
	Deadline         Kind = "deadline_forwarded"
)

// Scope defines how policy applies to an operation within a cancellation boundary.
type Scope string

const (
	Required Scope = "required"
	Cleanup  Scope = "cleanup"
	Detached Scope = "detached"
	Excluded Scope = "excluded"
)

// Time bounds an observation in a named clock domain. Equal endpoints denote an exact timestamp.
type Time struct {
	Clock    string `json:"clock"`
	Earliest int64  `json:"earliestNs"`
	Latest   int64  `json:"latestNs"`
}

// Operation identifies a unit of work and its optional parent within an attempt.
type Operation struct {
	ID          string `json:"id"`
	Parent      string `json:"parent,omitempty"`
	Service     string `json:"service"`
	Scope       Scope  `json:"scope,omitempty"`
	Propagation string `json:"propagation,omitempty"`
}

// Event records one observation with its operation, time bounds, and source.
type Event struct {
	ID                string `json:"id"`
	Operation         string `json:"operation"`
	Kind              Kind   `json:"kind"`
	At                Time   `json:"at"`
	Source            string `json:"source"`
	Resource          string `json:"resource,omitempty"`
	ExpectedBudgetNS  int64  `json:"expectedBudgetNs,omitempty"`
	ForwardedBudgetNS int64  `json:"forwardedBudgetNs,omitempty"`
}

// Window records a producer's completeness claim for one operation and event kind.
// The evaluator checks the claim against the policy's trusted sources and required interval.
type Window struct {
	Source     string `json:"source"`
	Operation  string `json:"operation"`
	Kind       Kind   `json:"kind"`
	Opening    Time   `json:"opening"`
	Closing    Time   `json:"closing"`
	Continuous bool   `json:"continuous"`
	Unfiltered bool   `json:"unfiltered"`
	Closed     bool   `json:"closed"`
}

// Attempt groups observations from one execution. Operation and resource correlation are attempt-local.
type Attempt struct {
	ID               string      `json:"id"`
	Operations       []Operation `json:"operations"`
	Events           []Event     `json:"events"`
	Windows          []Window    `json:"windows,omitempty"`
	CancellationMode string      `json:"cancellationMode,omitempty"`
}

// Batch is the versioned evidence model shared by offline ingestion and live audits.
type Batch struct {
	Version    int       `json:"version"`
	Definition string    `json:"definition"`
	Attempts   []Attempt `json:"attempts"`
}

// Policy sets verification limits and identifies the sources allowed to establish completeness.
type Policy struct {
	TerminationWithin time.Duration
	PropagationWithin time.Duration
	ReleaseWithin     time.Duration
	CleanupWithin     time.Duration
	ProhibitRetries   bool
	TrustedSources    map[string]bool
}

// Bounds holds the smallest and largest elapsed times consistent with the observations.
type Bounds struct {
	Lower int64 `json:"lowerNs"`
	Upper int64 `json:"upperNs"`
}

// Finding explains a policy result and links it to observations or missing evidence.
type Finding struct {
	ID             string         `json:"id"`
	Attempt        string         `json:"attempt"`
	Operation      string         `json:"operation"`
	Service        string         `json:"service"`
	Requirement    string         `json:"requirement"`
	Classification Classification `json:"classification,omitempty"`
	Scope          Scope          `json:"scope"`
	Expected       string         `json:"expected"`
	Observed       string         `json:"observed"`
	Evidence       []string       `json:"evidence,omitempty"`
	Uncertainty    *Bounds        `json:"uncertainty,omitempty"`
	Missing        []string       `json:"missing,omitempty"`
	Guidance       string         `json:"guidance,omitempty"`
	Count          int            `json:"count,omitempty"`
	RightCensored  bool           `json:"rightCensored,omitempty"`
	FromOperation  string         `json:"fromOperation,omitempty"`
	FromService    string         `json:"fromService,omitempty"`
}

// Report contains findings and the normalized attempt evidence used to evaluate them.
type Report struct {
	Version    int               `json:"version"`
	Definition string            `json:"definition"`
	Attempts   int               `json:"attempts"`
	Policy     PolicyDescription `json:"policy"`
	Findings   []Finding         `json:"findings"`
	Timeline   []Attempt         `json:"timeline,omitempty"`
}

// PolicyDescription serializes the policy limits used to produce a report.
type PolicyDescription struct {
	TerminationWithin string `json:"terminationWithin"`
	PropagationWithin string `json:"propagationWithin"`
	ReleaseWithin     string `json:"releaseWithin"`
	CleanupWithin     string `json:"cleanupWithin"`
	ProhibitRetries   bool   `json:"prohibitRetries"`
}

// DefaultPolicy supplies the built-in audit limits and prohibits late retries.
func DefaultPolicy() Policy {
	return Policy{
		TerminationWithin: 200 * time.Millisecond,
		PropagationWithin: 200 * time.Millisecond,
		ReleaseWithin:     200 * time.Millisecond,
		CleanupWithin:     2 * time.Second,
		ProhibitRetries:   true,
	}
}

// Description returns the serializable policy limits used for report comparison.
func (p Policy) Description() PolicyDescription {
	return PolicyDescription{
		TerminationWithin: p.TerminationWithin.String(),
		PropagationWithin: p.PropagationWithin.String(),
		ReleaseWithin:     p.ReleaseWithin.String(),
		CleanupWithin:     p.CleanupWithin.String(),
		ProhibitRetries:   p.ProhibitRetries,
	}
}

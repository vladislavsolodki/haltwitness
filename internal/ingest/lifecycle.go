package ingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

// lifecycleLog holds shared clock and source information for compact attempt records.
type lifecycleLog struct {
	Format     string             `json:"format"`
	Version    int                `json:"version"`
	Definition string             `json:"definition"`
	Source     string             `json:"source"`
	Clock      string             `json:"clock"`
	Attempts   []lifecycleAttempt `json:"attempts"`
}

// lifecycleAttempt groups compact operation records under one attempt identity.
type lifecycleAttempt struct {
	ID         string                        `json:"id"`
	Operations map[string]lifecycleOperation `json:"operations"`
}

// lifecycleOperation describes a compact operation and its lifecycle, resource, and completeness facts.
type lifecycleOperation struct {
	Parent      string                            `json:"parent,omitempty"`
	Service     string                            `json:"service,omitempty"`
	Scope       evidence.Scope                    `json:"scope,omitempty"`
	Propagation string                            `json:"propagation,omitempty"`
	Observed    map[evidence.Kind]json.RawMessage `json:"observed,omitempty"`
	Complete    map[evidence.Kind][]*int64        `json:"complete,omitempty"`
	Resources   map[string]resourceLifecycle      `json:"resources,omitempty"`
}

// resourceLifecycle holds optional acquisition, activity, and release observations for one resource.
type resourceLifecycle struct {
	Acquired json.RawMessage `json:"acquired,omitempty"`
	Active   json.RawMessage `json:"active,omitempty"`
	Released json.RawMessage `json:"released,omitempty"`
}

// lifecycleFact represents a timestamped observation with optional resource or deadline metadata.
type lifecycleFact struct {
	ID        string          `json:"id,omitempty"`
	At        json.RawMessage `json:"at"`
	Resource  string          `json:"resource,omitempty"`
	Expected  int64           `json:"expectedBudgetNs,omitempty"`
	Forwarded int64           `json:"forwardedBudgetNs,omitempty"`
}

// Lifecycle expands compact lifecycle JSON into validated events and observation windows.
func Lifecycle(data []byte) (evidence.Batch, error) {
	var log lifecycleLog
	if err := Strict(data, &log); err != nil {
		return evidence.Batch{}, err
	}
	if log.Format != "lifecycle" || !evidence.ValidID(log.Clock) || !evidence.ValidID(log.Source) {
		return evidence.Batch{}, fmt.Errorf("invalid lifecycle format, clock, or source")
	}
	batch := evidence.Batch{Version: log.Version, Definition: log.Definition}
	for _, attempt := range log.Attempts {
		result, err := log.normalize(attempt)
		if err != nil {
			return evidence.Batch{}, err
		}
		batch.Attempts = append(batch.Attempts, result)
	}
	return batch, batch.Validate()
}

// normalize expands one compact attempt in stable operation order.
func (l lifecycleLog) normalize(input lifecycleAttempt) (evidence.Attempt, error) {
	attempt := evidence.Attempt{ID: input.ID}
	for _, id := range slices.Sorted(maps.Keys(input.Operations)) {
		op := input.Operations[id]
		attempt.Operations = append(attempt.Operations, evidence.Operation{
			ID: id, Parent: op.Parent, Service: prefer(op.Service, id), Scope: op.Scope, Propagation: op.Propagation,
		})
		if err := l.appendObservations(&attempt, id, op); err != nil {
			return attempt, err
		}
		if err := l.appendResources(&attempt, id, op.Resources); err != nil {
			return attempt, err
		}
	}
	return attempt, nil
}

// appendObservations expands observed event kinds and attaches any resource or completeness facts.
func (l lifecycleLog) appendObservations(attempt *evidence.Attempt, id string, op lifecycleOperation) error {
	for _, kind := range slices.Sorted(maps.Keys(op.Observed)) {
		if err := l.appendFacts(attempt, id, kind, op.Observed[kind]); err != nil {
			return fmt.Errorf("invalid observation for %q: %w", kind, err)
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(op.Complete)) {
		bounds := op.Complete[kind]
		if len(bounds) != 2 || bounds[0] == nil || bounds[1] == nil {
			return fmt.Errorf("complete window needs two timestamps")
		}
		attempt.Windows = append(attempt.Windows, evidence.Window{
			Operation: id, Source: l.Source, Kind: kind,
			Opening: l.time(*bounds[0], *bounds[0]), Closing: l.time(*bounds[1], *bounds[1]),
			Continuous: true, Unfiltered: true, Closed: true,
		})
	}
	return nil
}

// appendResources validates resource identities and expands grouped observations in stable order.
func (l lifecycleLog) appendResources(attempt *evidence.Attempt, operation string, resources map[string]resourceLifecycle) error {
	for _, resource := range slices.Sorted(maps.Keys(resources)) {
		facts := resources[resource]
		if !evidence.ValidID(resource) || len(facts.Acquired)+len(facts.Active)+len(facts.Released) == 0 {
			return fmt.Errorf("resource grouping requires a valid resource identity and at least one observation")
		}
		if err := l.appendResource(attempt, operation, resource, facts); err != nil {
			return err
		}
	}
	return nil
}

// appendResource emits only the resource facts included by the producer.
func (l lifecycleLog) appendResource(attempt *evidence.Attempt, operation, resource string, facts resourceLifecycle) error {
	for _, observation := range []struct {
		kind evidence.Kind
		raw  json.RawMessage
	}{{evidence.Acquired, facts.Acquired}, {evidence.Active, facts.Active}, {evidence.Released, facts.Released}} {
		// An omitted observation contributes no event, even when another event proves the operation stopped.
		if len(observation.raw) == 0 {
			continue
		}
		at, err := l.factTime(observation.raw)
		if err != nil {
			return fmt.Errorf("invalid grouped resource observation %q: %w", observation.kind, err)
		}
		appendLifecycleEvent(attempt, evidence.Event{Operation: operation, Kind: observation.kind, At: at, Source: l.Source, Resource: resource})
	}
	return nil
}

// appendFacts turns compact observations of a given kind into canonical events.
func (l lifecycleLog) appendFacts(attempt *evidence.Attempt, op string, kind evidence.Kind, raw json.RawMessage) error {
	facts, err := lifecycleFacts(raw)
	if err != nil {
		return err
	}
	for _, fact := range facts {
		at, err := l.factTime(fact.At)
		if err != nil {
			return err
		}
		event := evidence.Event{
			ID: fact.ID, Operation: op, Kind: kind, Source: l.Source,
			At: at, Resource: fact.Resource, ExpectedBudgetNS: fact.Expected, ForwardedBudgetNS: fact.Forwarded,
		}
		appendLifecycleEvent(attempt, event)
	}
	return nil
}

// appendLifecycleEvent adds an event and supplies a stable ID when the producer omits one.
func appendLifecycleEvent(attempt *evidence.Attempt, event evidence.Event) {
	if event.ID == "" {
		event.ID = factID(event)
	}
	attempt.Events = append(attempt.Events, event)
}

// factID derives a reproducible identity from the event's evidence fields.
func factID(event evidence.Event) string {
	data, _ := json.Marshal(event)
	return fmt.Sprintf("log-%x", sha256.Sum256(data))
}

// lifecycleFacts decodes the supported shapes for one or more observations.
func lifecycleFacts(raw json.RawMessage) ([]lifecycleFact, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) != 0 && raw[0] == '{' {
		var fact lifecycleFact
		err := Strict(raw, &fact)
		return []lifecycleFact{fact}, err
	}
	if children := factObjects(raw); children != nil {
		facts := make([]lifecycleFact, 0, len(children))
		for _, child := range children {
			var fact lifecycleFact
			if err := Strict(child, &fact); err != nil {
				return nil, err
			}
			facts = append(facts, fact)
		}
		return facts, nil
	}
	return []lifecycleFact{{At: raw}}, nil
}

// factObjects recognizes a list of observation objects without confusing it with timestamp bounds.
func factObjects(raw json.RawMessage) []json.RawMessage {
	if len(raw) == 0 || raw[0] != '[' {
		return nil
	}
	var children []json.RawMessage
	if json.Unmarshal(raw, &children) != nil || len(children) == 0 {
		return nil
	}
	first := bytes.TrimSpace(children[0])
	if len(first) != 0 && first[0] == '{' {
		return children
	}
	return nil
}

// factTime decodes an exact timestamp or explicit bounds in the document clock.
func (l lifecycleLog) factTime(raw json.RawMessage) (evidence.Time, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' {
		var bounds []*int64
		if json.Unmarshal(raw, &bounds) == nil && len(bounds) == 2 && bounds[0] != nil && bounds[1] != nil {
			return l.time(*bounds[0], *bounds[1]), nil
		}
	}
	var instant *int64
	if json.Unmarshal(raw, &instant) == nil && instant != nil {
		return l.time(*instant, *instant), nil
	}
	return evidence.Time{}, fmt.Errorf("expected nanoseconds or a pair of nanosecond bounds")
}

// time attaches the document's clock domain to an observation interval.
func (l lifecycleLog) time(lower, upper int64) evidence.Time {
	return evidence.Time{Clock: l.Clock, Earliest: lower, Latest: upper}
}

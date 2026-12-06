package evidence

import (
	"fmt"
	"regexp"
)

const maxTimestamp = 1 << 62
const maxAttempts = 1024
const maxOperations = 4096
const maxEvents = 32768

var identifier = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")

func ValidID(value string) bool {
	return identifier.MatchString(value)
}

func (b Batch) Validate() error {
	if b.Version != 1 || !ValidID(b.Definition) || len(b.Attempts) == 0 || len(b.Attempts) > maxAttempts {
		return fmt.Errorf("invalid evidence version, definition, or attempt count")
	}
	attempts := make(map[string]bool, len(b.Attempts))
	for _, a := range b.Attempts {
		if !ValidID(a.ID) || attempts[a.ID] {
			return fmt.Errorf("invalid or duplicate attempt id")
		}
		attempts[a.ID] = true
		if err := a.validate(); err != nil {
			return fmt.Errorf("attempt %s: %w", a.ID, err)
		}
	}
	return nil
}

func (a Attempt) validate() error {
	if len(a.Operations) == 0 || len(a.Operations) > maxOperations || len(a.Events) > maxEvents || len(a.Windows) > maxEvents {
		return fmt.Errorf("operation, event, or window count outside limits")
	}
	operations, err := indexOperations(a.Operations)
	if err != nil {
		return err
	}
	if err = validateEvents(a.Events, operations); err != nil {
		return err
	}
	for _, window := range a.Windows {
		if !window.valid(operations) {
			return fmt.Errorf("invalid observation window")
		}
	}
	return nil
}

func indexOperations(items []Operation) (map[string]Operation, error) {
	out := make(map[string]Operation, len(items))
	for _, operation := range items {
		if err := addOperation(out, operation); err != nil {
			return nil, err
		}
	}
	visited := make(map[string]uint8, len(out))
	for id := range out {
		if err := visit(id, out, visited); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func addOperation(out map[string]Operation, op Operation) error {
	if !ValidID(op.ID) || !ValidID(op.Service) || !validScope(op.Scope) || !validPropagation(op.Propagation) {
		return fmt.Errorf("invalid operation id, service, or scope")
	}
	if _, exists := out[op.ID]; exists {
		return fmt.Errorf("duplicate operation id %s", op.ID)
	}
	out[op.ID] = op
	return nil
}

func visit(id string, ops map[string]Operation, visited map[string]uint8) error {
	switch visited[id] {
	case 1:
		return fmt.Errorf("cyclic operation relationship")
	case 2:
		return nil
	}
	op, ok := ops[id]
	if !ok {
		return fmt.Errorf("unknown parent operation")
	}
	visited[id] = 1
	if op.Parent != "" {
		if err := visit(op.Parent, ops, visited); err != nil {
			return err
		}
	}
	visited[id] = 2
	return nil
}

func validPropagation(value string) bool {
	return value == "" || value == "required" || value == "unsupported"
}

func validScope(value Scope) bool {
	switch value {
	case "", Required, Cleanup, Detached, Excluded:
		return true
	default:
		return false
	}
}

func validKind(value Kind) bool {
	switch value {
	case Started, Initiated, Received, Propagated, Active, Stopped, SpanStarted, SpanEnded, Retried, Acquired, Released, AppDone, ClientDone, ObservationEnded, ObservationGap, CleanupStarted, CleanupDone, Deadline:
		return true
	default:
		return false
	}
}

func (t Time) valid() bool {
	return ValidID(t.Clock) && t.Earliest >= 0 && t.Latest >= t.Earliest && t.Latest <= maxTimestamp
}

func (w Window) valid(ops map[string]Operation) bool {
	_, exists := ops[w.Operation]
	return exists && ValidID(w.Source) && validKind(w.Kind) &&
		w.Opening.valid() && w.Closing.valid() &&
		w.Opening.Clock == w.Closing.Clock && w.Opening.Latest <= w.Closing.Earliest
}

func validateEvents(events []Event, ops map[string]Operation) error {
	seen := make(map[string]Event, len(events))
	for _, e := range events {
		if err := insertEvent(e, ops, seen); err != nil {
			return err
		}
	}
	return nil
}

func insertEvent(e Event, ops map[string]Operation, seen map[string]Event) error {
	if _, exists := ops[e.Operation]; !exists {
		return fmt.Errorf("event references unknown operation")
	}
	if !ValidID(e.ID) || !ValidID(e.Source) || !validKind(e.Kind) || !e.At.valid() {
		return fmt.Errorf("invalid event identity, kind, source, or timestamp")
	}
	if (e.Kind == Acquired || e.Kind == Released) && !ValidID(e.Resource) {
		return fmt.Errorf("resource event requires a valid resource id")
	}
	if prev, exists := seen[e.ID]; exists && prev != e {
		return fmt.Errorf("conflicting duplicate event %s", e.ID)
	}
	if e.ExpectedBudgetNS < 0 || e.ForwardedBudgetNS < 0 {
		return fmt.Errorf("negative deadline budget")
	}
	seen[e.ID] = e
	return nil
}

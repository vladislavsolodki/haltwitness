package ingest

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

// EventMappings translates event names within each service without changing observation times or sources.
type EventMappings map[string]map[string]evidence.Kind

// Validate rejects event mappings that could reinterpret structure or establish unsupported facts.
func (m EventMappings) Validate() error {
	if len(m) > 32 {
		return fmt.Errorf("at most 32 OpenTelemetry services may have event mappings")
	}
	for service, events := range m {
		if !evidence.ValidID(service) || len(events) == 0 || len(events) > 32 {
			return fmt.Errorf("invalid OpenTelemetry mapping service or event count")
		}
		for name, kind := range events {
			if !validMapping(name, kind) {
				return fmt.Errorf("invalid OpenTelemetry lifecycle event mapping")
			}
		}
	}
	return nil
}

// validMapping checks that an event alias maps to an allowed lifecycle kind.
func validMapping(name string, kind evidence.Kind) bool {
	if strings.TrimSpace(name) != name || name == "" || len(name) > 128 || strings.HasPrefix(name, "haltwitness.") || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	switch kind {
	case evidence.Started, evidence.Initiated, evidence.Received, evidence.Propagated, evidence.Active, evidence.Stopped,
		evidence.Retried, evidence.Acquired, evidence.Released, evidence.AppDone, evidence.CleanupStarted, evidence.CleanupDone, evidence.Deadline:
		return true
	default:
		return false
	}
}

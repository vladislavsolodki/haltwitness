package ingest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func Load(data []byte) (evidence.Batch, error) {
	return EventMappings(nil).Load(data)
}

func (m EventMappings) Load(data []byte) (evidence.Batch, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return evidence.Batch{}, errors.New("empty evidence")
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		var shape map[string]json.RawMessage
		if err := json.Unmarshal(data, &shape); err != nil {
			return evidence.Batch{}, errors.New("invalid evidence JSON")
		}
		if _, ok := shape["version"]; ok {
			if _, compact := shape["format"]; compact {
				return Lifecycle(data)
			}
			var batch evidence.Batch
			if err := Strict(data, &batch); err != nil {
				return evidence.Batch{}, err
			}
			return batch, batch.Validate()
		}
	}
	return m.OTLP(data)
}

func OTLP(data []byte) (evidence.Batch, error) {
	return EventMappings(nil).OTLP(data)
}

func (m EventMappings) OTLP(data []byte) (evidence.Batch, error) {
	if err := m.Validate(); err != nil {
		return evidence.Batch{}, err
	}
	msg, err := decodeOTLP(data)
	if err != nil {
		return evidence.Batch{}, err
	}
	batch := m.normalize(msg)
	if err := batch.Validate(); err != nil {
		return evidence.Batch{}, err
	}
	return batch, nil
}

func decodeOTLP(data []byte) (*collector.ExportTraceServiceRequest, error) {
	msg := new(collector.ExportTraceServiceRequest)
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		if err := proto.Unmarshal(data, msg); err != nil {
			return nil, errors.New("invalid OTLP protobuf")
		}
		return msg, nil
	}
	if err := ValidateJSON(data); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var doc map[string]any
	if err := d.Decode(&doc); err != nil {
		return nil, errors.New("invalid OTLP JSON")
	}
	convertIDs(doc)
	mapped, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(mapped, msg); err != nil {
		return nil, errors.New("invalid OTLP JSON values")
	}
	return msg, nil
}

func convertIDs(value any) {
	switch item := value.(type) {
	case []any:
		for _, child := range item {
			convertIDs(child)
		}
	case map[string]any:
		for key, child := range item {
			item[key] = convertID(key, child)
			convertIDs(child)
		}
	}
}

func convertID(key string, value any) any {
	h, ok := value.(string)
	size := idSize(key)
	if !ok || size == 0 {
		return value
	}
	data, err := hex.DecodeString(h)
	if err != nil || len(data) != size {
		return value
	}
	return base64.StdEncoding.EncodeToString(data)
}

func idSize(key string) int {
	switch key {
	case "traceId", "trace_id":
		return 16
	case "spanId", "span_id", "parentSpanId", "parent_span_id":
		return 8
	default:
		return 0
	}
}

type spanRecord struct {
	span        *trace.Span
	service     string
	attempt     string
	operation   string
	parent      string
	clock       string
	uncertainty int64
}

func normalize(msg *collector.ExportTraceServiceRequest) evidence.Batch {
	return EventMappings(nil).normalize(msg)
}

func (m EventMappings) normalize(msg *collector.ExportTraceServiceRequest) evidence.Batch {
	records := recordsByAttempt(msg)
	batch := evidence.Batch{Version: 1, Definition: "otlp-traces"}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		batch.Attempts = append(batch.Attempts, m.attempt(id, records[id]))
	}
	return batch
}

func recordsByAttempt(msg *collector.ExportTraceServiceRequest) map[string][]spanRecord {
	out := map[string][]spanRecord{}
	for _, resource := range msg.GetResourceSpans() {
		rattrs := attributes(resource.GetResource().GetAttributes())
		for _, scope := range resource.GetScopeSpans() {
			for _, span := range scope.GetSpans() {
				record := description(span, rattrs)
				out[record.attempt] = append(out[record.attempt], record)
			}
		}
	}
	return out
}

func description(span *trace.Span, resource map[string]*common.AnyValue) spanRecord {
	attr := attributes(span.GetAttributes())
	service := resource["service.name"].GetStringValue()
	sid := hex.EncodeToString(span.GetSpanId())
	id := prefer(attr["haltwitness.operation.id"].GetStringValue(), sid)
	return spanRecord{span: span, service: prefer(service, "unknown"), attempt: prefer(attr["haltwitness.attempt.id"].GetStringValue(), hex.EncodeToString(span.GetTraceId())),
		operation: id, parent: prefer(attr["haltwitness.parent.id"].GetStringValue(), hex.EncodeToString(span.GetParentSpanId())),
		clock:       prefer(attr["haltwitness.clock"].GetStringValue(), "span-"+sid),
		uncertainty: attr["haltwitness.uncertainty_ns"].GetIntValue()}
}

func attributes(items []*common.KeyValue) map[string]*common.AnyValue {
	out := make(map[string]*common.AnyValue, len(items))
	for _, v := range items {
		out[v.GetKey()] = v.GetValue()
	}
	return out
}

func prefer(first, fallback string) string {
	if first != "" {
		return first
	}
	return fallback
}

func (m EventMappings) attempt(id string, records []spanRecord) evidence.Attempt {
	out := evidence.Attempt{ID: id}
	present := map[string]bool{}
	spans := map[string]string{}
	for _, r := range records {
		present[r.operation] = true
		spans[spanIdentity(r.span, r.span.GetSpanId())] = r.operation
	}
	known := map[string]evidence.Operation{}
	for _, r := range records {
		if parent, ok := spans[spanIdentity(r.span, r.span.GetParentSpanId())]; ok &&
			attributes(r.span.GetAttributes())["haltwitness.parent.id"].GetStringValue() == "" {
			r.parent = parent
		}
		op, events := r.observations(present, m[r.service])
		if previous, exists := known[op.ID]; !exists || previous != op {
			out.Operations = append(out.Operations, op)
			known[op.ID] = op
		}
		out.Events = append(out.Events, events...)
		out.Windows = append(out.Windows, r.windows()...)
	}
	return out
}

func spanIdentity(span *trace.Span, id []byte) string {
	return hex.EncodeToString(span.GetTraceId()) + "/" + hex.EncodeToString(id)
}

func (r spanRecord) observations(present map[string]bool, mapping map[string]evidence.Kind) (evidence.Operation, []evidence.Event) {
	parent := r.parent
	if !present[parent] {
		parent = ""
	}
	attr := attributes(r.span.GetAttributes())
	op := evidence.Operation{ID: r.operation, Parent: parent, Service: r.service, Scope: evidence.Scope(attr["haltwitness.scope"].GetStringValue())}
	events := []evidence.Event{
		r.event("start", evidence.SpanStarted, r.span.GetStartTimeUnixNano()),
		r.event("span-end", evidence.SpanEnded, r.span.GetEndTimeUnixNano()),
	}
	for i, item := range r.span.GetEvents() {
		if e, ok := r.explicit(i, item, mapping); ok {
			events = append(events, e)
		}
	}
	return op, events
}

func (r spanRecord) explicit(index int, item *trace.Span_Event, mapping map[string]evidence.Kind) (evidence.Event, bool) {
	name, native := strings.CutPrefix(item.GetName(), "haltwitness.")
	kind := evidence.Kind(name)
	if !native {
		kind = mapping[name]
	}
	if kind == "" || name == "observation_complete" && native {
		return evidence.Event{}, false
	}
	attr := attributes(item.GetAttributes())
	e := r.event(fmt.Sprintf("event-%d", index), kind, item.GetTimeUnixNano())
	e.Resource = attr["resource.id"].GetStringValue()
	e.ExpectedBudgetNS = attr["deadline.expected_ns"].GetIntValue()
	e.ForwardedBudgetNS = attr["deadline.forwarded_ns"].GetIntValue()
	return e, true
}

func (r spanRecord) event(id string, kind evidence.Kind, nanos uint64) evidence.Event {
	stamp := int64(nanos)
	uncertainty := r.uncertainty
	if nanos > 1<<62 || uncertainty < 0 || uncertainty > 1<<60 {
		stamp, uncertainty = -1, 0
	}
	return evidence.Event{ID: hex.EncodeToString(r.span.GetSpanId()) + "-" + id, Operation: r.operation, Kind: kind, Source: "otlp-" + r.service,
		At: evidence.Time{Clock: r.clock, Earliest: stamp - uncertainty, Latest: stamp + uncertainty}}
}

func (r spanRecord) windows() []evidence.Window {
	var windows []evidence.Window
	for _, item := range r.span.GetEvents() {
		if item.GetName() != "haltwitness.observation_complete" {
			continue
		}
		attr := attributes(item.GetAttributes())
		open := attr["observation.opening_ns"].GetIntValue()
		kind := evidence.Kind(attr["observation.kind"].GetStringValue())
		windows = append(windows, evidence.Window{Operation: r.operation, Kind: kind, Source: "otlp-" + r.service,
			Opening: r.event("opening", kind, uint64(open)).At, Closing: r.event("closing", kind, item.GetTimeUnixNano()).At,
			Continuous: attr["observation.continuous"].GetBoolValue(), Unfiltered: attr["observation.unfiltered"].GetBoolValue(), Closed: attr["observation.closed"].GetBoolValue()})
	}
	return windows
}

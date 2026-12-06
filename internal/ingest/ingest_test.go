package ingest

import (
	"strings"
	"testing"

	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	trace "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

const sampleOTLP = `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"inventory"}}]},"scopeSpans":[{"spans":[{"traceId":"aabbccddeeff00112233445566778899","spanId":"0102030405060708","name":"call","startTimeUnixNano":"10","endTimeUnixNano":"28","attributes":[{"key":"haltwitness.clock","value":{"stringValue":"sim"}}],"events":[{"name":"informational","timeUnixNano":"11"},{"name":"haltwitness.started","timeUnixNano":"11"},{"name":"haltwitness.cancel_initiated","timeUnixNano":"12"},{"name":"haltwitness.stopped","timeUnixNano":"18"},{"name":"haltwitness.observation_complete","timeUnixNano":"28","attributes":[{"key":"observation.kind","value":{"stringValue":"retry_started"}},{"key":"observation.opening_ns","value":{"intValue":"7"}}]}]}]}]}]}`

// TestReadAndStrict checks input bounds and strict decoding of JSON and YAML configuration.
func TestReadAndStrict(t *testing.T) {
	if _, err := Read(strings.NewReader("abcd"), 3); err == nil {
		t.Fatal("size accepted")
	}
	if data, err := Read(strings.NewReader("abc"), 3); err != nil || string(data) != "abc" {
		t.Fatal(string(data), err)
	}
	cases := []struct {
		data  string
		valid bool
	}{
		{`{"value":"ok"}`, true}, {"value: ok\n", true}, {`{"value":"a","value":"b"}`, false},
		{"value: a\nvalue: b", false}, {"value: &anchor a\nother: *anchor", false},
		{"---\nvalue: a\n---\nvalue: b", false}, {`{"unexpected":"x"}`, false},
		{"value: !!str true", false}, {"value: [bad", false}, {"false", false}, {"[1,2]", false},
	}
	for _, tc := range cases {
		var d struct {
			Value string `json:"value"`
		}
		err := Strict([]byte(tc.data), &d)
		if (err == nil) != tc.valid {
			t.Fatalf("%q: %v", tc.data, err)
		}
	}
}

// TestJSONLimits checks rejection of malformed JSON, trailing data, and excessive nesting.
func TestJSONLimits(t *testing.T) {
	for _, doc := range []string{"{", "{1:2}", "1 2", "[1,", strings.Repeat("[", 50) + strings.Repeat("]", 50)} {
		if ValidateJSON([]byte(doc)) == nil {
			t.Fatalf("accepted %q", doc)
		}
	}
}

// TestOTLP checks that explicit OTLP events supply lifecycle and completeness evidence.
func TestOTLP(t *testing.T) {
	a, err := Load([]byte(sampleOTLP))
	if err != nil || len(a.Attempts) != 1 {
		t.Fatal(a, err)
	}
	got := a.Attempts[0]
	if got.Operations[0].Service != "inventory" || len(got.Events) != 5 || len(got.Windows) != 1 || got.Events[0].Kind != evidence.SpanStarted {
		t.Fatal(got)
	}
	p := evidence.DefaultPolicy()
	p.ProhibitRetries = false
	report, err := evidence.Analyze(a, p)
	if err != nil || report.ExitCode() != 0 {
		t.Fatal(report, err)
	}
}

// TestBinaryOTLP checks that a Protobuf span without explicit correlation attributes loads as one attempt.
func TestBinaryOTLP(t *testing.T) {
	msg := &collector.ExportTraceServiceRequest{ResourceSpans: []*trace.ResourceSpans{
		{ScopeSpans: []*trace.ScopeSpans{{Spans: []*trace.Span{
			{TraceId: []byte("0123456789abcdef"), SpanId: []byte("01234567"), StartTimeUnixNano: 1, EndTimeUnixNano: 2},
		}}}},
	}}
	data, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(data)
	if err != nil || len(b.Attempts) != 1 {
		t.Fatal(b, err)
	}
}

// TestRejectedEvidence checks that malformed inputs fail before policy evaluation.
func TestRejectedEvidence(t *testing.T) {
	bad := []string{"", "\x00\xff", `{"resourceSpans":null}`, `{"resourceSpans":"wrong"}`, `{"resourceSpans":[], "resourceSpans":[]}`, `{"version":2,"attempts":[]}`, `{"version":2,"secret":""}`, `{"value":`}
	for _, input := range bad {
		if _, err := Load([]byte(input)); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

// TestNormalizedInput checks that versioned normalized evidence loads directly.
func TestNormalizedInput(t *testing.T) {
	b, err := Load([]byte(`{"version":1,"definition":"test","attempts":[{"id":"one","operations":[{"id":"a","service":"test"}],"events":[]}]}`))
	if err != nil || b.Version != 1 {
		t.Fatal(b, err)
	}
}

// TestOTLPDuplicateAndParentIdentity checks that repeated spans and trace-local parent identities normalize consistently.
func TestOTLPDuplicateAndParentIdentity(t *testing.T) {
	msg, err := decodeOTLP([]byte(sampleOTLP))
	if err != nil {
		t.Fatal(err)
	}
	scope := msg.ResourceSpans[0].ScopeSpans[0]
	parent := scope.Spans[0]
	child := proto.Clone(parent).(*trace.Span)
	child.Events = nil
	child.SpanId = []byte("child-id")
	child.ParentSpanId = parent.SpanId
	scope.Spans = append(scope.Spans, child, proto.Clone(parent).(*trace.Span))
	b := normalize(msg)
	if err := b.Validate(); err != nil || b.Attempts[0].Operations[1].Parent != b.Attempts[0].Operations[0].ID || len(b.Attempts[0].Operations) != 2 {
		t.Fatal(b, err)
	}
}

// TestServiceScopedOTLPMapping checks that an event alias only applies to its configured service.
func TestServiceScopedOTLPMapping(t *testing.T) {
	payload := strings.Replace(sampleOTLP, "haltwitness.stopped", "worker.finished", 1)
	m := EventMappings{"inventory": {"worker.finished": evidence.Stopped}}
	b, err := m.Load([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range b.Attempts[0].Events {
		if event.Kind == evidence.Stopped {
			found = event.Source == "otlp-inventory"
		}
	}
	if !found {
		t.Fatal(b)
	}
	b, err = (EventMappings{"other": {"worker.finished": evidence.Stopped}}).OTLP([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range b.Attempts[0].Events {
		if event.Kind == evidence.Stopped {
			t.Fatal("unobserved stop", event)
		}
	}
}

// TestMappingRejectsStructuralAndCompletenessAliases checks that aliases cannot forge structural observations or completeness claims.
func TestMappingRejectsStructuralAndCompletenessAliases(t *testing.T) {
	for _, m := range []EventMappings{
		{"bad service": {"finish": evidence.Stopped}},
		{"inventory": nil},
		{"inventory": {"haltwitness.started": evidence.Stopped}},
		{"inventory": {" worker.finished": evidence.Stopped}},
		{"inventory": {"finished": "observation_complete"}},
		{"inventory": {"finished": evidence.ObservationGap}},
	} {
		if _, err := m.OTLP([]byte(sampleOTLP)); err == nil {
			t.Fatal("accepted unsafe mapping", m)
		}
	}
}

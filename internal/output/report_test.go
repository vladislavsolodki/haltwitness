package output

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

func sampleReport() evidence.Report {
	return evidence.Report{Version: 1, Definition: "fixture", Attempts: 4, Policy: evidence.DefaultPolicy().Description(), Findings: []evidence.Finding{
		{Attempt: "a", Classification: evidence.Verified, Requirement: "stopped", Uncertainty: &evidence.Bounds{Lower: 2, Upper: 3}},
		{Attempt: "b", Classification: evidence.Confirmed, Requirement: "retry", Observed: "<script>alert(1)</script>", Uncertainty: &evidence.Bounds{Lower: 1, Upper: 5}, Count: 2, RightCensored: true},
		{Attempt: "b", Classification: evidence.Verified, Requirement: "stopped", Uncertainty: &evidence.Bounds{Lower: 0, Upper: 10}},
		{Attempt: "c", Classification: evidence.Inconclusive, Requirement: "release/lease", Missing: []string{"release observation"}},
		{Attempt: "c", Classification: evidence.Suspected, Requirement: "stopped"},
		{Attempt: "d", Scope: evidence.Detached},
	}}
}

func TestFormats(t *testing.T) {
	markers := map[string]string{
		"text":     "HaltWitness",
		"markdown": "# HaltWitness",
		"json":     "\"schemaVersion\"",
		"html":     "&lt;script&gt;",
		"junit":    "failures=\"1\"",
	}
	markers["json"] = "\"version\": 1"
	for kind, expected := range markers {
		var b bytes.Buffer
		if err := Write(&b, kind, sampleReport()); err != nil || !strings.Contains(b.String(), expected) {
			t.Fatal(kind, err, b.String())
		}
		if kind == "html" && strings.Contains(b.String(), "<script>") {
			t.Fatal("unescaped HTML")
		}
	}
	var b bytes.Buffer
	if err := Write(&b, "junit", evidence.Report{Version: 1}); err != nil || !strings.Contains(b.String(), "verification scope") {
		t.Fatal(err, b.String())
	}
	if Write(&b, "bogus", sampleReport()) == nil {
		t.Fatal("unknown format")
	}
}

func TestCompare(t *testing.T) {
	base := sampleReport()
	candidate := sampleReport()
	candidate.Findings = candidate.Findings[:2]
	comparison, err := Compare(base, candidate)
	if err != nil || comparison.Baseline.LateRetries != 2 || comparison.Baseline.Verified != 1 || comparison.Baseline.Violations != 1 || comparison.Baseline.Inconclusive != 2 {
		t.Fatal(comparison, err)
	}
	for i, kind := range []string{"", "html", "bogus"} {
		var b bytes.Buffer
		err = WriteComparison(&b, kind, comparison)
		if (err != nil) != (i == 2) {
			t.Fatal(err, b.String())
		}
	}
	candidate.Definition = "other"
	if _, err := Compare(base, candidate); err == nil {
		t.Fatal("accepted conflicting definition")
	}
}

type stopWriter struct{}

func (stopWriter) Write([]byte) (int, error) { return 0, errors.New("output failure") }

func TestWriterErrors(t *testing.T) {
	for _, kind := range []string{"json", "junit", "html", "text"} {
		if Write(stopWriter{}, kind, sampleReport()) == nil {
			t.Fatal(kind)
		}
	}
}

func TestUnsafeTerminalCharacters(t *testing.T) {
	r := sampleReport()
	r.Findings[0].Observed = "\x1b[31m<script>\r"
	var b bytes.Buffer
	if err := Write(&b, "markdown", r); err != nil || strings.ContainsAny(b.String(), "\x1b\r") || strings.Contains(b.String(), "<script>") {
		t.Fatal(err, b.String())
	}
}

func TestCancellationBoundaryInOfflineReports(t *testing.T) {
	r := sampleReport()
	r.Findings[0].FromService, r.Findings[0].FromOperation = "gateway", "request"
	r.Findings[0].Service, r.Findings[0].Operation = "inventory", "lookup"
	r.Findings[0].Guidance = "Record a resource observation for the same checkout."
	for _, format := range []string{"text", "html"} {
		var out bytes.Buffer
		if err := Write(&out, format, r); err != nil || !strings.Contains(out.String(), "gateway") ||
			!strings.Contains(out.String(), "lookup") || !strings.Contains(out.String(), r.Findings[0].Guidance) {
			t.Fatal(format, err, out.String())
		}
	}
}

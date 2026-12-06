package output

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

const htmlReport = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>HaltWitness report</title>
<style>
:root{color-scheme:light dark;font:1rem/1.5 system-ui,sans-serif}
body{margin:0 auto;padding:2rem;max-width:72rem}
h1,h2{line-height:1.2} table{width:100%;border-collapse:collapse}
th,td{padding:.75rem;text-align:left;vertical-align:top;border-bottom:1px solid GrayText}
th{background:Canvas} td{overflow-wrap:anywhere} dt{font-weight:bold} dd{margin-inline:0}
code{font-size:.875em} summary{cursor:pointer} :focus-visible{outline:2px solid Highlight}
</style></head><body>
<h1>HaltWitness report</h1><p>{{.Definition}} · {{.Attempts}} attempts</p>
<h2>Findings</h2>
<table><thead><tr><th scope="col">Operation</th><th scope="col">Requirement</th><th scope="col">Outcome</th><th scope="col">Observation</th></tr></thead>
<tbody>{{range .Findings}}<tr><td>{{if .FromOperation}}{{.FromService}} / {{.FromOperation}} → {{end}}{{.Service}} / {{.Operation}}<br><code>{{.Attempt}}</code></td><td>{{.Expected}}</td>
<td>{{if .Classification}}{{.Classification}}{{else}}{{.Scope}}{{end}}</td>
<td>{{.Observed}}{{if .RightCensored}}. Active at observation cutoff{{end}}<details><summary>Evidence</summary><dl><dt>Finding</dt><dd><code>{{.ID}}</code></dd>
{{with .Uncertainty}}<dt>Timing bounds</dt><dd>{{.Lower}}–{{.Upper}} ns</dd>{{end}}
{{with .Evidence}}<dt>Evidence references</dt><dd>{{range .}}<code>{{.}}</code> {{end}}</dd>{{end}}
{{with .Missing}}<dt>Missing observations</dt><dd>{{range .}}{{.}} {{end}}</dd>{{end}}
{{with .Guidance}}<dt>Diagnostic guidance</dt><dd>{{.}}</dd>{{end}}</dl></details></td></tr>{{end}}</tbody></table>
<h2>Lifecycle evidence</h2>
{{range .Timeline}}<details><summary>Attempt {{.ID}}</summary><ul>{{range .Operations}}<li>{{.Service}} / {{.ID}}{{with .Parent}} · caller {{.}}{{end}}</li>{{end}}</ul>
<table><thead><tr><th scope="col">Operation</th><th scope="col">Event</th><th scope="col">Clock</th><th scope="col">Timestamp bounds</th></tr></thead>
<tbody>{{range .Events}}<tr><td>{{.Operation}}</td><td>{{.Kind}}</td><td>{{.At.Clock}}</td><td>{{.At.Earliest}}–{{.At.Latest}} ns</td></tr>{{end}}</tbody></table></details>{{end}}
</body></html>`

// Write renders a report in a supported CLI output format.
func Write(w io.Writer, format string, report evidence.Report) error {
	switch format {
	case "json":
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	case "html":
		t, err := template.New("report").Parse(htmlReport)
		if err != nil {
			return err
		}
		return t.Execute(w, report)
	case "junit":
		return writeJUnit(w, report)
	case "text", "markdown":
		return writeText(w, format, report)
	default:
		return fmt.Errorf("unknown report format")
	}
}

// writeText renders a report for the terminal or Markdown, sanitizing imported text.
func writeText(w io.Writer, format string, report evidence.Report) error {
	var text strings.Builder
	if format == "markdown" {
		text.WriteString("# ")
	}
	fmt.Fprintf(&text, "HaltWitness · %s · %d attempts\n", sanitize(report.Definition, format), report.Attempts)
	for _, f := range report.Findings {
		writeFinding(&text, format, f)
	}
	_, err := io.WriteString(w, text.String())
	return err
}

// writeFinding renders one finding together with evidence, timing, and recovery guidance when available.
func writeFinding(text *strings.Builder, format string, f evidence.Finding) {
	prefix := ""
	if format == "markdown" {
		prefix = "- "
	}
	kind := string(f.Classification)
	if kind == "" {
		kind = string(f.Scope)
	}
	boundary := f.Service + "/" + f.Operation
	if f.FromOperation != "" {
		boundary = f.FromService + "/" + f.FromOperation + " → " + boundary
	}
	fmt.Fprintf(text, "%s%s %s · %s · %s\n", prefix, kind, sanitize(boundary, format), sanitize(f.Requirement, format), sanitize(f.Observed, format))
	if f.RightCensored {
		text.WriteString("  Active at observation cutoff\n")
	}
	if f.Uncertainty != nil {
		fmt.Fprintf(text, "  Timing bounds: %d–%d ns\n", f.Uncertainty.Lower, f.Uncertainty.Upper)
	}
	if len(f.Missing) > 0 {
		fmt.Fprintf(text, "  Evidence needed: %s\n", sanitize(strings.Join(f.Missing, ", "), format))
	}
	if f.Guidance != "" {
		fmt.Fprintf(text, "  %s\n", sanitize(f.Guidance, format))
	}
}

// sanitize removes unsafe display characters before rendering externally supplied values.
func sanitize(value, format string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	if format == "markdown" {
		return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]", "!", "\\!").Replace(value)
	}
	return value
}

// suite models the JUnit test suite emitted for a report.
type suite struct {
	XMLName  xml.Name   `xml:"testsuite"`
	Name     string     `xml:"name,attr"`
	Tests    int        `xml:"tests,attr"`
	Failures int        `xml:"failures,attr"`
	Errors   int        `xml:"errors,attr"`
	Skipped  int        `xml:"skipped,attr"`
	Cases    []testcase `xml:"testcase"`
}

// testcase models a JUnit result for an evaluated requirement.
type testcase struct {
	Class   string   `xml:"classname,attr"`
	Name    string   `xml:"name,attr"`
	Failure *message `xml:"failure,omitempty"`
	Error   *message `xml:"error,omitempty"`
	Skipped *message `xml:"skipped,omitempty"`
}

// message contains the diagnostic detail of a JUnit result.
type message struct {
	Summary string `xml:"message,attr"`
}

// writeJUnit serializes report findings as JUnit XML.
func writeJUnit(w io.Writer, report evidence.Report) error {
	s := suite{Name: "HaltWitness", Tests: len(report.Findings)}
	for _, f := range report.Findings {
		addCase(&s, f)
	}
	if report.ExitCode() == 2 && s.Errors == 0 {
		s.Tests++
		s.Errors++
		s.Cases = append(s.Cases, testcase{Class: "HaltWitness", Name: "verification scope", Error: &message{Summary: "no verified required scope"}})
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	out := xml.NewEncoder(w)
	out.Indent("", "  ")
	return out.Encode(s)
}

// addCase maps a finding to a JUnit result while retaining its verification status.
func addCase(s *suite, f evidence.Finding) {
	c := testcase{Class: f.Service, Name: f.Attempt + "/" + f.Operation + "/" + f.Requirement}
	detail := &message{Summary: f.Observed}
	switch f.Classification {
	case evidence.Confirmed:
		s.Failures++
		c.Failure = detail
	case evidence.Inconclusive, evidence.Suspected:
		s.Errors++
		c.Error = detail
	case "":
		s.Skipped++
		c.Skipped = detail
	}
	s.Cases = append(s.Cases, c)
}

// Cohort summarizes the attempts and findings in one report.
type Cohort struct {
	Attempts     int `json:"attempts"`
	Verified     int `json:"verified"`
	Violations   int `json:"violations"`
	Inconclusive int `json:"inconclusive"`
	LateRetries  int `json:"lateRetries"`
}

// Change compares baseline and candidate timing bounds for a requirement.
type Change struct {
	Requirement      string           `json:"requirement"`
	BaselineSamples  int              `json:"baselineSamples"`
	CandidateSamples int              `json:"candidateSamples"`
	Baseline         *evidence.Bounds `json:"baselineEnvelope,omitempty"`
	Candidate        *evidence.Bounds `json:"candidateEnvelope,omitempty"`
}

// Comparison combines summary counts and timing envelopes for compatible reports.
type Comparison struct {
	Version    int      `json:"version"`
	Definition string   `json:"definition"`
	Baseline   Cohort   `json:"baseline"`
	Candidate  Cohort   `json:"candidate"`
	Timing     []Change `json:"timing"`
}

// Compare summarizes timing and outcome changes between reports for the same experiment and policy.
func Compare(baseline, candidate evidence.Report) (Comparison, error) {
	if baseline.Version != 1 || candidate.Version != 1 || baseline.Definition != candidate.Definition || baseline.Policy != candidate.Policy {
		return Comparison{}, fmt.Errorf("incompatible report definition, schema version, or policy")
	}
	c := Comparison{Version: 1, Definition: baseline.Definition, Baseline: cohort(baseline), Candidate: cohort(candidate)}
	for _, kind := range []string{"cancel_received", "stopped", "release/", "retry"} {
		before, bcount := envelope(baseline.Findings, kind)
		after, acount := envelope(candidate.Findings, kind)
		c.Timing = append(c.Timing, Change{Requirement: kind, BaselineSamples: bcount, CandidateSamples: acount, Baseline: before, Candidate: after})
	}
	return c, nil
}

// cohort counts findings and affected attempts for each verification outcome.
func cohort(report evidence.Report) Cohort {
	c := Cohort{Attempts: report.Attempts}
	found := map[evidence.Classification]map[string]bool{}
	for _, class := range []evidence.Classification{evidence.Verified, evidence.Confirmed, evidence.Inconclusive, evidence.Suspected} {
		found[class] = map[string]bool{}
	}
	for _, result := range report.Findings {
		if attempts, ok := found[result.Classification]; ok {
			attempts[result.Attempt] = true
		}
		if result.Classification == evidence.Confirmed && result.Requirement == "retry" {
			c.LateRetries += max(1, result.Count)
		}
	}
	c.Violations = len(found[evidence.Confirmed])
	for id := range found[evidence.Verified] {
		if !found[evidence.Confirmed][id] && !found[evidence.Inconclusive][id] && !found[evidence.Suspected][id] {
			c.Verified++
		}
	}
	c.Inconclusive = max(0, c.Attempts-c.Verified-c.Violations)
	return c
}

// envelope returns the combined timing bounds and sample count for matching findings.
func envelope(findings []evidence.Finding, prefix string) (*evidence.Bounds, int) {
	var bounds []evidence.Bounds
	for _, f := range findings {
		if f.Uncertainty != nil && strings.HasPrefix(f.Requirement, prefix) {
			bounds = append(bounds, *f.Uncertainty)
		}
	}
	if len(bounds) == 0 {
		return nil, 0
	}
	lower := slices.MinFunc(bounds, func(a, b evidence.Bounds) int { return compare(a.Lower, b.Lower) })
	upper := slices.MaxFunc(bounds, func(a, b evidence.Bounds) int { return compare(a.Upper, b.Upper) })
	return &evidence.Bounds{Lower: lower.Lower, Upper: upper.Upper}, len(bounds)
}

// compare orders integer timing values without subtracting them.
func compare(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// WriteComparison renders a comparison in the JSON or HTML format.
func WriteComparison(w io.Writer, format string, c Comparison) error {
	switch format {
	case "", "json":
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(c)
	case "html":
		t, err := template.New("comparison").Parse(comparisonHTML)
		if err != nil {
			return err
		}
		return t.Execute(w, c)
	default:
		return fmt.Errorf("unknown comparison format")
	}
}

const comparisonHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>HaltWitness comparison</title>
<style>body{font:1rem/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:1rem}th,td{text-align:left;padding:.5rem}th{border-bottom:1px solid}table{border-collapse:collapse}</style></head>
<body><h1>HaltWitness comparison</h1><p>{{.Definition}}</p>
<table><thead><tr><th scope="col">Cohort</th><th scope="col">Attempts</th><th scope="col">Verified</th><th scope="col">Violations</th><th scope="col">Inconclusive</th><th scope="col">Late retries</th></tr></thead>
<tbody><tr><th scope="row">Baseline</th><td>{{.Baseline.Attempts}}</td><td>{{.Baseline.Verified}}</td><td>{{.Baseline.Violations}}</td><td>{{.Baseline.Inconclusive}}</td><td>{{.Baseline.LateRetries}}</td></tr>
<tr><th scope="row">Candidate</th><td>{{.Candidate.Attempts}}</td><td>{{.Candidate.Verified}}</td><td>{{.Candidate.Violations}}</td><td>{{.Candidate.Inconclusive}}</td><td>{{.Candidate.LateRetries}}</td></tr></tbody></table>
<h2>Timing bounds</h2><table><thead><tr><th scope="col">Requirement</th><th scope="col">Baseline</th><th scope="col">Candidate</th></tr></thead><tbody>
{{range .Timing}}<tr><th scope="row">{{.Requirement}}</th><td>{{.BaselineSamples}} samples{{with .Baseline}}, {{.Lower}}–{{.Upper}} ns{{end}}</td><td>{{.CandidateSamples}} samples{{with .Candidate}}, {{.Lower}}–{{.Upper}} ns{{end}}</td></tr>{{end}}
</tbody></table></body></html>`

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vladislavsolodki/haltwitness/internal/audit"
)

const normalized = `{
  "version":1,"definition":"fixture","attempts":[{"id":"attempt","operations":[{"id":"op","service":"test"}],"events":[
  {"id":"start","operation":"op","kind":"started","at":{"clock":"t","earliestNs":1,"latestNs":1},"source":"s"},
  {"id":"cancel","operation":"op","kind":"cancel_initiated","at":{"clock":"t","earliestNs":2,"latestNs":2},"source":"s"},
  {"id":"stop","operation":"op","kind":"stopped","at":{"clock":"t","earliestNs":3,"latestNs":3},"source":"s"}]}]}`

// execute runs the CLI in process and captures its status, report, and diagnostics.
func execute(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	c := cli{stdin: strings.NewReader(input), stdout: &out, stderr: &diagnostics}
	code := c.run(context.Background(), args)
	return code, out.String(), diagnostics.String()
}

// put writes a fixture into a private temporary directory and returns its path.
func put(t *testing.T, file, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), file)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAnalysisReportsAndComparison checks verified offline analysis, HTML rendering, comparison, and CLI exit codes.
func TestAnalysisReportsAndComparison(t *testing.T) {
	policy := put(t, "policy.yml", "prohibitRetries: false\ntrustedSources: [application]\n")
	code, body, err := execute(t, normalized, "analyze", "-", "--format", "json", "--policy", policy)
	if code != 0 || !json.Valid([]byte(body)) {
		t.Fatal(code, body, err)
	}
	report := put(t, "report.json", body)
	code, html, err := execute(t, "", "report", report, "--format", "html")
	if code != 0 || !strings.Contains(html, "Lifecycle evidence") {
		t.Fatal(code, err)
	}
	code, body, err = execute(t, "", "compare", report, report)
	if code != 0 || !json.Valid([]byte(body)) {
		t.Fatal(code, body, err)
	}
	code, _, _ = execute(t, normalized, "analyze", "-")
	if code != 2 {
		t.Fatal(code)
	}
	code, _, _ = execute(t, normalized, "analyze", "-", "--format", "html", "--format", "json")
	if code != 3 {
		t.Fatal(code)
	}
}

// TestInitAndValidation checks that generated intent validates and execution still needs matching authorization.
func TestInitAndValidation(t *testing.T) {
	t.Chdir(t.TempDir())
	code, _, diagnostics := execute(t, "", "init")
	if code != 0 {
		t.Fatal(diagnostics)
	}
	code, _, diagnostics = execute(t, "", "validate", "haltwitness.yml")
	if code != 0 {
		t.Fatal(diagnostics)
	}
	code, _, _ = execute(t, "", "init")
	if code != 3 {
		t.Fatal("overwrote configuration")
	}
	code, _, _ = execute(t, "", "audit", "haltwitness.yml")
	if code != 3 {
		t.Fatal("accepted unauthorised audit")
	}
	code, _, _ = execute(t, "", "audit", "haltwitness.yml", "--authorization", put(t, "invalid.yml", "version: 999"))
	if code != 3 {
		t.Fatal("accepted invalid authority")
	}
}

// TestInitRollsBack checks that a failure writing authorization leaves no partial intent file.
func TestInitRollsBack(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("haltwitness-trusted.yml", 0700); err != nil {
		t.Fatal(err)
	}
	code, _, _ := execute(t, "", "init")
	if code != 3 {
		t.Fatal(code)
	}
	if _, err := os.Stat("haltwitness.yml"); !os.IsNotExist(err) {
		t.Fatal("partial output", err)
	}
}

// TestUsageErrors checks help, version, and diagnostics for malformed commands and incompatible reports.
func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"nonesuch"}, {"version", "ignore"}, {"init", "ignore"}, {"compare", "only"}, {"report"}, {"report", "missing"}, {"analyze", "missing"}, {"validate"}, {"validate", "missing"}, {"audit", "missing", "--authorization", "missing"}, {"analyze", "-", "--format"}, {"analyze", "-", "--policy", "missing"}} {
		if code, _, diag := execute(t, "", args...); code != 3 || diag == "" {
			t.Fatal(args, code, diag)
		}
	}
	for _, args := range [][]string{{}, {"help"}, {"version"}} {
		if code, out, _ := execute(t, "", args...); code != 0 || !strings.Contains(strings.ToLower(out), "haltwitness") {
			t.Fatal(args, code, out)
		}
	}
	path := put(t, "old.json", `{"version":2}`)
	if code, _, _ := execute(t, "", "report", path); code != 3 {
		t.Fatal(code)
	}
	if code, _, _ := execute(t, "", "compare", path, path); code != 3 {
		t.Fatal(code)
	}
}

// TestOutputProtection checks that creating evidence cannot overwrite the target of an existing symlink.
func TestOutputProtection(t *testing.T) {
	path := put(t, "real", "safe")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Skip(err)
	}
	if writeNew(link, []byte("overwrite")) == nil {
		t.Fatal("overwrote a symlink")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "safe" {
		t.Fatal(string(data), err)
	}
}

// TestAuditWritesReplayableEvidence checks that a live audit writes reusable evidence and refuses to replace it.
func TestAuditWritesReplayableEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	auditDoc := put(t, "audit.json", fmt.Sprintf(`{"version":1,"target":{"url":%q,"operation":"GET"},"experiment":{"mode":"cancel","trigger":"duration","after":"20ms","observe":"30ms","repetitions":1}}`, server.URL))
	auth := put(t, "trust.json", fmt.Sprintf(`{"version":1,"url":%q,"operations":["GET"],"allowedIPs":["127.0.0.1/32"],"allowInsecureLoopback":true,"maxRepetitions":1,"maxObservation":"1s","maxRequestBytes":0}`, server.URL))
	path := filepath.Join(t.TempDir(), "evidence.json")
	code, result, diagnostics := execute(t, "", "audit", auditDoc, "--authorization", auth, "--evidence", path, "--format", "json")
	if code != 2 || !json.Valid([]byte(result)) {
		t.Fatal(code, result, diagnostics)
	}
	code, _, _ = execute(t, "", "analyze", path)
	if code != 2 {
		t.Fatal(code)
	}
	code, _, _ = execute(t, "", "audit", auditDoc, "--authorization", auth, "--evidence", path)
	if code != 3 {
		t.Fatal("overwrote evidence")
	}
}

// TestInvalidInputs checks that malformed evidence and unreadable inputs yield CLI errors.
func TestInvalidInputs(t *testing.T) {
	cases := [][]string{
		{"analyze", "-"},
		{"analyze", t.TempDir()},
		{"validate", put(t, "invalid.yml", "version: 2")},
		{"compare", put(t, "candidate.json", `{"version":1}`), "missing"},
	}
	for _, args := range cases {
		if code, _, diag := execute(t, "not evidence", args...); code != 3 || diag == "" {
			t.Fatal(args, code, diag)
		}
	}
}

// TestInitLoopbackInputs checks that initialization admits only explicit, safe loopback endpoints.
func TestInitLoopbackInputs(t *testing.T) {
	t.Chdir(t.TempDir())
	target := "http://127.0.0.1:38079/availability"
	receiver := "127.0.0.1:39009"
	code, _, detail := execute(t, "", "init", "--url", target, "--receiver", receiver)
	if code != 0 {
		t.Fatal(detail)
	}
	for _, name := range []string{"haltwitness.yml", "haltwitness-trusted.yml"} {
		doc, err := os.ReadFile(name)
		if err != nil || !bytes.Contains(doc, []byte(target)) {
			t.Fatal(string(doc), err)
		}
		if strings.Contains(name, "trusted") && !bytes.Contains(doc, []byte(receiver)) {
			t.Fatal(string(doc))
		}
	}
	if code, _, diagnostic := execute(t, "", "validate", "haltwitness.yml"); code != 0 {
		t.Fatal(diagnostic)
	}
	for _, unsafe := range []string{"http://example.test:38079/", "http://user@127.0.0.1:38079/", "http://127.0.0.1:0/", "http://127.0.0.1:38079/?x"} {
		if _, _, err := initDocuments([]string{"--url", unsafe}); err == nil {
			t.Fatal("unsafe template target accepted", unsafe)
		}
	}
	if _, _, err := initDocuments([]string{"--receiver", "0.0.0.0:38080"}); err == nil {
		t.Fatal("unsafe receiver accepted")
	}
}

// TestSharedAuditPolicyPreservesAuthorization checks that a shared policy cannot redefine trusted sources or combine with inline expectations.
func TestSharedAuditPolicyPreservesAuthorization(t *testing.T) {
	p := put(t, "policy.yml", "within: 50ms\notlpEvents:\n  inventory:\n    job.done: stopped\n")
	var c audit.Config
	command := cli{}
	if err := command.applyPolicy(p, &c); err != nil || c.Expectations.Within != "50ms" || c.OTLPEvents["inventory"]["job.done"] != "stopped" {
		t.Fatal(c, err)
	}
	if err := command.applyPolicy(p, &c); err == nil {
		t.Fatal("mixed inline and shared policy was accepted")
	}
	var blank audit.Config
	for _, input := range []string{"trustedSources: [inventory]", "otlpEvents: {inventory: {job: observation_complete}}"} {
		if err := command.applyPolicy(put(t, "unsafe.yml", input), &blank); err == nil {
			t.Fatal("invalid active policy was accepted")
		}
	}
}

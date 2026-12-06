package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"github.com/vladislavsolodki/haltwitness/internal/audit"
	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"github.com/vladislavsolodki/haltwitness/internal/ingest"
	"github.com/vladislavsolodki/haltwitness/internal/output"
)

var version = "1.0.0"
var revision = "unknown"

const help = `HaltWitness verifies cancellation and downstream work.

  haltwitness init [--url LOOPBACK_URL] [--receiver LOOPBACK_ADDRESS]
  haltwitness validate AUDIT.yml
  haltwitness analyze EVIDENCE [--policy POLICY.yml] [--format text|json|markdown|junit|html]
  haltwitness audit AUDIT.yml --authorization TRUSTED.yml [--policy POLICY.yml] [--format FORMAT] [--evidence PATH]
  haltwitness compare BASELINE.json CANDIDATE.json [--format json|html]
  haltwitness report RESULT.json --format FORMAT
  haltwitness version

Use - for standard input. Verification exits: 0 verified, 1 violation, 2 incomplete, 3 error.
`

const exampleURL = "http://127.0.0.1:18080/work"
const exampleReceiver = "127.0.0.1:14318"

const auditExample = `version: 1
target:
  url: %q
  operation: GET
experiment:
  mode: cancel
  trigger: started
  after: 2s
  observe: 1s
  repetitions: 1
expectations:
  terminationWithin: 200ms
  prohibitRetries: false
`

const authorizationExample = `version: 1
url: %q
operations: [GET]
allowedIPs: [%q]
allowInsecureLoopback: true
maxRepetitions: 1
maxObservation: 1s
maxRequestBytes: 0
receiver: %q
`

// cli binds the standard streams so commands can run independently of the process entry point.
type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// main ties CLI execution to interrupt handling and exits with the command's status.
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd := cli{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
	os.Exit(cmd.run(ctx, os.Args[1:]))
}

// run writes a user-facing diagnostic and maps command errors to the CLI error status.
func (c cli) run(ctx context.Context, args []string) int {
	code, err := c.dispatch(ctx, args)
	if err != nil {
		fmt.Fprintf(c.stderr, "haltwitness: %v\n", err)
		return 3
	}
	return code
}

// parsed keeps positional paths separate from named command options.
type parsed struct {
	paths   []string
	options map[string]string
}

// parse accepts only command-specific options with explicit values and rejects duplicates.
func parse(args []string, allowed ...string) (parsed, error) {
	out := parsed{options: map[string]string{}}
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if !strings.HasPrefix(arg, "--") {
			out.paths = append(out.paths, arg)
			continue
		}
		key := arg[2:]
		if !listed(allowed, key) || len(args) == 0 || strings.HasPrefix(args[0], "--") || out.options[key] != "" || args[0] == "" {
			return parsed{}, errors.New("invalid or duplicate command option")
		}
		out.options[key], args = args[0], args[1:]
	}
	return out, nil
}

// listed reports whether a command allows the named option.
func listed(keys []string, name string) bool {
	for _, key := range keys {
		if key == name {
			return true
		}
	}
	return false
}

// dispatch routes the subcommand and checks the argument shape of utility commands.
func (c cli) dispatch(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(c.stdout, help)
		return 0, err
	}
	command, rest := args[0], args[1:]
	switch command {
	case "init":
		return c.init(rest)
	case "validate":
		return c.validate(rest)
	case "analyze":
		return c.analyze(rest)
	case "audit":
		return c.audit(ctx, rest)
	case "compare":
		return c.compare(rest)
	case "report":
		return c.report(rest)
	case "version":
		if len(rest) != 0 {
			return 0, errors.New("version takes no arguments")
		}
		_, err := fmt.Fprintf(c.stdout, "haltwitness %s (%s)\n", version, revision)
		return 0, err
	default:
		return 0, errors.New("unknown command")
	}
}

// data reads bounded input from standard input or a regular file.
func (c cli) data(path string) ([]byte, error) {
	if path == "-" {
		return ingest.Read(c.stdin, ingest.DocumentLimit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("unable to open input")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	return ingest.Read(file, ingest.DocumentLimit)
}

// load loads a JSON or YAML document using strict field validation.
func (c cli) load(path string, target any) error {
	data, err := c.data(path)
	if err != nil {
		return err
	}
	return ingest.Strict(data, target)
}

// init creates matching intent and authorization files and rolls back a partial creation.
func (c cli) init(args []string) (int, error) {
	intent, authority, err := initDocuments(args)
	if err != nil {
		return 0, err
	}
	if err := writeNew("haltwitness.yml", intent); err != nil {
		return 0, err
	}
	if err := writeNew("haltwitness-trusted.yml", authority); err != nil {
		if cleanupErr := os.Remove("haltwitness.yml"); cleanupErr != nil {
			return 0, errors.Join(err, cleanupErr)
		}
		return 0, err
	}
	_, err = io.WriteString(c.stdout, "Created haltwitness.yml and haltwitness-trusted.yml\n")
	return 0, err
}

// initDocuments renders an authorized loopback HTTP example after validating both endpoints.
func initDocuments(args []string) ([]byte, []byte, error) {
	p, err := parse(args, "url", "receiver")
	if err != nil || len(p.paths) != 0 {
		return nil, nil, errors.New("init accepts --url and --receiver")
	}
	target, receiver := p.options["url"], p.options["receiver"]
	if target == "" {
		target = exampleURL
	}
	if receiver == "" {
		receiver = exampleReceiver
	}
	endpoint, err := url.Parse(target)
	if err != nil || endpoint.Scheme != "http" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, nil, errors.New("init requires a plain HTTP loopback URL without credentials, query, or fragment")
	}
	prefix, err := loopbackPrefix(endpoint.Host)
	if err != nil {
		return nil, nil, err
	}
	if _, err := loopbackPrefix(receiver); err != nil {
		return nil, nil, err
	}
	return fmt.Appendf(nil, auditExample, target), fmt.Appendf(nil, authorizationExample, target, prefix, receiver), nil
}

// loopbackPrefix requires a numeric loopback address and returns the narrow host prefix for authorization.
func loopbackPrefix(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || ipErr != nil || !ip.IsLoopback() || portErr != nil || number == 0 || ip.Zone() != "" {
		return "", errors.New("init requires numeric loopback addresses with explicit ports")
	}
	return netip.PrefixFrom(ip, ip.BitLen()).String(), nil
}

// writeNew creates a private output file without replacing an existing path and removes partial writes.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("unable to create a new output file")
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// validate validates an audit intent without running the experiment.
func (c cli) validate(args []string) (int, error) {
	if len(args) != 1 {
		return 0, errors.New("validate requires one audit document")
	}
	var config audit.Config
	if err := c.load(args[0], &config); err != nil {
		return 0, err
	}
	if err := config.Validate(); err != nil {
		return 0, err
	}
	_, err := io.WriteString(c.stdout, "Valid audit definition\n")
	return 0, err
}

// offlinePolicy holds verification expectations and source mappings supplied outside an audit configuration.
type offlinePolicy struct {
	audit.Expectations
	TrustedSources []string             `json:"trustedSources,omitempty"`
	OTLPEvents     ingest.EventMappings `json:"otlpEvents,omitempty"`
}

// analyze normalizes existing telemetry and evaluates it under the selected policy.
func (c cli) analyze(args []string) (int, error) {
	p, err := parse(args, "format", "policy")
	if err != nil || len(p.paths) != 1 {
		return 0, errors.New("analyze requires one evidence input")
	}
	config, err := c.readPolicy(p.options["policy"])
	if err != nil {
		return 0, err
	}
	data, err := c.data(p.paths[0])
	if err != nil {
		return 0, err
	}
	batch, err := config.OTLPEvents.Load(data)
	if err != nil {
		return 0, err
	}
	policy, err := config.Expectations.Policy()
	if err != nil {
		return 0, err
	}
	policy.TrustedSources = map[string]bool{}
	for _, source := range config.TrustedSources {
		policy.TrustedSources[source] = true
	}
	return c.render(batch, policy, p.options["format"])
}

// readPolicy loads a policy and validates its OTLP aliases before they can be used to decode events.
func (c cli) readPolicy(path string) (offlinePolicy, error) {
	var policy offlinePolicy
	if path == "" {
		return policy, nil
	}
	if err := c.load(path, &policy); err != nil {
		return policy, err
	}
	return policy, policy.OTLPEvents.Validate()
}

// applyPolicy applies an external audit policy while keeping source trust in the authorization document.
func (c cli) applyPolicy(path string, config *audit.Config) error {
	if path == "" {
		return nil
	}
	if config.Expectations != (audit.Expectations{}) || len(config.OTLPEvents) != 0 {
		return errors.New("shared audit policy requires omitting inline expectations and otlpEvents")
	}
	policy, err := c.readPolicy(path)
	if err != nil {
		return err
	}
	if len(policy.TrustedSources) != 0 {
		return errors.New("active audits declare trustedSources in authorization")
	}
	config.Expectations, config.OTLPEvents = policy.Expectations, policy.OTLPEvents
	return nil
}

// audit runs the authorized experiment and can persist normalized evidence for offline replay.
func (c cli) audit(ctx context.Context, args []string) (int, error) {
	p, err := parse(args, "format", "authorization", "evidence", "policy")
	if err != nil || len(p.paths) != 1 || p.options["authorization"] == "" {
		return 0, errors.New("audit requires one audit document and separate trusted authorization")
	}
	var config audit.Config
	if err := c.load(p.paths[0], &config); err != nil {
		return 0, err
	}
	var auth audit.Authorization
	if err := c.load(p.options["authorization"], &auth); err != nil {
		return 0, err
	}
	if err := c.applyPolicy(p.options["policy"], &config); err != nil {
		return 0, err
	}
	batch, policy, err := audit.Run(ctx, config, auth)
	if err != nil {
		return 0, err
	}
	if path := p.options["evidence"]; path != "" {
		data, err := json.MarshalIndent(batch, "", "  ")
		if err != nil {
			return 0, err
		}
		if err := writeNew(path, append(data, '\n')); err != nil {
			return 0, err
		}
	}
	return c.render(batch, policy, p.options["format"])
}

// render evaluates evidence, writes the requested report, and returns the evaluation status.
func (c cli) render(batch evidence.Batch, policy evidence.Policy, format string) (int, error) {
	report, err := evidence.Analyze(batch, policy)
	if err != nil {
		return 0, err
	}
	if format == "" {
		format = "text"
	}
	return report.ExitCode(), output.Write(c.stdout, format, report)
}

// report renders a saved JSON report without rerunning its audit.
func (c cli) report(args []string) (int, error) {
	p, err := parse(args, "format")
	if err != nil || len(p.paths) != 1 {
		return 0, errors.New("report requires one result document")
	}
	var report evidence.Report
	if err := c.load(p.paths[0], &report); err != nil {
		return 0, err
	}
	if report.Version != 1 {
		return 0, errors.New("unsupported report version")
	}
	format := p.options["format"]
	if format == "" {
		format = "text"
	}
	return 0, output.Write(c.stdout, format, report)
}

// compare renders a comparison of compatible reports and returns the candidate's verification status.
func (c cli) compare(args []string) (int, error) {
	p, err := parse(args, "format")
	if err != nil || len(p.paths) != 2 {
		return 0, errors.New("compare requires two result documents")
	}
	var baseline, candidate evidence.Report
	if err := c.load(p.paths[0], &baseline); err != nil {
		return 0, err
	}
	if err := c.load(p.paths[1], &candidate); err != nil {
		return 0, err
	}
	comparison, err := output.Compare(baseline, candidate)
	if err != nil {
		return 0, err
	}
	return candidate.ExitCode(), output.WriteComparison(c.stdout, p.options["format"], comparison)
}

package audit

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"github.com/vladislavsolodki/haltwitness/internal/ingest"
)

// Target identifies the authorized endpoint and operation and optionally carries a request body.
type Target struct {
	URL       string `json:"url"`
	Operation string `json:"operation"`
	Body      string `json:"body,omitempty"`
}

// Experiment sets cancellation mode, trigger, timing bounds, repetitions, and concurrency.
type Experiment struct {
	Mode        string `json:"mode"`
	Trigger     string `json:"trigger"`
	After       string `json:"after"`
	Observe     string `json:"observe"`
	Repetitions int    `json:"repetitions"`
	Concurrency int    `json:"concurrency,omitempty"`
}

// Expectations overrides policy defaults for lifecycle timing and retries.
type Expectations struct {
	Within            string `json:"within,omitempty"`
	TerminationWithin string `json:"terminationWithin,omitempty"`
	PropagationWithin string `json:"propagationWithin,omitempty"`
	ReleaseWithin     string `json:"releaseWithin,omitempty"`
	CleanupWithin     string `json:"cleanupWithin,omitempty"`
	ProhibitRetries   *bool  `json:"prohibitRetries,omitempty"`
}

// Config describes the requested experiment. Authorization independently limits what may run.
type Config struct {
	Version      int                  `json:"version"`
	Target       Target               `json:"target"`
	Experiment   Experiment           `json:"experiment"`
	Expectations Expectations         `json:"expectations,omitempty"`
	OTLPEvents   ingest.EventMappings `json:"otlpEvents,omitempty"`
}

// Database authorizes a PostgreSQL observer address and names the environment variable holding its DSN.
type Database struct {
	Address    string   `json:"address"`
	DSNEnv     string   `json:"dsnEnv"`
	AllowedIPs []string `json:"allowedIPs"`
}

// Authorization constrains an audit to trusted destinations, operations, and resource limits.
type Authorization struct {
	Version               int       `json:"version"`
	URL                   string    `json:"url"`
	Operations            []string  `json:"operations"`
	AllowedIPs            []string  `json:"allowedIPs"`
	AllowInsecureLoopback bool      `json:"allowInsecureLoopback,omitempty"`
	MaxRepetitions        int       `json:"maxRepetitions"`
	MaxObservation        string    `json:"maxObservation"`
	MaxRequestBytes       int       `json:"maxRequestBytes"`
	BearerEnv             string    `json:"bearerEnv,omitempty"`
	DescriptorFile        string    `json:"descriptorFile,omitempty"`
	DescriptorSHA256      string    `json:"descriptorSHA256,omitempty"`
	Receiver              string    `json:"receiver,omitempty"`
	TrustedSources        []string  `json:"trustedSources,omitempty"`
	Postgres              *Database `json:"postgres,omitempty"`
	MaxConcurrency        int       `json:"maxConcurrency,omitempty"`
}

// settings holds the parsed endpoint, bounded durations, and evidence policy used during execution.
type settings struct {
	endpoint *url.URL
	after    time.Duration
	observe  time.Duration
	policy   evidence.Policy
}

// Validate checks experiment settings without authorizing or executing the audit.
func (c Config) Validate() error {
	_, err := c.settings()
	return err
}

// settings validates the intent and derives the settings needed to run it.
func (c Config) settings() (settings, error) {
	if c.Version != 1 || c.Experiment.Repetitions < 1 || c.Experiment.Repetitions > 32 {
		return settings{}, fmt.Errorf("unsupported audit version or repetitions outside 1–32")
	}
	if c.Experiment.Concurrency < 0 || c.Experiment.Concurrency > 8 || c.Experiment.Concurrency > c.Experiment.Repetitions {
		return settings{}, fmt.Errorf("audit concurrency must be 1–8 and cannot exceed repetitions")
	}
	if err := c.OTLPEvents.Validate(); err != nil {
		return settings{}, err
	}
	endpoint, err := endpointURL(c.Target.URL)
	if err != nil {
		return settings{}, err
	}
	if err := validateOperation(endpoint, c.Target.Operation, c.Experiment); err != nil {
		return settings{}, err
	}
	after, err := duration(c.Experiment.After, 5*time.Second)
	if err != nil {
		return settings{}, err
	}
	observe, err := duration(c.Experiment.Observe, 30*time.Second)
	if err != nil {
		return settings{}, err
	}
	policy, err := c.Expectations.Policy()
	return settings{endpoint: endpoint, after: after, observe: observe, policy: policy}, err
}

// endpointURL accepts supported audit protocols and rejects URL components outside the target contract.
func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("invalid audit target URL")
	}
	if u.Port() == "" || u.RawQuery != "" {
		return nil, fmt.Errorf("target requires an explicit port and no query string")
	}
	switch u.Scheme {
	case "http", "https", "grpc", "grpcs":
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported target scheme")
	}
}

// validateOperation checks that the operation and experiment mode are valid for the target protocol.
func validateOperation(u *url.URL, operation string, e Experiment) error {
	if e.Trigger != "duration" && e.Trigger != "started" {
		return fmt.Errorf("unsupported cancellation trigger")
	}
	switch e.Mode {
	case "cancel", "deadline":
	case "disconnect":
		if u.Scheme != "http" || e.Trigger != "started" {
			return fmt.Errorf("disconnect requires plain HTTP and start-triggered cancellation")
		}
	default:
		return fmt.Errorf("unsupported audit cancellation mode")
	}
	if u.Scheme == "grpc" || u.Scheme == "grpcs" {
		if u.Path != "" || !strings.HasPrefix(operation, "/") || strings.Count(operation, "/") != 2 || !evidence.ValidID(operation[1:]) {
			return fmt.Errorf("gRPC requires a fully qualified unary method and an authority-only URL")
		}
		return nil
	}
	switch operation {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
		return nil
	default:
		return fmt.Errorf("unsupported HTTP operation")
	}
}

// duration parses a positive duration and enforces the supplied maximum.
func duration(value string, max time.Duration) (time.Duration, error) {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 || d > max {
		return 0, fmt.Errorf("duration must be positive and no longer than %s", max)
	}
	return d, nil
}

// Policy derives verification limits, preferring explicit event limits over the shared default.
func (e Expectations) Policy() (evidence.Policy, error) {
	policy := evidence.DefaultPolicy()
	if e.Within != "" {
		limit, err := duration(e.Within, 30*time.Second)
		if err != nil {
			return policy, err
		}
		policy.TerminationWithin, policy.PropagationWithin, policy.ReleaseWithin = limit, limit, limit
	}
	updates := []struct {
		input  string
		output *time.Duration
	}{
		{e.TerminationWithin, &policy.TerminationWithin}, {e.PropagationWithin, &policy.PropagationWithin},
		{e.ReleaseWithin, &policy.ReleaseWithin}, {e.CleanupWithin, &policy.CleanupWithin},
	}
	for _, update := range updates {
		if update.input != "" {
			value, err := duration(update.input, 30*time.Second)
			if err != nil {
				return policy, err
			}
			*update.output = value
		}
	}
	if e.ProhibitRetries != nil {
		policy.ProhibitRetries = *e.ProhibitRetries
	}
	return policy, nil
}

// authorize checks the complete intent against independently supplied execution limits.
func (a Authorization) authorize(c Config, s settings) error {
	if a.Version != 1 || a.URL != c.Target.URL || !allowedOperation(a.Operations, c.Target.Operation) {
		return fmt.Errorf("target or operation absent from trusted authorization")
	}
	if a.MaxConcurrency < 0 || a.MaxConcurrency > 8 || max(1, c.Experiment.Concurrency) > max(1, a.MaxConcurrency) {
		return fmt.Errorf("audit concurrency exceeds authorized limit")
	}
	if a.MaxRepetitions < c.Experiment.Repetitions || a.MaxRepetitions > 32 || a.MaxRequestBytes < len(c.Target.Body) || a.MaxRequestBytes > 1<<20 || a.MaxRequestBytes < 0 {
		return fmt.Errorf("audit exceeds authorized request size or repetition count")
	}
	maximum, err := duration(a.MaxObservation, 30*time.Second)
	if err != nil || s.observe > maximum {
		return fmt.Errorf("audit exceeds authorized observation duration")
	}
	if _, err := prefixes(a.AllowedIPs); err != nil {
		return err
	}
	if err := validateReceiver(a.Receiver); err != nil {
		return err
	}
	if a.Postgres != nil && (!evidence.ValidID(a.Postgres.DSNEnv) || !validHostPort(a.Postgres.Address)) {
		return fmt.Errorf("invalid authorized PostgreSQL address or environment reference")
	}
	return nil
}

// allowedOperation requires an exact operation match in the authorization list.
func allowedOperation(items []string, name string) bool {
	for _, item := range items {
		if item == name {
			return true
		}
	}
	return false
}

// prefixes parses and bounds the network prefixes allowed by the authorization.
func prefixes(values []string) ([]netip.Prefix, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, fmt.Errorf("expected 1–16 allowed network prefixes")
	}
	out := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil || p.Bits() == 0 {
			return nil, fmt.Errorf("invalid or unrestricted allowed network prefix")
		}
		out = append(out, p)
	}
	return out, nil
}

// validHostPort checks the address syntax required for an explicit network endpoint.
func validHostPort(address string) bool {
	host, port, err := net.SplitHostPort(address)
	return err == nil && host != "" && port != ""
}

// validateReceiver requires the configured telemetry receiver to bind to a numeric loopback address.
func validateReceiver(address string) error {
	if address == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || !ip.IsLoopback() {
		return fmt.Errorf("telemetry receiver requires a numeric loopback address and port")
	}
	return nil
}

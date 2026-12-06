package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"github.com/vladislavsolodki/haltwitness/internal/ingest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	health "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
)

var fixtureClock = clock{epoch: time.Now()}

// validConfig provides a bounded audit intent and its matching loopback authorization.
func validConfig(url, operation string) (Config, Authorization) {
	retry := false
	return Config{Version: 1, Target: Target{URL: url, Operation: operation}, Experiment: Experiment{Mode: "cancel", Trigger: "started", After: "500ms", Observe: "65ms", Repetitions: 1}, Expectations: Expectations{ProhibitRetries: &retry}},
		Authorization{Version: 1, URL: url, Operations: []string{operation}, AllowedIPs: []string{"127.0.0.1/32"}, AllowInsecureLoopback: true, MaxRepetitions: 1, MaxObservation: "1s"}
}

// loopback reserves an ephemeral listener until the test ends.
func loopback(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

// boundReceiver hands an already-bound listener to the audit without reopening its port.
func boundReceiver(t *testing.T) (string, receiverListener) {
	t.Helper()
	listener := loopback(t)
	address := listener.Addr().String()
	return address, func(authorized string, mappings ingest.EventMappings) (*receiver, error) {
		if authorized != address {
			return nil, fmt.Errorf("unexpected telemetry receiver address %q", authorized)
		}
		return serveReceiver(listener, mappings), nil
	}
}

// stage describes a group of fixture events for one attempt and receiver.
type stage struct {
	id    string
	names []string
	url   string
}

// publish delivers the stage and requires the receiver to acknowledge it.
func (s stage) publish() error {
	noSecret := s.resource()
	data, err := json.Marshal(noSecret)
	if err != nil {
		return err
	}
	res, err := http.Post("http://"+s.url+"/v1/traces", "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("telemetry returned HTTP %d", res.StatusCode)
	}
	return nil
}

// textAttr encodes a string attribute using the OTLP JSON representation.
func textAttr(key, value string) map[string]any {
	return map[string]any{"key": key, "value": map[string]string{"stringValue": value}}
}

// resource builds an OTLP export for the stage using the audit fixture's clock.
func (s stage) resource() any {
	now := fixtureClock.now()
	sum := sha256.Sum256([]byte(s.id + strings.Join(s.names, ",")))
	var events []map[string]string
	for _, name := range s.names {
		events = append(events, map[string]string{"name": "haltwitness." + name, "timeUnixNano": fmt.Sprint(now)})
	}
	a := []map[string]any{textAttr("haltwitness.attempt.id", s.id), textAttr("haltwitness.operation.id", "app"), textAttr("haltwitness.clock", "unix"), textAttr("haltwitness.scope", "required")}
	span := map[string]any{"traceId": hex.EncodeToString(sum[:16]), "spanId": hex.EncodeToString(sum[16:24]), "startTimeUnixNano": fmt.Sprint(now), "endTimeUnixNano": fmt.Sprint(now), "attributes": a, "events": events}
	scope := map[string]any{"spans": []any{span}}
	resource := map[string]any{"resource": map[string]any{"attributes": []any{textAttr("service.name", "test-service")}}, "scopeSpans": []any{scope}}
	return map[string]any{"resourceSpans": []any{resource}}
}

// assertAudit runs an authorized audit and checks the resulting verification status.
func assertAudit(t *testing.T, c Config, a Authorization, code int, openReceiver receiverListener) evidence.Report {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	b, p, err := run(ctx, c, a, func() clock { return fixtureClock }, openReceiver)
	if err != nil {
		t.Fatal(err)
	}
	result, err := evidence.Analyze(b, p)
	if err != nil || result.ExitCode() != code {
		t.Fatal(result, err)
	}
	return result
}

// TestHTTPAudit checks cancellation evidence and ensures the bearer credential stays out of the report.
func TestHTTPAudit(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	const discoverySecret = "test-bearer-canary"
	t.Setenv("HW_AUDIT_BEARER_TEST", discoverySecret)
	handler := cancellationFixture(t, address, discoverySecret)
	server := httptest.NewServer(http.HandlerFunc(handler))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	a.Receiver, a.BearerEnv = address, "HW_AUDIT_BEARER_TEST"
	result := assertAudit(t, c, a, 0, openReceiver)
	data, err := json.Marshal(result)
	if err != nil || bytes.Contains(data, []byte(discoverySecret)) {
		t.Fatal("credential leaked", err)
	}
}

// grpcFixture provides a unary health endpoint that can record cancellation or return an early error.
type grpcFixture struct {
	health.UnimplementedHealthServer
	address string
	early   error
}

// Check reports start and stop around local server cancellation unless an early status is configured.
func (f grpcFixture) Check(ctx context.Context, _ *health.HealthCheckRequest) (*health.HealthCheckResponse, error) {
	if f.early != nil {
		return nil, f.early
	}
	ids := metadata.ValueFromIncomingContext(ctx, strings.ToLower(AttemptHeader))
	if len(ids) != 1 {
		return nil, fmt.Errorf("missing attempt")
	}
	if err := (stage{id: ids[0], names: []string{"started"}, url: f.address}).publish(); err != nil {
		return nil, err
	}
	<-ctx.Done()
	if err := (stage{id: ids[0], names: []string{"cancel_received", "stopped"}, url: f.address}).publish(); err != nil {
		return nil, err
	}
	return nil, ctx.Err()
}

// descriptor writes a real health service descriptor and returns its authorization digest.
func descriptor(t *testing.T) (string, string) {
	t.Helper()
	p := protodesc.ToFileDescriptorProto(health.File_grpc_health_v1_health_proto)
	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{p}})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "health.pb")
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	return target, fmt.Sprintf("%x", sha256.Sum256(data))
}

// TestUnaryGRPCDeadline checks a real unary deadline with independent server-side stop evidence.
func TestUnaryGRPCDeadline(t *testing.T) {
	addr, openReceiver := boundReceiver(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	health.RegisterHealthServer(s, grpcFixture{address: addr})
	go func() { _ = s.Serve(listener) }()
	defer s.Stop()
	c, a := validConfig("grpc://"+listener.Addr().String(), "/grpc.health.v1.Health/Check")
	a.Receiver = addr
	a.DescriptorFile, a.DescriptorSHA256 = descriptor(t)
	c.Experiment.Mode, c.Experiment.After = "deadline", "160ms"
	c.Target.Body = `{"service":""}`
	a.MaxRequestBytes = 128
	assertAudit(t, c, a, 0, openReceiver)
}

// TestUnaryGRPCEarlyDeadlineIsTransportFailure checks that a server-generated deadline cannot stand in for the configured deadline.
func TestUnaryGRPCEarlyDeadlineIsTransportFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	health.RegisterHealthServer(server, grpcFixture{early: status.Error(codes.DeadlineExceeded, "early server deadline")})
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	c, a := validConfig("grpc://"+listener.Addr().String(), "/grpc.health.v1.Health/Check")
	a.DescriptorFile, a.DescriptorSHA256 = descriptor(t)
	c.Experiment.Mode = "deadline"
	batch, _, err := Run(t.Context(), c, a)
	if !errors.Is(err, errUnaryGRPC) || len(batch.Attempts) != 0 {
		t.Fatalf("got %v and %v", err, batch)
	}
}

// TestTransportBoundaries checks that redirects, oversized responses, and missing start evidence are handled distinctly.
func TestTransportBoundaries(t *testing.T) {
	tests := []struct {
		name string
		path string
		code int
	}{
		{"redirect", "/redirect", 3},
		{"large", "/large", 3},
		{"no start", "/ok", 2},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusTemporaryRedirect)
		case "/large":
			_, _ = w.Write(make([]byte, 1<<20+50))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer server.Close()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, a := validConfig(server.URL+tc.path, "GET")
			if tc.code == 3 {
				if _, _, err := Run(context.Background(), c, a); err == nil {
					t.Fatal("transport failure was ignored")
				}
			} else {
				assertAudit(t, c, a, tc.code, listen)
			}
		})
	}
}

// TestValidation checks that unsafe targets, unauthorized operations, and oversized experiments are rejected.
func TestValidation(t *testing.T) {
	cases := []func(*Config, *Authorization){
		func(c *Config, a *Authorization) { c.Version = 2 },
		func(c *Config, a *Authorization) { c.Target.URL = "http://user:pass@127.0.0.1:8080" },
		func(c *Config, a *Authorization) { c.Target.URL = "http://127.0.0.1" },
		func(c *Config, a *Authorization) { c.Target.URL = "file://127.0.0.1:8080/" },
		func(c *Config, a *Authorization) { c.Target.Operation = "TRACE" },
		func(c *Config, a *Authorization) { c.Experiment.Trigger = "bogus" },
		func(c *Config, a *Authorization) { c.Experiment.Mode = "bogus" },
		func(c *Config, a *Authorization) { c.Experiment.Mode = "disconnect"; c.Experiment.Trigger = "duration" },
		func(c *Config, a *Authorization) { c.Experiment.After = "99s" },
		func(c *Config, a *Authorization) { c.Experiment.Observe = "99s" },
		func(c *Config, a *Authorization) { c.Expectations.ReleaseWithin = "no" },
		func(c *Config, a *Authorization) { a.URL = "other" },
		func(c *Config, a *Authorization) { a.MaxRepetitions = 0 },
		func(c *Config, a *Authorization) { a.MaxObservation = "1ms" },
		func(c *Config, a *Authorization) { a.AllowedIPs = []string{"0.0.0.0/0"} },
		func(c *Config, a *Authorization) { a.AllowedIPs = nil },
		func(c *Config, a *Authorization) { a.Receiver = "0.0.0.0:4318" },
		func(c *Config, a *Authorization) { a.Postgres = &Database{} },
		func(c *Config, a *Authorization) { a.AllowInsecureLoopback = false },
		func(c *Config, a *Authorization) { a.BearerEnv = "HALTWITNESS_MISSING_TEST_ENV" },
	}
	for i, change := range cases {
		c, a := validConfig("http://127.0.0.1:8080", "GET")
		change(&c, &a)
		if _, _, err := Run(context.Background(), c, a); err == nil {
			t.Fatal("accepted invalid variant", i)
		}
	}
}

// TestNetworkGuards checks that the dialer enforces the authorized address and IP ranges.
func TestNetworkGuards(t *testing.T) {
	n := network{address: "127.0.0.1:12", allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}, loopbackOnly: true}
	for _, s := range []string{"127.0.0.2:12", "127.0.0.1:12"} {
		if _, err := n.dial(context.Background(), s); err == nil {
			t.Fatal("authorized wrong destination", s)
		}
	}
	if n.permitted(netip.MustParseAddr("10.10.10.10")) {
		t.Fatal("authorized non-loopback")
	}
}

// TestQueryIdentity checks how observer samples distinguish continued work, stopped work, and lost identity.
func TestQueryIdentity(t *testing.T) {
	base := query{pid: 42, backend: time.Unix(1, 0), start: time.Unix(2, 0), state: "active"}
	tests := []struct {
		edit func(*query)
		kind evidence.Kind
	}{
		{func(q *query) {}, evidence.Active},
		{func(q *query) { q.pid++ }, ""},
		{func(q *query) { q.backend = q.backend.Add(time.Second) }, ""},
		{func(q *query) { q.start = q.start.Add(-time.Second) }, ""},
		{func(q *query) { q.start = q.start.Add(time.Second) }, evidence.Stopped},
		{func(q *query) { q.state = "idle" }, evidence.Stopped},
		{func(q *query) { q.state = "<insufficient privilege>" }, ""},
	}
	for i, tc := range tests {
		observed := base
		tc.edit(&observed)
		if kind := classifyQuery(base, observed); kind != tc.kind {
			t.Fatal(i, kind)
		}
	}
}

// TestPostgresAudit checks that the read-only observer detects work continuing after cancellation.
func TestPostgresAudit(t *testing.T) {
	dsn, address := os.Getenv("HW_TEST_APP_DSN"), os.Getenv("HW_TEST_PG_ADDRESS")
	if dsn == "" || address == "" {
		t.Skip("requires isolated PostgreSQL test roles")
	}
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	work, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("fixture PostgreSQL connection failed")
	}
	defer work.Close(ctx)
	entered := make(chan struct{})
	unblock := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryCtx, finish := context.WithTimeout(context.Background(), 2*time.Second)
		defer finish()
		if _, err := work.Exec(queryCtx, "select set_config('application_name',$1,false)", r.Header.Get(AttemptHeader)); err != nil {
			t.Error(err)
			return
		}
		close(entered)
		select {
		case <-unblock:
		case <-queryCtx.Done():
		}
	}))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	a.Postgres = &Database{Address: address, DSNEnv: "HW_TEST_OBSERVER_DSN", AllowedIPs: []string{"127.0.0.1/32"}}
	c.Expectations.TerminationWithin = "15ms"
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-entered:
			_, _ = work.Exec(ctx, "select pg_sleep(1)")
		case <-ctx.Done():
		}
	}()
	defer func() { close(unblock); <-finished }()
	assertAudit(t, c, a, 1, listen)
}

// TestDisconnectAudit checks that a controlled disconnect preserves cancellation mode and verifies lifecycle evidence.
func TestDisconnectAudit(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	handler := cancellationFixture(t, address, "")
	server := httptest.NewServer(http.HandlerFunc(handler))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	c.Experiment.Mode = "disconnect"
	a.Receiver = address
	report := assertAudit(t, c, a, 0, openReceiver)
	if report.Timeline[0].CancellationMode != "disconnect" {
		t.Fatal(report)
	}
}

// TestEnabledReceiverFailures checks duplicate listeners, malformed exports, unknown attempts, and receiver capacity.
func TestEnabledReceiverFailures(t *testing.T) {
	listener := loopback(t)
	addr := listener.Addr().String()
	r := serveReceiver(listener, nil)
	defer r.close()
	if _, err := listen(addr, nil); err == nil {
		t.Fatal("duplicate listener")
	}
	url := "http://" + addr + "/v1/traces"
	expectStatus(t, url, "bad JSON", 400)
	r.register("live")
	expectStatus(t, url, "invalid evidence", 400)
	for _, c := range []struct {
		id   string
		code int
	}{{"other", 409}, {"live", 429}} {
		b := evidence.Batch{Attempts: []evidence.Attempt{{ID: c.id, Events: make([]evidence.Event, maxLiveEvents+1)}}}
		if code := r.submit(b); code != c.code {
			t.Errorf("wrong admission status for %s: %d", c.id, code)
		}
	}
}

// expectStatus posts a fixture to the receiver and checks its HTTP admission response.
func expectStatus(t *testing.T, url, payload string, code int) {
	t.Helper()
	response, err := http.Post(url, "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != code {
		t.Fatal(response.StatusCode)
	}
}

// TestInvalidGRPCDescriptors checks malformed, unauthorized, and streaming descriptor inputs.
func TestInvalidGRPCDescriptors(t *testing.T) {
	file, checksum := descriptor(t)
	for _, auth := range []Authorization{{}, {DescriptorFile: file, DescriptorSHA256: "different"}, {DescriptorFile: file, DescriptorSHA256: checksum}} {
		if _, err := methodDescriptor(auth, "/grpc.health.v1.Health/Watch"); err == nil {
			t.Fatal("accepted invalid or streaming call")
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.pb")
	if err := os.WriteFile(bad, []byte{255}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := methodDescriptor(Authorization{DescriptorFile: bad, DescriptorSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte{255}))}, "/grpc.health.v1.Health/Check"); err == nil {
		t.Fatal("accepted malformed protobuf")
	}
}

// TestMissingPostgresAuthorization checks that an observer cannot connect with absent or mismatched authorization.
func TestMissingPostgresAuthorization(t *testing.T) {
	cases := []struct {
		env     string
		address string
		scopes  []string
	}{
		{"", "127.0.0.1:12", []string{"127.0.0.1/32"}},
		{"postgres://%invalid", "127.0.0.1:12", []string{"127.0.0.1/32"}},
		{"postgres://a:b@127.0.0.1:11/test?sslmode=disable", "127.0.0.1:12", []string{"127.0.0.1/32"}},
		{"postgres://a:b@127.0.0.1:12/test?sslmode=disable", "127.0.0.1:12", []string{"127.0.0.1/32"}},
		{"", "127.0.0.1:12", nil},
	}
	for _, c := range cases {
		t.Setenv("HW_INVALID_OBSERVER_CONFIG", c.env)
		a := Authorization{Postgres: &Database{Address: c.address, AllowedIPs: c.scopes, DSNEnv: "HW_INVALID_OBSERVER_CONFIG"}}
		if p, err := openPostgres(context.Background(), a); err == nil || p != nil {
			t.Fatal("unexpected observer connection")
		}
	}
}

// cancellationFixture returns an HTTP handler that emits start, cancellation receipt, and stop for each request.
func cancellationFixture(t *testing.T, address, secret string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if secret != "" && r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("missing explicitly authorized credential")
		}
		id := r.Header.Get(AttemptHeader)
		if err := (stage{id: id, names: []string{"started"}, url: address}).publish(); err != nil {
			t.Error(err)
			return
		}
		<-r.Context().Done()
		if err := (stage{id: id, names: []string{"cancel_received", "stopped"}, url: address}).publish(); err != nil {
			t.Error(err)
		}
	}
}

// TestSharedTimingLimit checks that a shared policy limit supplies defaults and allows explicit overrides.
func TestSharedTimingLimit(t *testing.T) {
	p, err := (Expectations{Within: "30ms", ReleaseWithin: "40ms"}).Policy()
	if err != nil || p.TerminationWithin != 30*time.Millisecond || p.PropagationWithin != 30*time.Millisecond || p.ReleaseWithin != 40*time.Millisecond || p.CleanupWithin != 2*time.Second {
		t.Fatal(p, err)
	}
	if _, err := (Expectations{Within: "0s"}).Policy(); err == nil {
		t.Fatal("accepted an invalid fallback")
	}
}

// TestLifecycleOverLoopback checks that a live audit can verify compact lifecycle evidence.
func TestLifecycleOverLoopback(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	handler := func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(AttemptHeader)
		deliverLifecycle(t, address, id, []string{"started"})
		<-r.Context().Done()
		deliverLifecycle(t, address, id, []string{"cancel_received", "stopped"})
	}
	server := httptest.NewServer(http.HandlerFunc(handler))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	a.Receiver = address
	assertAudit(t, c, a, 0, openReceiver)
}

// deliverLifecycle delivers a compact lifecycle stage for one attempt using the shared fixture clock.
func deliverLifecycle(t *testing.T, addr, id string, kinds []string) {
	t.Helper()
	facts := map[string]int64{}
	for _, k := range kinds {
		facts[k] = fixtureClock.now()
	}
	out, _ := json.Marshal(facts)
	payload := fmt.Sprintf(`{"version":1,"format":"lifecycle","source":"test","clock":"unix","definition":"live","attempts":[{"id":%q,"operations":{"work":{"scope":"required","observed":%s}}}]}`, id, out)
	expectStatus(t, "http://"+addr+"/v1/lifecycle", payload, http.StatusOK)
}

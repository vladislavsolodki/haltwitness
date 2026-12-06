package audit

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"net"
	"strings"

	"google.golang.org/grpc"
	health "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

// TestOverlappingHTTPAudits checks cancellation isolation and concurrency limits for simultaneous HTTP attempts.
func TestOverlappingHTTPAudits(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	scenario := overlapScenario(t, address)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { scenario(r.Context(), r.Header.Get(AttemptHeader)) }))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	c.Experiment.Repetitions = 2
	c.Experiment.Concurrency = 2
	a.MaxRepetitions, a.MaxConcurrency, a.Receiver = 2, 2, address
	report := assertAudit(t, c, a, 0, openReceiver)
	checkOverlapReport(t, report)
	a.MaxConcurrency = 1
	if _, _, err := Run(context.Background(), c, a); err == nil {
		t.Fatal("exceeded authorized concurrency")
	}
	c.Experiment.Concurrency = 9
	if err := c.Validate(); err == nil {
		t.Fatal("exceeded maximum concurrency")
	}
}

// checkOverlapReport requires two distinct attempts with exactly one application start and stop each.
func checkOverlapReport(t *testing.T, report evidence.Report) {
	t.Helper()
	if len(report.Timeline) != 2 || report.Timeline[0].ID == report.Timeline[1].ID {
		t.Fatal(report.Timeline)
	}
	for _, attempt := range report.Timeline {
		var starts, stops int
		for _, event := range attempt.Events {
			if event.Operation != "app" {
				continue
			}
			switch event.Kind {
			case evidence.Started:
				starts++
			case evidence.Stopped:
				stops++
			}
		}
		if starts != 1 || stops != 1 {
			t.Fatal(attempt)
		}
	}
}

// overlapScenario orders two active handlers so the second can check its context after the first is canceled.
func overlapScenario(t *testing.T, address string) func(context.Context, string) {
	t.Helper()
	pairReady := make(chan struct{})
	firstCancelled := make(chan struct{})
	var arrived atomic.Int32
	return func(ctx context.Context, id string) {
		if arrived.Add(1) == 1 {
			if !waitSignal(t, pairReady) {
				return
			}
			defer close(firstCancelled)
		} else {
			close(pairReady)
			if !waitSignal(t, firstCancelled) {
				return
			}
			if ctx.Err() != nil {
				t.Error("cancellation crossed request boundary")
				return
			}
		}
		deliverStage(t, address, id, "started")
		<-ctx.Done()
		deliverStage(t, address, id, "cancel_received", "stopped")
	}
}

// waitSignal bounds a fixture synchronization wait and records a test failure on timeout.
func waitSignal(t *testing.T, signal <-chan struct{}) bool {
	t.Helper()
	select {
	case <-signal:
		return true
	case <-time.After(time.Second):
		t.Error("overlapping request did not reach synchronization point")
		return false
	}
}

// deliverStage sends a stage and records telemetry delivery errors against the test.
func deliverStage(t *testing.T, address, id string, kinds ...string) {
	t.Helper()
	if err := (stage{id: id, names: kinds, url: address}).publish(); err != nil {
		t.Error(err)
	}
}

// TestReceiverAdmissionCutoff checks that an attempt's cutoff prevents further admission without affecting a sibling.
func TestReceiverAdmissionCutoff(t *testing.T) {
	r := &receiver{boxes: map[string]*inbox{}}
	r.register("first")
	r.register("second")
	cutoff := time.Now()
	r.setCutoff("first", cutoff)
	if status := r.submit(evidence.Batch{Attempts: []evidence.Attempt{{ID: "first"}}}); status != http.StatusConflict {
		t.Fatal(status)
	}
	partial := evidence.Attempt{
		ID: "second", Operations: []evidence.Operation{{ID: "request"}, {ID: "postgres"}, {ID: "work"}},
		Events:  []evidence.Event{{ID: "spoof", Operation: "postgres", Kind: evidence.Stopped}, {ID: "proof", Operation: "work", Kind: evidence.Started}},
		Windows: []evidence.Window{{Operation: "request"}, {Operation: "work"}},
	}
	if status := r.submit(evidence.Batch{Attempts: []evidence.Attempt{partial}}); status != http.StatusOK {
		t.Fatal(status)
	}
	a := evidence.Attempt{ID: "first"}
	r.collect(&a, true, true)
	b := evidence.Attempt{ID: "second"}
	r.collect(&b, true, true)
	if len(a.Events) != 0 || len(b.Operations) != 1 || len(b.Events) != 1 || b.Events[0].ID != "proof" || len(b.Windows) != 1 {
		t.Fatal(a, b)
	}
	if code := r.submit(evidence.Batch{Attempts: []evidence.Attempt{partial}}); code != http.StatusConflict {
		t.Fatal(code)
	}
}

// TestAcknowledgedPartialTelemetryIsIncomplete checks that acknowledgement alone does not establish a downstream stop.
func TestAcknowledgedPartialTelemetryIsIncomplete(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		deliverStage(t, address, r.Header.Get(AttemptHeader), "started")
		<-r.Context().Done()
		deliverStage(t, address, r.Header.Get(AttemptHeader), "cancel_received")
	}))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	a.Receiver = address
	report := assertAudit(t, c, a, 2, openReceiver)
	for _, finding := range report.Findings {
		if finding.Requirement == "stopped" && finding.Classification == evidence.Inconclusive {
			return
		}
	}
	t.Fatal(report)
}

// realObserver loads the isolated PostgreSQL fixture authorization when integration credentials are available.
func realObserver(t *testing.T) Authorization {
	t.Helper()
	address := os.Getenv("HW_TEST_PG_ADDRESS")
	if address == "" || os.Getenv("HW_TEST_APP_DSN") == "" {
		t.Skip("requires isolated PostgreSQL test roles")
	}
	return Authorization{AllowInsecureLoopback: true, Postgres: &Database{
		Address: address, DSNEnv: "HW_TEST_OBSERVER_DSN", AllowedIPs: []string{"127.0.0.1/32"},
	}}
}

// TestUnobservedPostgresCannotPass requires positive query observation when an audit includes a PostgreSQL observer.
func TestUnobservedPostgresCannotPass(t *testing.T) {
	observer := realObserver(t)
	address, openReceiver := boundReceiver(t)
	server := httptest.NewServer(cancellationFixture(t, address, ""))
	defer server.Close()
	c, a := validConfig(server.URL, "GET")
	a.Receiver, a.Postgres = address, observer.Postgres
	report := assertAudit(t, c, a, 2, openReceiver)
	for _, f := range report.Findings {
		if f.Operation == postgresOperation && f.Requirement == "start" && f.Classification == evidence.Inconclusive {
			return
		}
	}
	t.Fatal(report)
}

// TestPostgresObserverFailureWithActiveQuery checks that losing an observer does not prove that already observed work stopped.
func TestPostgresObserverFailureWithActiveQuery(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	a := realObserver(t)
	first := connectObserver(t, ctx, a)
	control := connectObserver(t, ctx, a)
	w := startQuery(t, ctx, "lost-observer")
	defer w.close(t, ctx)
	attempt := evidence.Attempt{ID: "lost-observer"}
	epoch := clock{epoch: time.Now()}
	probeUntil(t, ctx, first, &attempt, func() bool { return first.started })
	first.close()
	first.probe(ctx, &attempt, epoch)
	if first.activeAtLastProbe || first.stopped || attempt.Events[len(attempt.Events)-1].Kind != evidence.ObservationGap {
		t.Fatal(attempt)
	}
	q, err := control.lookup(ctx, attempt.ID)
	if err != nil || q == nil || q.state != "active" {
		t.Fatal("active control was lost", err)
	}
}

// TestPostgresAmbiguousMarkerStaysInconclusive checks that a shared marker on multiple queries produces ambiguous evidence.
func TestPostgresAmbiguousMarkerStaysInconclusive(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	p := connectObserver(t, ctx, realObserver(t))
	const marker = "ambiguous-marker"
	first := startQuery(t, ctx, marker)
	defer first.close(t, ctx)
	second := startQuery(t, ctx, marker)
	defer second.close(t, ctx)
	for errorsCount := 0; ; errorsCount++ {
		_, err := p.lookup(ctx, marker)
		if err == errAmbiguousQuery {
			break
		}
		if errorsCount == 100 || ctx.Err() != nil {
			t.Fatal("could not observe both real queries", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	a := evidence.Attempt{ID: marker}
	epoch := clock{epoch: time.Now()}
	p.probe(ctx, &a, epoch)
	second.stop(t, ctx)
	p.probe(ctx, &a, epoch)
	if !p.ambiguous || p.started || len(a.Events) != 1 || a.Events[0].Kind != evidence.ObservationGap {
		t.Fatal(a)
	}
}

// connectObserver opens the authorized test observer and registers its cleanup.
func connectObserver(t *testing.T, ctx context.Context, a Authorization) *postgres {
	t.Helper()
	p, err := openPostgres(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	return p
}

// workingQuery holds the connection and synchronization state for a query running in the fixture.
type workingQuery struct {
	conn  *pgx.Conn
	done  chan error
	ended bool
}

// startQuery starts work on a connection bearing the supplied attempt marker.
func startQuery(t *testing.T, ctx context.Context, name string) *workingQuery {
	t.Helper()
	conn, err := pgx.Connect(ctx, os.Getenv("HW_TEST_APP_DSN"))
	if err != nil {
		t.Fatal("cannot open synthetic work connection")
	}
	if _, err := conn.Exec(ctx, "select set_config('application_name',$1,false)", name); err != nil {
		t.Fatal(err)
	}
	q := &workingQuery{conn: conn, done: make(chan error, 1)}
	go func() { _, err := conn.Exec(ctx, "select pg_sleep(2)"); q.done <- err }()
	return q
}

// stop sends PostgreSQL cancellation and waits for the fixture query call to return.
func (q *workingQuery) stop(t *testing.T, ctx context.Context) {
	t.Helper()
	if q.ended {
		return
	}
	if err := q.conn.PgConn().CancelRequest(ctx); err != nil {
		t.Error(err)
	}
	<-q.done
	q.ended = true
}

// close stops the fixture query and releases its connection.
func (q *workingQuery) close(t *testing.T, ctx context.Context) {
	t.Helper()
	q.stop(t, ctx)
	_ = q.conn.Close(ctx)
}

// probeUntil samples until the test condition is satisfied or reports a bounded failure.
func probeUntil(t *testing.T, ctx context.Context, p *postgres, a *evidence.Attempt, condition func() bool) {
	t.Helper()
	epoch := clock{epoch: time.Now()}
	for i := 0; i < 100 && ctx.Err() == nil; i++ {
		p.probe(ctx, a, epoch)
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("test query did not reach requested state: %v", a.Events)
}

// overlappingRPC wraps the shared concurrency scenario in a unary gRPC health service.
type overlappingRPC struct {
	health.UnimplementedHealthServer
	run func(context.Context, string)
}

// Check runs the overlap scenario for the attempt identified in RPC metadata.
func (f overlappingRPC) Check(ctx context.Context, _ *health.HealthCheckRequest) (*health.HealthCheckResponse, error) {
	ids := metadata.ValueFromIncomingContext(ctx, strings.ToLower(AttemptHeader))
	if len(ids) != 1 {
		return nil, fmt.Errorf("missing isolated attempt metadata")
	}
	f.run(ctx, ids[0])
	return nil, ctx.Err()
}

// TestOverlappingGRPCAudits checks that cancellation of one unary attempt leaves the sibling attempt active.
func TestOverlappingGRPCAudits(t *testing.T) {
	address, openReceiver := boundReceiver(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	health.RegisterHealthServer(server, overlappingRPC{run: overlapScenario(t, address)})
	go func() { _ = server.Serve(listener) }()
	defer server.Stop()
	c, a := validConfig("grpc://"+listener.Addr().String(), "/grpc.health.v1.Health/Check")
	c.Experiment.Repetitions, c.Experiment.Concurrency = 2, 2
	a.MaxRepetitions, a.MaxConcurrency, a.Receiver = 2, 2, address
	a.DescriptorFile, a.DescriptorSHA256 = descriptor(t)
	report := assertAudit(t, c, a, 0, openReceiver)
	checkOverlapReport(t, report)
}

// TestLateHTTPUploadRejectedWhileAnotherAttemptIsOpen checks that the receiver rejects a closed attempt even if another remains open.
func TestLateHTTPUploadRejectedWhileAnotherAttemptIsOpen(t *testing.T) {
	listener := loopback(t)
	address := listener.Addr().String()
	r := serveReceiver(listener, nil)
	defer r.close()
	r.register("closed")
	r.register("live")
	r.setCutoff("closed", time.Now())
	post := func(id string, status int) {
		t.Helper()
		payload := fmt.Sprintf(`{"version":1,"format":"lifecycle","source":"probe","clock":"steady","definition":"test","attempts":[{"id":%q,"operations":{"work":{"observed":{"stopped":1}}}}]}`, id)
		expectStatus(t, "http://"+address+"/v1/lifecycle", payload, status)
	}
	post("closed", http.StatusConflict)
	post("live", http.StatusOK)
	a := evidence.Attempt{ID: "closed"}
	b := evidence.Attempt{ID: "live"}
	r.collect(&a, true, false)
	r.collect(&b, true, false)
	if len(a.Events) != 0 || len(b.Events) != 1 {
		t.Fatal(a, b)
	}
}

// TestReusedPostgresConnectionStartsAnotherQueryIdentity checks that a later query on the same connection is distinct from the original work.
func TestReusedPostgresConnectionStartsAnotherQueryIdentity(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	a := realObserver(t)
	probe := connectObserver(t, ctx, a)
	q := startQuery(t, ctx, "first-checkout")
	defer q.close(t, ctx)
	old := evidence.Attempt{ID: "first-checkout"}
	probeUntil(t, ctx, probe, &old, func() bool { return probe.started })
	q.stop(t, ctx)
	probeUntil(t, ctx, probe, &old, func() bool { return probe.stopped })
	if _, err := q.conn.Exec(ctx, "select set_config('application_name',$1,false)", "second-checkout"); err != nil {
		t.Fatal(err)
	}
	q.done, q.ended = make(chan error, 1), false
	go func() { _, err := q.conn.Exec(ctx, "select pg_sleep(2)"); q.done <- err }()
	next := connectObserver(t, ctx, a)
	fresh := evidence.Attempt{ID: "second-checkout"}
	probeUntil(t, ctx, next, &fresh, func() bool { return next.started })
	if next.original.pid != probe.original.pid || !next.original.backend.Equal(probe.original.backend) ||
		!next.original.start.After(probe.original.start) {
		t.Fatal("expected a new query on the same backend")
	}
	if len(fresh.Events) != 2 || fresh.Events[1].Kind != evidence.Active {
		t.Fatal(fresh)
	}
}

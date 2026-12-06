package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

const auditClient = "audit-client"

var errAuditDeadline = errors.New("configured audit deadline expired")

// clock anchors monotonic elapsed time to a UNIX timestamp for comparison with telemetry.
type clock struct {
	epoch time.Time
}

// now projects monotonic elapsed time onto the shared Unix clock domain.
func (c clock) now() int64 {
	return c.epoch.UnixNano() + int64(time.Since(c.epoch))
}

// at records an exact timestamp on the audit clock.
func (c clock) at() evidence.Time {
	now := c.now()
	return evidence.Time{Clock: "unix", Earliest: now, Latest: now}
}

// Run executes an authorized audit and returns attempt evidence and its evaluation policy.
func Run(ctx context.Context, config Config, auth Authorization) (evidence.Batch, evidence.Policy, error) {
	return run(ctx, config, auth, func() clock { return clock{epoch: time.Now()} }, listen)
}

// run validates authorization before opening the receiver or executing any request.
func run(ctx context.Context, config Config, auth Authorization, newAttemptClock func() clock, openReceiver receiverListener) (evidence.Batch, evidence.Policy, error) {
	s, err := config.settings()
	if err != nil {
		return evidence.Batch{}, s.policy, err
	}
	if err := auth.authorize(config, s); err != nil {
		return evidence.Batch{}, s.policy, err
	}
	s.policy.TrustedSources = map[string]bool{}
	for _, source := range auth.TrustedSources {
		s.policy.TrustedSources[source] = true
	}
	r, err := openReceiver(auth.Receiver, config.OTLPEvents)
	if err != nil {
		return evidence.Batch{}, s.policy, fmt.Errorf("unable to start authorized telemetry receiver")
	}
	if r != nil {
		defer r.close()
	}
	definitionBytes, _ := json.Marshal(config)
	hash := sha256.Sum256(definitionBytes)
	batch := evidence.Batch{Version: 1, Definition: "audit-" + hex.EncodeToString(hash[:16])}
	for left := config.Experiment.Repetitions; left > 0; {
		count := min(left, max(1, config.Experiment.Concurrency))
		entries, err := runWave(ctx, config, auth, s, r, count, newAttemptClock)
		if err != nil {
			return batch, s.policy, err
		}
		batch.Attempts = append(batch.Attempts, entries...)
		left -= count
	}
	return batch, s.policy, nil
}

// runWave executes a bounded group of independent attempts and returns their results in launch order.
func runWave(ctx context.Context, c Config, a Authorization, s settings, r *receiver, count int, newAttemptClock func() clock) ([]evidence.Attempt, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workers sync.WaitGroup
	result := make([]evidence.Attempt, count)
	failures := make([]error, count)
	for i := range result {
		// Workers own their attempt and result slot. Read the slots only after all workers exit.
		workers.Go(func() {
			result[i], failures[i] = runAttempt(ctx, c, a, s, r, newAttemptClock)
			if failures[i] != nil {
				cancel()
			}
		})
	}
	workers.Wait()
	return result, errors.Join(failures...)
}

// runAttempt owns the transport, observer, and attempt identity for one request.
func runAttempt(ctx context.Context, c Config, a Authorization, s settings, r *receiver, newAttemptClock func() clock) (evidence.Attempt, error) {
	adapter, err := makeAdapter(c, a, s.endpoint)
	if err != nil {
		return evidence.Attempt{}, err
	}
	defer adapter.close()
	setupCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	p, err := openPostgres(setupCtx, a)
	stop()
	if err != nil {
		return evidence.Attempt{}, err
	}
	if p != nil {
		defer p.close()
	}
	id := "hw-" + rand.Text()
	attempt := evidence.Attempt{ID: id, CancellationMode: c.Experiment.Mode, Operations: []evidence.Operation{{ID: "request", Service: auditClient, Scope: evidence.Excluded}}}
	if p != nil {
		attempt.Operations = append(attempt.Operations, evidence.Operation{ID: postgresOperation, Parent: "request", Scope: evidence.Required, Service: postgresOperation, Propagation: "unsupported"})
	}
	r.register(id)
	defer r.forget(id)
	x := experiment{config: c.Experiment, settings: s, adapter: adapter, receiver: r, pg: p, clock: newAttemptClock()}
	err = x.execute(ctx, &attempt)
	return attempt, err
}

// experiment holds the settings and resources used for one audit attempt.
type experiment struct {
	config   Experiment
	settings settings
	adapter  adapter
	receiver *receiver
	pg       *postgres
	clock    clock
}

// execute coordinates request startup, the configured cancellation trigger, and evidence collection.
func (x experiment) execute(ctx context.Context, a *evidence.Attempt) error {
	total, finish := context.WithTimeout(ctx, x.settings.after+x.settings.observe+time.Second)
	defer finish()
	request, cancel := requestContext(total, x.config.Mode, x.settings.after)
	defer cancel()
	returned := make(chan error, 1)
	go func() { returned <- x.adapter.call(request, a.ID) }()
	tick := time.NewTicker(sampleInterval)
	defer tick.Stop()
	trigger, err := x.waitTrigger(total, request, a, tick, returned)
	if err != nil {
		cancel()
		return err
	}
	var expectedEnd error
	if trigger {
		appendEvent(a, "request", evidence.Initiated, auditClient, x.cancellationTime(request))
		x.interrupt(cancel)
		expectedEnd = request.Err()
	}
	return x.observe(total, a, tick, returned, expectedEnd)
}

// cancellationTime uses the configured deadline instant when available instead of the time the timer signal was handled.
func (x experiment) cancellationTime(ctx context.Context) evidence.Time {
	if deadline, ok := ctx.Deadline(); ok && x.config.Mode == "deadline" {
		ns := x.clock.epoch.UnixNano() + int64(deadline.Sub(x.clock.epoch))
		return evidence.Time{Clock: "unix", Earliest: ns, Latest: ns}
	}
	return x.clock.at()
}

// requestContext creates the per-request deadline or cancellation context.
func requestContext(ctx context.Context, mode string, after time.Duration) (context.Context, context.CancelFunc) {
	if mode == "deadline" {
		// A parent deadline must not become evidence that the configured experiment fired.
		return context.WithTimeoutCause(ctx, after, errAuditDeadline)
	}
	return context.WithCancel(ctx)
}

// poll drains received telemetry and samples the independent PostgreSQL observer.
func (x experiment) poll(ctx context.Context, a *evidence.Attempt) {
	x.receiver.collect(a, false, x.pg != nil)
	x.pg.probe(ctx, a, x.clock)
}

// waitTrigger waits for the configured trigger, earlier request completion, or context cancellation.
func (x experiment) waitTrigger(total, request context.Context, a *evidence.Attempt, tick *time.Ticker, returned chan error) (bool, error) {
	timer := time.NewTimer(x.settings.after)
	defer timer.Stop()
	for {
		select {
		case <-tick.C:
			x.poll(total, a)
			if ready(a) && x.config.Trigger == "started" && x.config.Mode != "deadline" {
				return true, nil
			}
		case <-request.Done():
			return auditDeadline(request)
		case <-timer.C:
			if x.config.Mode == "deadline" {
				<-request.Done()
				return auditDeadline(request)
			}
			return x.config.Trigger == "duration", nil
		case err := <-returned:
			returned <- err
			if err == context.DeadlineExceeded {
				return auditDeadline(request)
			}
			return false, err
		}
	}
}

// auditDeadline recognizes expiry of the configured audit timer and propagates other context errors.
func auditDeadline(request context.Context) (bool, error) {
	if context.Cause(request) == errAuditDeadline {
		return true, nil
	}
	return false, request.Err()
}

// ready checks for positive downstream start evidence before start-triggered cancellation.
func ready(attempt *evidence.Attempt) bool {
	for _, event := range attempt.Events {
		if event.Kind == evidence.Started && event.Operation != "request" {
			return true
		}
	}
	return false
}

// interrupt cancels the local request and closes its socket in disconnect mode.
func (x experiment) interrupt(cancel context.CancelFunc) {
	// Record local cancellation before closing the socket can surface a transport error.
	cancel()
	if x.config.Mode == "disconnect" {
		x.adapter.disconnect()
	}
}

// observe collects post-trigger evidence and propagates transport errors outside the expected cancellation outcome.
func (x experiment) observe(ctx context.Context, a *evidence.Attempt, tick *time.Ticker, returned chan error, expectedEnd error) error {
	cutoff := time.Now().Add(x.settings.observe)
	x.receiver.setCutoff(a.ID, cutoff)
	window := time.NewTimer(time.Until(cutoff))
	defer window.Stop()
	sampling, stop := context.WithDeadline(ctx, cutoff)
	defer stop()
	done := false
	for {
		select {
		case <-tick.C:
			x.poll(sampling, a)
		case err := <-returned:
			done, returned = true, nil
			if err != nil && err != expectedEnd {
				return err
			}
			appendEvent(a, "request", evidence.ClientDone, auditClient, x.clock.at())
		case <-window.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			x.receiver.collect(a, true, x.pg != nil)
			x.closeScope(a)
			return finishObservation(a, done, expectedEnd != nil)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// closeScope records the end of observation and marks query activity that was still visible at cutoff.
func (x experiment) closeScope(a *evidence.Attempt) {
	appendEvent(a, "request", evidence.ObservationEnded, auditClient, x.clock.at())
	if x.pg != nil && x.pg.activeAtLastProbe && !x.pg.stopped {
		appendEvent(a, postgresOperation, evidence.ObservationEnded, postgresOperation, x.pg.lastActive)
	}
}

// finishObservation rejects a request that failed to return after cancellation and retains evidence for a request without observed children.
func finishObservation(a *evidence.Attempt, done, trigger bool) error {
	if trigger && !done {
		return fmt.Errorf("audit client failed to return within observation window")
	}
	if len(a.Operations) == 1 {
		a.Operations[0].Scope = evidence.Required
	}
	return nil
}

// appendEvent adds a local observation with an attempt-local evidence identifier.
func appendEvent(a *evidence.Attempt, operation string, kind evidence.Kind, source string, timestamp evidence.Time) {
	a.Events = append(a.Events, evidence.Event{ID: fmt.Sprintf("audit-%d", len(a.Events)), Operation: operation, Kind: kind, Source: source, At: timestamp})
}

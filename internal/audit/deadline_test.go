package audit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// pendingDeadline separates the elapsed deadline from delivery of the context signal.
type pendingDeadline struct {
	context.Context
	done chan struct{}
}

// Deadline reports a deadline that has already elapsed while delivery of its signal remains pending.
func (p pendingDeadline) Deadline() (time.Time, bool) {
	return time.Now().Add(-time.Millisecond), true
}

// Done exposes the signal channel controlled by the regression test.
func (p pendingDeadline) Done() <-chan struct{} {
	return p.done
}

// Err reports the deadline error only after the test releases the signal.
func (p pendingDeadline) Err() error {
	select {
	case <-p.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// TestGRPCDeadlineOrdering forces the remote deadline status to precede the local context signal.
func TestGRPCDeadlineOrdering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pendingDeadline{Context: t.Context(), done: make(chan struct{})}
		result := make(chan error, 1)
		go func() { result <- grpcCallError(ctx, status.Error(codes.DeadlineExceeded, "remote deadline")) }()
		synctest.Wait()
		if ctx.Err() != nil || len(result) != 0 {
			t.Error("classified the response before the local deadline signal")
		}
		close(ctx.done)
		if err := <-result; err != context.DeadlineExceeded {
			t.Fatal(err)
		}
	})
}

// TestGRPCStatusRequiresMatchingLocalContext distinguishes remote statuses from matching local cancellation and deadline signals.
func TestGRPCStatusRequiresMatchingLocalContext(t *testing.T) {
	active, stop := context.WithTimeout(t.Context(), time.Hour)
	defer stop()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, finish := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer finish()
	for _, test := range []struct {
		name string
		ctx  context.Context
		code codes.Code
		want error
	}{
		{"early deadline", active, codes.DeadlineExceeded, errUnaryGRPC},
		{"deadline without a local timer", t.Context(), codes.DeadlineExceeded, errUnaryGRPC},
		{"remote cancellation", active, codes.Canceled, errUnaryGRPC},
		{"local cancellation", canceled, codes.Canceled, context.Canceled},
		{"deadline on canceled context", canceled, codes.DeadlineExceeded, errUnaryGRPC},
		{"local deadline", expired, codes.DeadlineExceeded, context.DeadlineExceeded},
		{"deadline with unrelated transport error", expired, codes.Unavailable, errUnaryGRPC},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := grpcCallError(test.ctx, status.Error(test.code, "upstream detail")); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

// TestAuditDeadlineDoesNotUseParentCancellation checks that parent cancellation and parent deadlines create no audit cancellation event.
func TestAuditDeadlineDoesNotUseParentCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deadlineParent, finish := context.WithTimeout(t.Context(), time.Second)
		defer finish()
		canceledParent, cancel := context.WithCancel(t.Context())
		cancel()
		for _, test := range []struct {
			ctx  context.Context
			want error
		}{
			{deadlineParent, context.DeadlineExceeded},
			{canceledParent, context.Canceled},
		} {
			x := experiment{
				config:   Experiment{Mode: "deadline"},
				settings: settings{after: 2 * time.Second, observe: time.Second},
				adapter:  adapter{call: func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() }},
				clock:    fixtureClock,
			}
			attempt := new(evidence.Attempt)
			if err := x.execute(test.ctx, attempt); err != test.want || len(attempt.Events) != 0 {
				t.Fatalf("got %v and %v, want %v without an audit event", err, attempt.Events, test.want)
			}
		}
	})
}

// TestAuditPropagatesUnexpectedErrorAfterDeadline checks that an unrelated transport failure remains visible after a deadline fires.
func TestAuditPropagatesUnexpectedErrorAfterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transport := errors.New("unexpected transport failure")
		x := experiment{settings: settings{observe: time.Second}, clock: clock{epoch: time.Now()}}
		attempt := new(evidence.Attempt)
		appendEvent(attempt, "request", evidence.Initiated, auditClient, x.clock.at())
		returned := make(chan error, 1)
		returned <- transport
		tick := time.NewTicker(sampleInterval)
		defer tick.Stop()
		if err := x.observe(t.Context(), attempt, tick, returned, context.DeadlineExceeded); err != transport {
			t.Fatal(err)
		}
		if len(attempt.Events) != 1 || attempt.Events[0].Kind != evidence.Initiated {
			t.Fatal(attempt.Events)
		}
	})
}

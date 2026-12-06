package audit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/vladislavsolodki/haltwitness/internal/evidence"
)

const postgresOperation = "postgres"

var errAmbiguousQuery = errors.New("multiple active PostgreSQL queries share the attempt marker")

const sampleInterval = 20 * time.Millisecond

// query identifies a sampled query by backend PID, backend start, and query start time.
type query struct {
	pid     int32
	backend time.Time
	start   time.Time
	state   string
}

// postgres retains observer state for a single attempt and one correlated query.
type postgres struct {
	connection        *pgx.Conn
	original          *query
	stopped           bool
	started           bool
	lastActive        evidence.Time
	activeAtLastProbe bool
	ambiguous         bool
	gap               bool
}

// openPostgres creates a read-only observer connection constrained to the authorized server and TLS policy.
func openPostgres(ctx context.Context, a Authorization) (*postgres, error) {
	if a.Postgres == nil {
		return nil, nil
	}
	d := a.Postgres
	scopes, err := prefixes(d.AllowedIPs)
	if err != nil {
		return nil, err
	}
	value := os.Getenv(d.DSNEnv)
	if value == "" {
		return nil, fmt.Errorf("missing authorized PostgreSQL credential")
	}
	config, err := pgx.ParseConfig(value)
	if err != nil {
		return nil, fmt.Errorf("invalid authorized PostgreSQL connection configuration")
	}
	address := net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port)))
	if address != d.Address || len(config.Fallbacks) > 0 {
		return nil, fmt.Errorf("PostgreSQL connection must use only the authorized address and a single TLS mode")
	}
	loopback := config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify
	if loopback && !a.AllowInsecureLoopback {
		return nil, fmt.Errorf("PostgreSQL requires verified TLS or loopback authorization")
	}
	n := network{address: address, allowed: scopes, loopbackOnly: loopback}
	config.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	config.DialFunc = func(ctx context.Context, _, address string) (net.Conn, error) {
		return n.dial(ctx, address)
	}
	config.RuntimeParams["default_transaction_read_only"] = "on"
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("PostgreSQL observer connection failed")
	}
	return &postgres{connection: conn}, nil
}

// close bounds observer shutdown independently of the canceled audit context.
func (p *postgres) close() {
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	_ = p.connection.Close(ctx)
}

// probe samples PostgreSQL activity and adds only facts supported by query identity and visibility.
func (p *postgres) probe(ctx context.Context, attempt *evidence.Attempt, clock clock) {
	if p == nil || p.stopped || p.ambiguous || ctx.Err() != nil {
		return
	}
	p.activeAtLastProbe = false
	sampleCtx, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	begin := clock.now()
	active, err := p.lookup(sampleCtx, attempt.ID)
	end := clock.now()
	at := evidence.Time{Clock: "unix", Earliest: begin, Latest: end}
	if ctx.Err() != nil {
		return
	}
	// Missing activity can indicate observer failure or lost visibility. Preserve the gap.
	if err != nil || active == nil {
		p.ambiguous = errors.Is(err, errAmbiguousQuery)
		if p.started || err != nil {
			p.observeGap(attempt, at)
		}
		return
	}
	if !p.started {
		p.observeStart(attempt, *active, at)
		return
	}
	activity := classifyQuery(*p.original, *active)
	if activity == "" {
		p.observeGap(attempt, at)
		return
	}
	p.gap = false
	p.recordActivity(attempt, activity, at)
}

// recordActivity tracks the last positive activity and bounds a stop between observer samples.
func (p *postgres) recordActivity(attempt *evidence.Attempt, activity evidence.Kind, at evidence.Time) {
	if activity == evidence.Stopped {
		at.Earliest = p.lastActive.Earliest
		p.stopped = true
	} else {
		p.lastActive = at
		p.activeAtLastProbe = true
	}
	appendEvent(attempt, postgresOperation, activity, postgresOperation, at)
}

// observeGap records the start of a visibility gap without emitting repeated gap events.
func (p *postgres) observeGap(attempt *evidence.Attempt, at evidence.Time) {
	if !p.gap {
		appendEvent(attempt, postgresOperation, evidence.ObservationGap, postgresOperation, at)
		p.gap = true
	}
}

// observeStart establishes the original query identity from a positive active sample.
func (p *postgres) observeStart(attempt *evidence.Attempt, q query, at evidence.Time) {
	if q.state != "active" {
		return
	}
	p.started, p.original = true, &q
	p.activeAtLastProbe = true
	p.lastActive = at
	appendEvent(attempt, postgresOperation, evidence.Started, postgresOperation, at)
	appendEvent(attempt, postgresOperation, evidence.Active, postgresOperation, at)
}

// lookup finds a unique active query by attempt marker and follows its backend on subsequent probes.
func (p *postgres) lookup(ctx context.Context, marker string) (*query, error) {
	var q query
	var err error
	if p.original == nil {
		rows, queryErr := p.connection.Query(ctx,
			"select pid,backend_start,query_start,state from pg_stat_activity where application_name = $1 and state = 'active' limit 2", marker)
		if queryErr != nil {
			return nil, queryErr
		}
		defer rows.Close()
		if !rows.Next() {
			return nil, rows.Err()
		}
		if err := rows.Scan(&q.pid, &q.backend, &q.start, &q.state); err != nil {
			return nil, err
		}
		if rows.Next() {
			return nil, errAmbiguousQuery
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	} else {
		// Match the backend start time as well as the PID because PostgreSQL can reuse PIDs.
		err = p.connection.QueryRow(ctx,
			"select pid,backend_start,query_start,state from pg_stat_activity where pid = $1 and backend_start = $2",
			p.original.pid, p.original.backend).Scan(&q.pid, &q.backend, &q.start, &q.state)
	}
	if errors.Is(err, pgx.ErrNoRows) || q.pid == 0 {
		return nil, nil
	}
	return &q, err
}

// classifyQuery interprets a sample only when it belongs to the original backend and is sufficiently recent.
func classifyQuery(original, observed query) evidence.Kind {
	if original.pid != observed.pid || !original.backend.Equal(observed.backend) || observed.start.Before(original.start) {
		return ""
	}
	switch observed.state {
	case "active":
		if observed.start.Equal(original.start) {
			return evidence.Active
		}
		return evidence.Stopped
	case "idle", "idle in transaction", "idle in transaction (aborted)":
		// An idle backend proves query stop, but cannot establish application pool release.
		return evidence.Stopped
	default:
		return ""
	}
}

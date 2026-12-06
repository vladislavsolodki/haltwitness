package audit

import (
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/vladislavsolodki/haltwitness/internal/evidence"
	"github.com/vladislavsolodki/haltwitness/internal/ingest"
)

const maxLiveEvents = 8192

// inbox holds pending evidence and admission limits for one registered attempt.
type inbox struct {
	pending []evidence.Attempt
	count   int
	cutoff  time.Time
}

// receiver serves telemetry endpoints and synchronizes evidence admission and collection.
type receiver struct {
	server *http.Server
	mu     sync.Mutex
	boxes  map[string]*inbox
}

// receiverListener opens the authorized receiver using the configured event mappings.
type receiverListener func(string, ingest.EventMappings) (*receiver, error)

// listen binds the configured listener when telemetry reception is enabled.
func listen(address string, mappings ingest.EventMappings) (*receiver, error) {
	if address == "" {
		return nil, nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return serveReceiver(listener, mappings), nil
}

// serveReceiver starts bounded telemetry handlers on an already-owned listener.
func serveReceiver(listener net.Listener, mappings ingest.EventMappings) *receiver {
	state := &receiver{boxes: map[string]*inbox{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/traces", state.accept(mappings.OTLP))
	mux.HandleFunc("POST /v1/lifecycle", state.accept(ingest.Lifecycle))
	state.server = &http.Server{Handler: mux, MaxHeaderBytes: 16 << 10, ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: time.Second}
	go func() { _ = state.server.Serve(listener) }()
	return state
}

// close shuts down the telemetry listener and its active connections.
func (r *receiver) close() {
	_ = r.server.Close()
}

// register opens a fresh evidence inbox before the corresponding request starts.
func (r *receiver) register(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.boxes[id] = new(inbox)
}

// setCutoff sets the deadline for accepting telemetry for one attempt.
func (r *receiver) setCutoff(id string, cutoff time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.boxes[id].cutoff = cutoff
}

// forget removes attempt state when execution exits, including on failure.
func (r *receiver) forget(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.boxes, id)
}

// collect drains pending evidence and can seal an attempt against further admission.
func (r *receiver) collect(attempt *evidence.Attempt, seal, protectPostgres bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	box := r.boxes[attempt.ID]
	pending := box.pending
	box.pending = nil
	if seal {
		delete(r.boxes, attempt.ID)
	}
	r.mu.Unlock()
	for _, next := range pending {
		merge(attempt, next, protectPostgres)
	}
}

// accept validates bounded telemetry before passing it to the attempt admission rules.
func (r *receiver) accept(decode func([]byte) (evidence.Batch, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		data, err := ingest.Read(req.Body, 1<<20)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batch, err := decode(data)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if code := r.submit(batch); code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}
}

// submit admits evidence only for open attempts and checks capacity before mutating inboxes.
func (r *receiver) submit(batch evidence.Batch) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	entries := make([]evidence.Attempt, 0, len(batch.Attempts))
	for _, a := range batch.Attempts {
		box := r.boxes[a.ID]
		// An open sibling attempt cannot extend this attempt's acceptance window.
		if box == nil || !box.cutoff.IsZero() && !now.Before(box.cutoff) {
			continue
		}
		if box.count+evidenceSize(a) > maxLiveEvents {
			return http.StatusTooManyRequests
		}
		entries = append(entries, a)
	}
	for _, a := range entries {
		box := r.boxes[a.ID]
		box.count += evidenceSize(a)
		box.pending = append(box.pending, a)
	}
	if len(entries) == 0 {
		return http.StatusConflict
	}
	return http.StatusOK
}

// evidenceSize counts the operations, events, and windows charged against receiver capacity.
func evidenceSize(a evidence.Attempt) int {
	return len(a.Operations) + len(a.Events) + len(a.Windows)
}

// merge joins telemetry with local evidence while protecting reserved operation identities.
func merge(attempt *evidence.Attempt, next evidence.Attempt, protectPostgres bool) {
	byID := make(map[string]evidence.Operation, len(attempt.Operations))
	for _, op := range attempt.Operations {
		byID[op.ID] = op
	}
	for _, op := range next.Operations {
		if reservedOperation(protectPostgres, op.ID) {
			continue
		}
		if op.Parent == "" {
			op.Parent = "request"
		}
		if old, ok := byID[op.ID]; !ok || old != op {
			attempt.Operations = append(attempt.Operations, op)
			byID[op.ID] = op
		}
	}
	for _, event := range next.Events {
		if !reservedOperation(protectPostgres, event.Operation) {
			attempt.Events = append(attempt.Events, event)
		}
	}
	for _, window := range next.Windows {
		if !reservedOperation(protectPostgres, window.Operation) {
			attempt.Windows = append(attempt.Windows, window)
		}
	}
}

// reservedOperation identifies operation IDs owned by the audit client or PostgreSQL observer.
func reservedOperation(protectPostgres bool, id string) bool {
	return id == "request" || id == postgresOperation && protectPostgres
}

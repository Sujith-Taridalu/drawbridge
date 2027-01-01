package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// budget is a token bucket's size: rate requests a second on average, and
// up to burst at once after a quiet spell.
type budget struct {
	rate  float64
	burst float64
}

// roleBudgets: a caller gets the largest budget among its roles. They are
// per API replica, so two replicas allow twice as much. The gate's is
// sized from the load test (docs/LOADTEST.md): the API answered 400
// one-digest verdicts a second with a p99 of 7 ms, and every request the
// limit refuses the webhook is a pod denied as "could not decide", so it
// sits above anything measured. The others are far above what their
// callers do (CI uploads a few reports a run; Prometheus scrapes every
// 15 s; the inventory reporter sends one report every 30 s) and far below what would crowd out the gate.
var roleBudgets = map[Role]budget{
	RoleGate:         {rate: 500, burst: 1000},
	RoleReader:       {rate: 20, burst: 40},
	RoleAuditor:      {rate: 20, burst: 40},
	RoleUploader:     {rate: 5, burst: 20},
	RolePrioritizer:  {rate: 5, burst: 20},
	RoleWaiverLoader: {rate: 2, burst: 10},
	RoleWaiverAdmin:  {rate: 2, burst: 10},
	RoleMetrics:      {rate: 2, burst: 10},
	RoleInventory:    {rate: 1, burst: 10},
}

// strangers is the one bucket shared by every identity that is not in
// policy/identities.json. They are refused anyway; the bucket stops them
// from making the API write an authz.denied event for each refusal, and
// sharing it means the number of buckets cannot grow with the number of
// identities that try.
var strangers = budget{rate: 5, burst: 10}

type bucket struct {
	tokens float64
	last   time.Time
}

// limiter holds one bucket per identity in the file, and one for the rest.
type limiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[string]*bucket
}

// take spends a token from key's bucket. It returns zero if there was one,
// or else how long until there will be.
func (l *limiter) take(key string, b budget) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	bk, ok := l.buckets[key]
	if !ok {
		bk = &bucket{tokens: b.burst, last: now}
		l.buckets[key] = bk
	}
	// Refill for the time since the last request, up to the burst. A
	// clock that went backwards refills nothing.
	if elapsed := now.Sub(bk.last).Seconds(); elapsed > 0 {
		bk.tokens = math.Min(b.burst, bk.tokens+elapsed*b.rate)
	}
	bk.last = now
	if bk.tokens >= 1 {
		bk.tokens--
		return 0
	}
	return time.Duration((1 - bk.tokens) / b.rate * float64(time.Second))
}

// budgetFor finds the caller's bucket and its size.
func (s *Server) budgetFor(caller string) (key string, b budget) {
	roles, listed := s.identities[caller]
	if !listed {
		return "", strangers
	}
	for _, role := range roles {
		if rb := roleBudgets[role]; rb.rate > b.rate {
			b = rb
		}
	}
	return caller, b
}

// withinBudget answers 429 and returns false when the caller has spent its
// budget. Retry-After is in whole seconds, rounded up, so a client that
// waits that long finds a token.
func (s *Server) withinBudget(w http.ResponseWriter, r *http.Request) bool {
	key, b := s.budgetFor(Caller(r.Context()))
	wait := s.limits.take(key, b)
	if wait == 0 {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	s.writeError(w, http.StatusTooManyRequests, "too many requests from this identity; retry after the time in Retry-After")
	return false
}

// Ingests are the heaviest requests: each holds a database connection
// and parses up to 64 MiB. At most ingestSlots run at once, well under the
// pool's 20 connections so verdicts always find one. A slot is taken
// before the body is read, so the slots also bound the memory uploads use.
const (
	ingestSlots      = 4
	ingestQueueWait  = time.Second
	ingestRetryAfter = "2"
)

// ingestSlot waits up to the queue time for an ingest slot. It returns the
// function that gives the slot back, or nil after answering 503: an
// overloaded server is not the caller's fault, so it is not a 4xx.
func (s *Server) ingestSlot(w http.ResponseWriter, r *http.Request) (release func()) {
	// A free slot is taken at once. Without this first try, a select with
	// a free slot and an ended context ready together picks one at random.
	select {
	case s.ingests <- struct{}{}:
		return func() { <-s.ingests }
	default:
	}
	timer := time.NewTimer(s.ingestWait)
	defer timer.Stop()
	select {
	case s.ingests <- struct{}{}:
		return func() { <-s.ingests }
	case <-timer.C:
		s.metrics.ingestsShed.Inc()
		w.Header().Set("Retry-After", ingestRetryAfter)
		s.writeError(w, http.StatusServiceUnavailable, "too many uploads in progress; retry after the time in Retry-After")
		return nil
	case <-r.Context().Done():
		// The caller gave up while waiting; nobody reads this answer.
		s.writeError(w, http.StatusServiceUnavailable, "the request ended while waiting for an upload slot")
		return nil
	}
}

// RequestTimeout is the server's own deadline for one request, and the
// HTTP server's WriteTimeout (cmd/drawbridge-api): past it an answer can
// no longer be written, so the work, and its database queries, stop.
const RequestTimeout = 2 * time.Minute

// withDeadline gives every request the server's deadline. With it, a
// request's context says who ended it: context.Canceled when the client
// went away, context.DeadlineExceeded when the server ran out of time.
func (s *Server) withDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// statusAbandoned is what the logs and the request count call a request
// the client gave up on (nginx's 499). No client ever receives it.
const statusAbandoned = 499

// clientGone reports whether the client went away before the answer: the
// request's context was canceled, and not by the server's own deadline
// (that is context.DeadlineExceeded, a real failure, as is any database
// error while the client is still waiting).
func clientGone(r *http.Request) bool {
	return errors.Is(r.Context().Err(), context.Canceled)
}

// outcome is the status a request is logged and counted under. A server
// error written after the client left is the client's leaving, not a
// failure of the server: nobody received it, and it was caused by the
// cancellation reaching the database. An answer that was decided (a 2xx
// or a 4xx) keeps its status.
func outcome(r *http.Request, status int) int {
	if status >= 500 && clientGone(r) {
		return statusAbandoned
	}
	return status
}

package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const (
	defaultAuditPage = 500
	maxAuditPage     = 1000
	// What a denial event keeps of each denied image's reasons: enough to
	// say why, small enough that a pod of 64 denied images stays well under
	// the 64 KiB an event may hold.
	auditReasonsPerImage = 3
	auditReasonBytes     = 200
)

// actor is who is asking, as the audit log records it.
func (s *Server) actor(r *http.Request) store.Actor {
	return store.Actor{ID: Caller(r.Context()), RequestID: requestID(r.Context())}
}

// recordBeside writes an event that goes with an answer rather than a
// change: a deploy denial, a refused request. The answer is given whether
// or not the write succeeds. A failed write leaves a denial out of the
// chain, so it is counted (drawbridge_audit_write_failures_total, which
// alerts) and logged with the request ID; the Kubernetes audit log still
// has each admission (docs/DESIGN.md, "Audit log").
func (s *Server) recordBeside(r *http.Request, ev store.Event) {
	ev.By = s.actor(r)
	if err := s.store.AppendAudit(r.Context(), ev); err != nil {
		s.metrics.auditFailures.Inc(ev.Kind)
		s.log.Error("audit write failed; the answer was sent anyway", "kind", ev.Kind, "subject", ev.Subject,
			"error", err, "request_id", requestID(r.Context()))
	}
}

// admissionInput is the webhook's account of the admission a verdict
// request is for. The API cannot check it against the cluster, so it is
// recorded as what it is: a claim, under the webhook's verified identity.
type admissionInput struct {
	UID       string `json:"uid"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"` // "" when the pod's name is still to be generated
	User      string `json:"user"`
	Operation string `json:"operation"`
	DryRun    bool   `json:"dry_run"`
	Mode      string `json:"mode"`
}

var (
	admissionUID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)?$`)
)

// maxAuditUser bounds the deploying user's name; the webhook cuts longer
// ones to fit.
const maxAuditUser = 256

// validate bounds every field. Each one ends up in the audit log, which
// nobody can edit, so nothing goes in that a reader's terminal would
// interpret (control characters) or that would let one request fill it.
func (a admissionInput) validate() error {
	switch {
	case !admissionUID.MatchString(a.UID):
		return errors.New("admission.uid must be 1-64 letters, digits and dashes")
	case !dnsLabel.MatchString(a.Namespace):
		return errors.New("admission.namespace is not a namespace name")
	case !dnsSubdomain.MatchString(a.Name):
		return errors.New("admission.name is not a pod name")
	case len(a.User) > maxAuditUser || !utf8.ValidString(a.User) || strings.IndexFunc(a.User, unicode.IsControl) >= 0:
		return fmt.Errorf("admission.user must be printable text of at most %d bytes", maxAuditUser)
	case a.Operation != "CREATE" && a.Operation != "UPDATE":
		return errors.New("admission.operation must be CREATE or UPDATE")
	case a.Mode != "enforce" && a.Mode != "audit":
		return errors.New("admission.mode must be enforce or audit")
	}
	return nil
}

// recordDenials writes one event for an admission the API's verdicts
// deny: admission.denied in enforce mode, admission.would_deny in audit
// mode, when the pod is admitted anyway.
func (s *Server) recordDenials(r *http.Request, a admissionInput, verdicts []policy.Verdict) {
	type deniedImage struct {
		Digest     string   `json:"digest"`
		Violations int      `json:"violation_count"`
		Reasons    []string `json:"reasons"`
	}
	var denied []deniedImage
	for _, v := range verdicts {
		if v.Allowed {
			continue
		}
		reasons := make([]string, 0, auditReasonsPerImage)
		for _, why := range v.Reasons[:min(len(v.Reasons), auditReasonsPerImage)] {
			reasons = append(reasons, clip(why, auditReasonBytes))
		}
		denied = append(denied, deniedImage{Digest: v.Digest, Violations: v.ViolationCount, Reasons: reasons})
	}
	if len(denied) == 0 {
		return
	}
	kind := "admission.denied"
	if a.Mode == "audit" {
		kind = "admission.would_deny"
	}
	s.recordBeside(r, store.Event{Kind: kind, Subject: fmt.Sprintf("pod %s/%s", a.Namespace, a.Name), Details: struct {
		UID       string        `json:"uid"`
		Namespace string        `json:"namespace"`
		Pod       string        `json:"pod"`
		User      string        `json:"user"`
		Operation string        `json:"operation"`
		DryRun    bool          `json:"dry_run"`
		Mode      string        `json:"mode"`
		Images    int           `json:"images"`
		Denied    []deniedImage `json:"denied"`
	}{a.UID, a.Namespace, a.Name, a.User, a.Operation, a.DryRun, a.Mode, len(verdicts), denied}})
}

// clip shortens s to at most n bytes, on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// handleAuditEvents serves GET /v1/audit?after=SEQ&limit=N: events after
// seq, oldest first, exactly as hashed, for a verifier to check. There is
// no server-side "verify": an API and database that had both been taken
// over would simply say yes.
func (s *Server) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, limit := int64(0), defaultAuditPage
	if raw := q.Get("after"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			s.writeError(w, http.StatusBadRequest, "after must be a sequence number, zero or more")
			return
		}
		after = v
	}
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > maxAuditPage {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be between 1 and %d", maxAuditPage))
			return
		}
		limit = v
	}
	events, err := s.store.AuditEvents(r.Context(), after, limit)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// handleAuditHead serves GET /v1/audit/head: the latest event's sequence
// number and hash, the value to keep outside the cluster as an anchor.
func (s *Server) handleAuditHead(w http.ResponseWriter, r *http.Request) {
	h, err := s.store.AuditHead(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, h)
}

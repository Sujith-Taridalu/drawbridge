package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"

	"github.com/Sujith-Taridalu/drawbridge/internal/policy"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const (
	maxVerdictDigests    = 64 // one pod's images; a pod with more is unusual enough to refuse
	maxGateBody          = 64 << 10
	maxWaiverFileBody    = 1 << 20
	maxWaiverFileEntries = 1000
)

// maxListedPerImage bounds the violations and waived findings each image
// verdict lists; the counts give the rest. Without it the answer grows
// with the findings: 64 images of 300 made 4.0 to 4.7 MB, at or past what
// the webhook reads, and past it the pod is denied with "could not decide"
// instead of its reasons.
const maxListedPerImage = 10

// commitHash is a git commit: SHA-1 (40 hex) or SHA-256 (64 hex), or empty.
var commitHash = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})?$`)

// decodeJSON reads a size-capped JSON body into v and answers the client
// itself when it cannot. A misspelled field is an error, not a no-op.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "request body is too large")
		} else {
			s.writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		}
		return false
	}
	return true
}

// policyView is the policy as responses report it, so every verdict says
// what it was judged against.
func (s *Server) policyView() map[string]any {
	return map[string]any{"max_risk": s.policy.MaxRisk, "max_scan_age": s.policy.MaxScanAge.String()}
}

// handleVerdicts serves POST /v1/verdicts, the deploy gate's question:
//
//	{"digests": ["sha256:...", ...], "admission": {...}}  ->  one verdict per distinct digest, in order
//
// One call per pod, not per container, keeps admission inside its timeout.
// The webhook says which admission it is asking for (admissionInput), so
// that a denial is recorded in the audit log with the pod and who deployed
// it; a reader asking from the CLI sends no admission, and nothing is
// recorded.
func (s *Server) handleVerdicts(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Digests   []string        `json:"digests"`
		Admission *admissionInput `json:"admission"`
	}
	if !s.decodeJSON(w, r, maxGateBody, &req) {
		return
	}
	if req.Admission != nil {
		// Only the gate speaks for an admission: a reader could otherwise
		// write denials of its own invention into the log.
		if !s.identities.mayCall(Caller(r.Context()), []Role{RoleGate}) {
			s.recordBeside(r, store.Event{Kind: "authz.denied", Subject: "POST /v1/verdicts admission",
				Details: struct {
					Route string `json:"route"`
				}{"POST /v1/verdicts admission"}})
			s.writeError(w, http.StatusForbidden, "only the deploy gate may say which admission it asks for")
			return
		}
		if err := req.Admission.validate(); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if len(req.Digests) == 0 || len(req.Digests) > maxVerdictDigests {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("digests must list 1 to %d digests", maxVerdictDigests))
		return
	}
	seen := make(map[string]bool, len(req.Digests))
	digests := make([]string, 0, len(req.Digests))
	for i, d := range req.Digests {
		if !policy.ValidDigest(d) {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("digests[%d] must look like sha256: followed by 64 lower-case hex digits", i))
			return
		}
		if !seen[d] {
			seen[d] = true
			digests = append(digests, d)
		}
	}

	now := s.now().UTC()
	evidence, err := s.store.ImageEvidence(r.Context(), digests)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	waivers, err := s.store.ActiveWaivers(r.Context(), now)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	verdicts := make([]policy.Verdict, 0, len(digests))
	for _, d := range digests {
		ev, ok := evidence[d]
		if !ok {
			ev = policy.ImageEvidence{Digest: d}
		}
		v := policy.EvaluateImage(s.policy, ev, waivers, now).Brief(maxListedPerImage)
		verdicts = append(verdicts, v)
		if v.Allowed {
			s.metrics.verdicts.Inc("allow")
		} else {
			s.metrics.verdicts.Inc("deny")
		}
	}
	if req.Admission != nil {
		s.recordDenials(r, *req.Admission, verdicts)
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"policy": s.policyView(), "verdicts": verdicts})
}

// handleVerdict serves GET /v1/verdict: every open finding in the
// database, judged together. This is CI's gate, whose database holds one
// run's results.
func (s *Server) handleVerdict(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	findings, err := s.store.OpenFindings(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	waivers, err := s.store.ActiveWaivers(r.Context(), now)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"policy": s.policyView(), "verdict": policy.Evaluate(s.policy, findings, waivers, now),
	})
}

// handleCreateWaiver serves POST /v1/waivers, for ad-hoc waivers. Reviewed
// waivers belong in policy/waivers.json instead.
func (s *Server) handleCreateWaiver(w http.ResponseWriter, r *http.Request) {
	var in store.WaiverInput
	if !s.decodeJSON(w, r, maxGateBody, &in) {
		return
	}
	now := s.now().UTC()
	if in.Key != "" {
		s.writeError(w, http.StatusBadRequest, "key is only for waivers loaded from the waiver file")
		return
	}
	if in.Granted.IsZero() {
		in.Granted = now
	}
	if err := in.Validate(now); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !in.Expires.After(now) {
		s.writeError(w, http.StatusBadRequest, "expires is in the past")
		return
	}
	wv, err := s.store.CreateWaiver(r.Context(), in, s.actor(r), now)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	// Waivers change what the gate admits, so each change is logged, with
	// the caller who made it. The owner is whatever the caller claimed.
	s.log.Info("waiver created", "waiver_id", wv.ID, "repository", wv.Repository, "kind", wv.Kind,
		"vuln_id", wv.VulnID, "component", wv.Component, "owner", wv.Owner, "expires", wv.Expires,
		"caller", wv.CreatedBy, "request_id", requestID(r.Context()))
	s.writeJSON(w, http.StatusCreated, wv)
}

// handleListWaivers serves GET /v1/waivers; ?all=true includes expired and
// revoked ones.
func (s *Server) handleListWaivers(w http.ResponseWriter, r *http.Request) {
	all := false
	if raw := r.URL.Query().Get("all"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "all must be true or false")
			return
		}
		all = v
	}
	ws, err := s.store.ListWaivers(r.Context(), all, s.now().UTC())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"waivers": ws})
}

// handleRevokeWaiver serves POST /v1/waivers/{id}/revoke.
func (s *Server) handleRevokeWaiver(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, http.StatusBadRequest, "waiver id must be a positive integer")
		return
	}
	wv, err := s.store.RevokeWaiver(r.Context(), id, s.actor(r), s.now().UTC())
	if errors.Is(err, store.ErrNotFound) {
		s.writeError(w, http.StatusNotFound, "no such waiver")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.log.Info("waiver revoked", "waiver_id", wv.ID, "key", wv.Key, "caller", Caller(r.Context()),
		"request_id", requestID(r.Context()))
	s.writeJSON(w, http.StatusOK, wv)
}

// handleWaiverFile serves PUT /v1/waivers/file: the whole of
// policy/waivers.json. PUT because it sets the file-sourced waivers to
// exactly this list; loading the same file twice changes nothing.
func (s *Server) handleWaiverFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Waivers []store.WaiverInput `json:"waivers"`
		// The git commit the file was loaded from, or "" if it was not a
		// clean, committed copy. The loader's claim; see store.WaiverFileSource.
		Commit string `json:"commit"`
	}
	if !s.decodeJSON(w, r, maxWaiverFileBody, &req) {
		return
	}
	if !commitHash.MatchString(req.Commit) {
		s.writeError(w, http.StatusBadRequest, "commit must be a 40 or 64 character lower-case hex git hash, or empty")
		return
	}
	if req.Waivers == nil {
		s.writeError(w, http.StatusBadRequest, "waivers is required; send [] for none")
		return
	}
	if len(req.Waivers) > maxWaiverFileEntries {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d waivers", maxWaiverFileEntries))
		return
	}
	now := s.now().UTC()
	keys := make(map[string]bool, len(req.Waivers))
	for i, in := range req.Waivers {
		if in.Key == "" {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("waivers[%d]: key is required", i))
			return
		}
		if keys[in.Key] {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("waivers[%d]: key %s appears twice", i, in.Key))
			return
		}
		keys[in.Key] = true
		if err := in.Validate(now); err != nil {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("waivers[%d] (%s): %v", i, in.Key, err))
			return
		}
	}
	res, err := s.store.SyncWaiverFile(r.Context(), req.Waivers, store.WaiverFileSource{By: s.actor(r), Commit: req.Commit}, now)
	if errors.Is(err, store.ErrConflict) {
		s.writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.log.Info("waiver file loaded", "created", res.Created, "unchanged", res.Unchanged, "revoked", res.Revoked,
		"commit", req.Commit, "caller", Caller(r.Context()), "request_id", requestID(r.Context()))
	s.writeJSON(w, http.StatusOK, res)
}

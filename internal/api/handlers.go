package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
	"github.com/Sujith-Taridalu/drawbridge/internal/parser"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const (
	maxFindingsPerScan  = 100_000
	maxEnrichmentBatch  = 5_000
	maxEnrichmentBody   = 8 << 20 // 8 MiB
	maxIdempotencyKey   = 200
	defaultPageSize     = 50
	maxPageSize         = 500
	readinessDBDeadline = 2 * time.Second
)

// handleHealth answers "is the process alive?". It checks nothing else, so
// a database outage does not make the platform restart a healthy process.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleReady answers "can this instance serve traffic right now?".
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessDBDeadline)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Warn("readiness check failed", "error", err)
		s.writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// handleIngest accepts one raw scanner report:
//
//	POST /v1/scans?source=trivy            body: the report as the scanner wrote it
//	Idempotency-Key: <ci run id>           optional; makes retries safe
func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	q := r.URL.Query()
	source := q.Get("source")
	parse, ok := parser.For(source)
	if !ok {
		s.writeError(w, http.StatusBadRequest,
			fmt.Sprintf("unknown source %q; supported: %s", source, strings.Join(parser.Sources(), ", ")))
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) > maxIdempotencyKey {
		s.writeError(w, http.StatusBadRequest, "Idempotency-Key is too long")
		return
	}
	release := s.ingestSlot(w, r)
	if release == nil {
		return
	}
	defer release()

	// Cap the body before reading any of it. Without a cap, one request
	// could make the server buffer gigabytes.
	body := http.MaxBytesReader(w, r.Body, s.maxBody)
	// TeeReader hashes the bytes as the parser consumes them, so the report
	// is read once and never held in memory as a whole.
	hasher := sha256.New()
	opts := parser.Options{
		DeclaredAsset: q.Get("asset"),
		Scanners:      splitList(q.Get("scanners")),
		Digest:        q.Get("digest"),
	}
	res, err := parse(io.TeeReader(body, hasher), opts)
	if err == nil {
		// The parser may stop before the end of the body (trailing
		// whitespace, for example); hash whatever is left.
		_, err = io.Copy(hasher, body)
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			s.writeError(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("report is larger than the %d byte limit", s.maxBody))
			return
		}
		// Parser errors describe what is wrong with the caller's own file,
		// so they are safe and useful to return.
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	in, err := prepareScan(res)
	if err != nil {
		s.writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	in.Source = source
	in.IdempotencyKey = key
	in.PayloadSHA256 = hex.EncodeToString(hasher.Sum(nil))
	in.ReceivedAt = s.now().UTC()
	in.UploadedBy = Caller(r.Context())
	in.RequestID = requestID(r.Context())

	sum, err := s.store.IngestScan(r.Context(), in)
	s.observeIngest(r, start, len(in.Findings), err)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	status := http.StatusCreated
	if sum.Duplicate {
		status = http.StatusOK // nothing was created this time
	}
	s.writeJSON(w, status, sum)
}

// splitList turns "a, b,c" into [a b c]. An empty value gives nil, so a
// missing parameter and an empty one are treated the same.
func splitList(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// prepareScan cleans and checks a parsed report before it reaches the
// database. Parsers are trusted to understand formats, not to be perfect.
func prepareScan(res finding.ScanResult) (store.ScanInput, error) {
	// Coverage decides what the scan may resolve, so it must be known and
	// make sense before anything is written.
	covered := make(map[finding.Kind]bool, len(res.Covered))
	for _, k := range res.Covered {
		if !k.Valid() {
			return store.ScanInput{}, fmt.Errorf("report covers unknown kind %q", k)
		}
		covered[k] = true
	}
	if len(covered) == 0 {
		return store.ScanInput{}, errors.New("report does not say which kinds of finding it covers")
	}
	coveredList := make([]finding.Kind, 0, len(covered))
	for k := range covered {
		coveredList = append(coveredList, k)
	}
	// Sorted so the stored list does not depend on map iteration order.
	sort.Slice(coveredList, func(i, j int) bool { return coveredList[i] < coveredList[j] })

	if len(res.Assets) == 0 {
		return store.ScanInput{}, errors.New(
			"report does not say what was scanned; pass ?asset=<name> so resolved findings can be detected")
	}
	if len(res.Findings) > maxFindingsPerScan {
		return store.ScanInput{}, fmt.Errorf("report has %d findings; the limit is %d", len(res.Findings), maxFindingsPerScan)
	}

	known := make(map[string]bool, len(res.Assets))
	assets := make([]finding.Asset, 0, len(res.Assets))
	for _, a := range res.Assets {
		a.Normalize()
		if a.Name == "" {
			return store.ScanInput{}, errors.New("report contains an asset with no name")
		}
		if !known[a.Key()] {
			known[a.Key()] = true
			assets = append(assets, a)
		}
	}

	// One finding per fingerprint. A report can list the same problem twice
	// (the same package found through two paths, say).
	seen := make(map[string]bool, len(res.Findings))
	findings := make([]finding.Finding, 0, len(res.Findings))
	for i := range res.Findings {
		f := res.Findings[i]
		f.Normalize()
		if err := f.Validate(); err != nil {
			return store.ScanInput{}, fmt.Errorf("finding %d: %w", i+1, err)
		}
		if !known[string(f.AssetType)+":"+f.Asset] {
			return store.ScanInput{}, fmt.Errorf("finding %d refers to asset %q, which the report does not list", i+1, f.Asset)
		}
		// A finding of a kind the scan says it did not look for means the
		// declared coverage is wrong. Ingesting anyway could resolve
		// findings of kinds the scan did look for, or leave them open.
		if !covered[f.Kind] {
			return store.ScanInput{}, fmt.Errorf(
				"finding %d is a %s finding, but the scan declares it covers only %v; check ?scanners=",
				i+1, f.Kind, coveredList)
		}
		if fp := f.Fingerprint(); !seen[fp] {
			seen[fp] = true
			findings = append(findings, f)
		}
	}
	return store.ScanInput{Assets: assets, Findings: findings, Covered: coveredList}, nil
}

// handleListFindings serves GET /v1/findings with optional filters:
// status, severity, asset, source, cve, kev, min_risk, limit, offset.
func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	flt, err := s.parseFilter(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := s.store.ListFindings(r.Context(), flt)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"findings": items, "total": total, "limit": flt.Limit, "offset": flt.Offset,
	})
}

// parseFilter turns query parameters into a store.Filter, rejecting anything
// it does not understand rather than guessing.
func (s *Server) parseFilter(r *http.Request) (store.Filter, error) {
	q := r.URL.Query()
	flt := store.Filter{
		Status: "open", Limit: defaultPageSize,
		Asset: q.Get("asset"), Source: q.Get("source"), CVE: q.Get("cve"),
	}

	switch st := q.Get("status"); st {
	case "", "open":
	case "resolved":
		flt.Status = "resolved"
	case "all":
		flt.Status = ""
	default:
		return flt, fmt.Errorf("status must be open, resolved or all")
	}

	if raw := q.Get("severity"); raw != "" {
		for _, sev := range strings.Split(raw, ",") {
			if !finding.Severity(sev).Valid() {
				return flt, fmt.Errorf("unknown severity %q", sev)
			}
			flt.Severities = append(flt.Severities, sev)
		}
	}
	if raw := q.Get("kev"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return flt, errors.New("kev must be true or false")
		}
		flt.KEVOnly = v
	}
	if raw := q.Get("min_risk"); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || v < 0 || v > 100 {
			return flt, errors.New("min_risk must be a number between 0 and 100")
		}
		flt.MinRisk = &v
	}
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > maxPageSize {
			return flt, fmt.Errorf("limit must be between 1 and %d", maxPageSize)
		}
		flt.Limit = v
	}
	if raw := q.Get("offset"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			return flt, errors.New("offset must be zero or more")
		}
		flt.Offset = v
	}
	cur, err := s.currentView(r)
	if err != nil {
		return flt, err
	}
	flt.Current = cur
	return flt, nil
}

// currentView reads ?stale=. By default only current image digests count:
// those scanned within the policy's maximum scan age, the same window the
// deploy gate accepts, and those running now, however long ago they were
// scanned. ?stale=include shows every digest ever scanned.
func (s *Server) currentView(r *http.Request) (*store.Current, error) {
	switch r.URL.Query().Get("stale") {
	case "":
		cur := s.current()
		return &cur, nil
	case "include":
		return nil, nil
	default:
		return nil, errors.New("stale must be include, or absent")
	}
}

// current is the default view's meaning of "current" at this moment.
func (s *Server) current() store.Current {
	now := s.now().UTC()
	return store.Current{ScannedSince: now.Add(-s.policy.MaxScanAge), ReportedSince: now.Add(-InventoryFreshFor)}
}

// handleGetScan serves GET /v1/scans/{id}: what one upload changed and who
// uploaded it.
func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, http.StatusBadRequest, "scan id must be a positive integer")
		return
	}
	sum, err := s.store.GetScan(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.writeError(w, http.StatusNotFound, "no such scan")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, sum)
}

// handleGetFinding serves GET /v1/findings/{id}.
func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, http.StatusBadRequest, "finding id must be a positive integer")
		return
	}
	f, err := s.store.GetFinding(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.writeError(w, http.StatusNotFound, "no such finding")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, f)
}

// handleEnrich serves POST /v1/enrichments. The prioritizer calls it with
// threat context for a batch of findings.
func (s *Server) handleEnrich(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enrichments []store.Enrichment `json:"enrichments"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEnrichmentBody))
	// A misspelled field should be an error, not a silently ignored no-op.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "request body is too large")
			return
		}
		s.writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if len(req.Enrichments) == 0 {
		s.writeError(w, http.StatusBadRequest, "enrichments must not be empty")
		return
	}
	if len(req.Enrichments) > maxEnrichmentBatch {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d enrichments per request", maxEnrichmentBatch))
		return
	}
	for i, e := range req.Enrichments {
		if err := e.Validate(); err != nil {
			s.writeError(w, http.StatusBadRequest, fmt.Sprintf("enrichments[%d]: %v", i, err))
			return
		}
	}
	n, err := s.store.ApplyEnrichment(r.Context(), req.Enrichments, s.now().UTC(), s.actor(r))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]int{"updated": n})
}

// handleSummary serves GET /v1/summary.
func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	cur, err := s.currentView(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sum, err := s.store.Summary(r.Context(), s.now().UTC(), cur)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, sum)
}

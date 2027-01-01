package api

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/Sujith-Taridalu/drawbridge/internal/mtls"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

// Role is a set of endpoints. An identity holds roles; a route allows
// roles; anything not allowed is refused.
type Role string

const (
	RoleReader       Role = "reader"        // read findings, summaries, verdicts, waivers, scans
	RoleUploader     Role = "uploader"      // upload scans
	RolePrioritizer  Role = "prioritizer"   // score findings with EPSS and KEV
	RoleGate         Role = "gate"          // ask for deploy verdicts, and nothing else (the webhook)
	RoleWaiverLoader Role = "waiver-loader" // load policy/waivers.json
	RoleWaiverAdmin  Role = "waiver-admin"  // ad-hoc waivers, which skip review
	RoleMetrics      Role = "metrics"       // read /metrics, and nothing else (the scraper)
	RoleAuditor      Role = "auditor"       // read the audit log, to verify it
	RoleInventory    Role = "inventory"     // report which digests a cluster runs, and nothing else
)

var knownRoles = []Role{RoleReader, RoleUploader, RolePrioritizer, RoleGate, RoleWaiverLoader, RoleWaiverAdmin, RoleMetrics, RoleAuditor, RoleInventory}

// Identities maps a SPIFFE ID to the roles it holds. An ID that is not
// here holds none.
type Identities map[string][]Role

func (ids Identities) mayCall(caller string, allowed []Role) bool {
	for _, r := range ids[caller] {
		if slices.Contains(allowed, r) {
			return true
		}
	}
	return false
}

// maxIdentitiesFile bounds the identities file.
const maxIdentitiesFile = 1 << 20

// LoadIdentities reads the reviewed list of identities and their roles
// (policy/identities.json):
//
//	{"identities": [{"id": "spiffe://...", "roles": ["gate"], "why": "..."}]}
//
// It refuses anything it does not understand (an unknown field or role, a
// malformed or repeated ID, an entry with no roles or no reason): a
// mistake in this file grants or withholds access, so it stops the server
// rather than being guessed at.
func LoadIdentities(r io.Reader) (Identities, error) {
	var doc struct {
		Identities []struct {
			ID    string `json:"id"`
			Roles []Role `json:"roles"`
			Why   string `json:"why"`
		} `json:"identities"`
	}
	dec := json.NewDecoder(io.LimitReader(r, maxIdentitiesFile))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("identities file: %w", err)
	}
	if doc.Identities == nil {
		return nil, errors.New(`identities file: expected {"identities": [...]}`)
	}
	ids := make(Identities, len(doc.Identities))
	for i, e := range doc.Identities {
		if _, err := mtls.ParseID(e.ID); err != nil {
			return nil, fmt.Errorf("identities[%d]: %w", i, err)
		}
		if _, dup := ids[e.ID]; dup {
			return nil, fmt.Errorf("identities[%d]: %s appears twice", i, e.ID)
		}
		if len(e.Roles) == 0 || e.Why == "" {
			return nil, fmt.Errorf("identities[%d] (%s): roles and why are required", i, e.ID)
		}
		for _, role := range e.Roles {
			if !slices.Contains(knownRoles, role) {
				return nil, fmt.Errorf("identities[%d] (%s): unknown role %q", i, e.ID, role)
			}
		}
		ids[e.ID] = slices.Clone(e.Roles)
	}
	return ids, nil
}

// PeerVerifier re-checks a caller's certificate chain and returns its
// SPIFFE ID. *mtls.Source is the real one.
type PeerVerifier interface {
	VerifyPeer(chain []*x509.Certificate) (string, error)
}

const callerKey ctxKey = 1

// Caller is the SPIFFE ID of the request's authenticated caller.
func Caller(ctx context.Context) string {
	id, _ := ctx.Value(callerKey).(string)
	return id
}

// withAuthentication puts the caller's identity on every request. The TLS
// handshake already required a valid certificate; this checks it again,
// because a keep-alive connection is authenticated only once, at its
// handshake, and could otherwise go on being trusted after its certificate
// expired or its CA left the bundle.
func (s *Server) withAuthentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var chain []*x509.Certificate
		if r.TLS != nil {
			chain = r.TLS.PeerCertificates
		}
		if len(chain) == 0 {
			// Only reachable if the server is misconfigured without
			// client certificates; never treated as anonymous access.
			s.metrics.refused.Inc("no_certificate")
			s.writeError(w, http.StatusUnauthorized, "a client certificate is required")
			return
		}
		id, err := s.peers.VerifyPeer(chain)
		if err != nil {
			// The handshake accepted this certificate, so it has gone
			// stale since. Closing the connection makes the client open a
			// new one with its current certificate, and the header tells
			// it that one retry is safe: nothing has run.
			w.Header().Set("Connection", "close")
			w.Header().Set(mtls.StaleHeader, mtls.StaleValue)
			s.metrics.refused.Inc("stale_certificate")
			s.log.Warn("refused a stale certificate", "error", err, "remote", r.RemoteAddr,
				"path", r.URL.Path, "request_id", requestID(r.Context()))
			s.writeError(w, http.StatusUnauthorized, "this connection's certificate is no longer valid; reconnect")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey, id)))
	})
}

// route is one endpoint and who may call it. Every endpoint is registered
// through this table, so none can exist without a decision about access.
type route struct {
	pattern   string
	anyCaller bool   // any authenticated identity, for the health probes
	roles     []Role // otherwise, the roles allowed
	handle    http.HandlerFunc
}

func (s *Server) routes() []route {
	return []route{
		{pattern: "GET /healthz", anyCaller: true, handle: s.handleHealth},
		{pattern: "GET /readyz", anyCaller: true, handle: s.handleReady},

		{pattern: "POST /v1/scans", roles: []Role{RoleUploader}, handle: s.handleIngest},
		{pattern: "GET /v1/scans/{id}", roles: []Role{RoleReader}, handle: s.handleGetScan},
		{pattern: "GET /v1/findings", roles: []Role{RoleReader}, handle: s.handleListFindings},
		{pattern: "GET /v1/findings/{id}", roles: []Role{RoleReader}, handle: s.handleGetFinding},
		{pattern: "POST /v1/enrichments", roles: []Role{RolePrioritizer}, handle: s.handleEnrich},
		{pattern: "GET /v1/summary", roles: []Role{RoleReader}, handle: s.handleSummary},

		// What the cluster runs. Only its reporter may say; the reporter,
		// which can read every pod spec in the cluster, can read nothing
		// here.
		{pattern: "PUT /v1/inventory", roles: []Role{RoleInventory}, handle: s.handleReportInventory},
		{pattern: "GET /v1/inventory", roles: []Role{RoleReader}, handle: s.handleInventory},

		// The gate: verdicts for image digests (deploy) and for everything
		// open (CI), and the waivers both honor. POST /v1/verdicts only
		// reads, so readers may ask too; the webhook holds gate alone, so
		// it can read nothing else.
		{pattern: "POST /v1/verdicts", roles: []Role{RoleGate, RoleReader}, handle: s.handleVerdicts},
		{pattern: "GET /v1/verdict", roles: []Role{RoleReader}, handle: s.handleVerdict},
		{pattern: "GET /v1/waivers", roles: []Role{RoleReader}, handle: s.handleListWaivers},
		{pattern: "POST /v1/waivers", roles: []Role{RoleWaiverAdmin}, handle: s.handleCreateWaiver},
		{pattern: "POST /v1/waivers/{id}/revoke", roles: []Role{RoleWaiverAdmin}, handle: s.handleRevokeWaiver},
		{pattern: "PUT /v1/waivers/file", roles: []Role{RoleWaiverLoader}, handle: s.handleWaiverFile},
		// Metrics name routes and counts, never callers, findings or
		// images, but they show how the service is used and when it is
		// struggling; that is still worth keeping to the scraper.
		{pattern: "GET /metrics", roles: []Role{RoleMetrics}, handle: s.registry.Handler().ServeHTTP},

		// The audit log names callers, pods and who deployed them, so it
		// has a role of its own rather than being part of reader.
		{pattern: "GET /v1/audit", roles: []Role{RoleAuditor}, handle: s.handleAuditEvents},
		{pattern: "GET /v1/audit/head", roles: []Role{RoleAuditor}, handle: s.handleAuditHead},
	}
}

// authorize lets the request through only if the caller holds a role the
// route allows.
func (s *Server) authorize(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller := Caller(r.Context())
		// The budget comes before the role check and its audit event, so
		// a flood of refused requests cannot become a flood of events.
		// Health probes have no budget: the API's own readiness check
		// shares the strangers' bucket, and a flood there must not make
		// the API look down.
		if !rt.anyCaller && !s.withinBudget(w, r) {
			return
		}
		if !rt.anyCaller && !s.identities.mayCall(caller, rt.roles) {
			s.log.Warn("forbidden", "caller", caller, "route", rt.pattern, "request_id", requestID(r.Context()))
			// An identity trying what it may not do is worth an auditor's
			// attention. The route pattern, not the path: the path is the
			// caller's text. A stale certificate (401, withAuthentication)
			// is not recorded: its identity no longer verifies, and the
			// log records only identities that did.
			s.recordBeside(r, store.Event{Kind: "authz.denied", Subject: rt.pattern, Details: struct {
				Route string `json:"route"`
			}{rt.pattern}})
			s.writeError(w, http.StatusForbidden, fmt.Sprintf("%s may not call %s", caller, rt.pattern))
			return
		}
		rt.handle(w, r)
	})
}

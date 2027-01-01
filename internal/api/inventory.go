package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

// InventoryFreshFor is how long a reporter's inventory counts once it
// stops reporting. The reporter sends one every 30 seconds, so this
// outlasts restarts and brief outages, and when a reporter is gone for
// good its cluster's images fall back to being judged by scan age alone.
const InventoryFreshFor = 10 * time.Minute

// maxInventoryBody fits the largest report store.InventoryReport.Validate
// accepts (TestTheLargestInventoryFitsTheBodyLimit).
const maxInventoryBody = 10 << 20

// handleReportInventory serves PUT /v1/inventory: the reporter's complete
// list of the digests its cluster runs, which replaces its last one. The
// reporter is the caller's verified identity; nothing in the body says
// which cluster it is, so no reporter can overwrite another's list.
func (s *Server) handleReportInventory(w http.ResponseWriter, r *http.Request) {
	var rep store.InventoryReport
	if !s.decodeJSON(w, r, maxInventoryBody, &rep) {
		return
	}
	if err := rep.Validate(); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now().UTC()
	change, err := s.store.ReplaceInventory(r.Context(), Caller(r.Context()), rep, s.actor(r), now)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.metrics.inventoryAt.Set(float64(now.Unix()))
	s.writeJSON(w, http.StatusOK, change)
}

// handleInventory serves GET /v1/inventory?state=&limit=&offset=: the
// digests running now, with each one's latest scan, the ones to rescan
// (unscanned, then stale) first.
func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if state != "" && !slices.Contains(store.InventoryStates, state) {
		s.writeError(w, http.StatusBadRequest, "state must be current, stale or unscanned")
		return
	}
	limit, offset, err := page(q.Get("limit"), q.Get("offset"))
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := s.store.Inventory(r.Context(), s.current(), state, limit, offset)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"images": items, "total": total, "limit": limit, "offset": offset,
		"fresh_for_seconds": int(InventoryFreshFor.Seconds()),
	})
}

// page reads limit and offset the way the findings listing does.
func page(rawLimit, rawOffset string) (limit, offset int, err error) {
	limit = defaultPageSize
	if rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil || v < 1 || v > maxPageSize {
			return 0, 0, fmt.Errorf("limit must be between 1 and %d", maxPageSize)
		}
		limit = v
	}
	if rawOffset != "" {
		v, err := strconv.Atoi(rawOffset)
		if err != nil || v < 0 {
			return 0, 0, errors.New("offset must be zero or more")
		}
		offset = v
	}
	return limit, offset, nil
}

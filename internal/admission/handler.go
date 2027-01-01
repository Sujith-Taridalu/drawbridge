package admission

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// maxReviewBytes bounds an AdmissionReview. etcd refuses objects over
// about 1.5 MiB, so a real pod is far smaller.
const maxReviewBytes = 4 << 20

// Handler serves POST /validate for the kube-apiserver.
type Handler struct {
	Verdicts Verdicts
	Mode     Mode
	Timeout  time.Duration // for the API call; must fit in the webhook's timeoutSeconds
	Log      *slog.Logger
	Metrics  *Metrics // optional; give Verdicts through Metrics.Instrument to time the API calls too
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var review Review
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReviewBytes))
	if err := dec.Decode(&review); err != nil {
		http.Error(w, "not an AdmissionReview", http.StatusBadRequest)
		return
	}
	if review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" ||
		review.Request == nil || review.Request.UID == "" {
		http.Error(w, "expected an admission.k8s.io/v1 AdmissionReview with a request", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.Timeout)
	defer cancel()
	req := review.Request
	d := Decide(ctx, req, h.Verdicts, h.Mode)
	h.Metrics.decided(d, h.Mode)

	// One line per decision. In audit mode this is the record of every pod
	// that would have been denied.
	h.Log.Info("admission",
		"uid", req.UID, "namespace", req.Namespace, "name", req.Name, "operation", req.Operation,
		"sub_resource", req.SubResource, "dry_run", req.DryRun != nil && *req.DryRun,
		"mode", h.Mode, "allowed", d.Response.Allowed, "images", d.Checked, "cached", d.Cached, "reasons", d.Reasons)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(Review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: &d.Response})
}

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Sujith-Taridalu/drawbridge/internal/metrics"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

const reporterID = "spiffe://test.internal/ns/drawbridge-system/sa/drawbridge-inventory"

// inventoryServer is a server on which reporterID holds the inventory
// role and testCaller holds reader, with the registry its metrics go to.
func inventoryServer(t *testing.T, st *fakeStore) (http.Handler, *metrics.Registry) {
	t.Helper()
	reg := metrics.NewRegistry()
	srv, err := New(st, Config{
		Peers: fakePeers{}, Identities: Identities{reporterID: {RoleInventory}, testCaller: {RoleReader}},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return gateNow }, Metrics: reg,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), reg
}

func report(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, as(httptest.NewRequest("PUT", "/v1/inventory", strings.NewReader(body)), reporterID))
	return rec
}

func oneImage(digest string) string {
	return fmt.Sprintf(`{"pods": 3, "unpinned": 1, "images": [{"digest": %q, "repositories": ["ghcr.io/acme/web"],
		"namespaces": ["shop"], "namespace_count": 1, "pods": 2}]}`, digest)
}

// The list is stored under the caller's verified identity, and there is
// no field in the body that could name another reporter.
func TestAnInventoryIsTheCallersOwn(t *testing.T) {
	st := &fakeStore{}
	h, reg := inventoryServer(t, st)
	rec := report(t, h, oneImage(dg("a")))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	if st.reporter != reporterID || st.by.ID != reporterID {
		t.Errorf("stored for %q, recorded against %q; want the caller", st.reporter, st.by.ID)
	}
	if st.inventory == nil || len(st.inventory.Images) != 1 || st.inventory.Images[0].Repositories[0] != "ghcr.io/acme/web" {
		t.Errorf("stored %+v", st.inventory)
	}
	var change store.InventoryChange
	if err := json.Unmarshal(rec.Body.Bytes(), &change); err != nil || change.Running != 1 {
		t.Errorf("answer = %s", rec.Body)
	}
	if rec := report(t, h, `{"reporter": "spiffe://test.internal/other", "pods": 0, "images": []}`); rec.Code != http.StatusBadRequest {
		t.Errorf("a reporter field: status = %d, want 400", rec.Code)
	}

	var out bytes.Buffer
	reg.WriteTo(&out)
	want := "drawbridge_inventory_reported_timestamp_seconds " + strconv.FormatFloat(float64(gateNow.Unix()), 'g', -1, 64)
	if !strings.Contains(out.String(), want) {
		t.Errorf("metrics lack %q", want)
	}
}

func TestAnInventoryIsCheckedBeforeItReplacesTheLastOne(t *testing.T) {
	img := func(fields string) string {
		return `{"pods": 5, "unpinned": 0, "images": [{"digest": "` + dg("a") + `", ` + fields + `}]}`
	}
	ok := `"repositories": ["ghcr.io/acme/web"], "namespaces": ["shop"], "namespace_count": 1, "pods": 1`
	twice := `{"digest": "` + dg("a") + `", ` + ok + `}`
	bad := map[string]string{
		"not JSON":           `{"pods":`,
		"unknown field":      img(ok + `, "image": "x"`),
		"bad digest":         strings.Replace(img(ok), dg("a"), "sha256:ABC", 1),
		"a digest twice":     `{"pods": 5, "images": [` + twice + `,` + twice + `]}`,
		"no pods":            img(`"repositories": [], "namespaces": ["shop"], "namespace_count": 1, "pods": 0`),
		"more pods than all": img(`"repositories": [], "namespaces": ["shop"], "namespace_count": 1, "pods": 6`),
		"no namespace":       img(`"repositories": [], "namespaces": [], "namespace_count": 0, "pods": 1`),
		"bad namespace":      img(`"repositories": [], "namespaces": ["Shop"], "namespace_count": 1, "pods": 1`),
		"count under listed": img(`"repositories": [], "namespaces": ["a", "b"], "namespace_count": 1, "pods": 1`),
		"nine namespaces":    img(`"repositories": [], "namespaces": ["a","b","c","d","e","f","g","h","i"], "namespace_count": 9, "pods": 1`),
		"five repositories":  img(`"repositories": ["a","b","c","d","e"], "namespaces": ["a"], "namespace_count": 1, "pods": 1`),
		"repository with @":  img(`"repositories": ["ghcr.io/acme/web@sha256"], "namespaces": ["a"], "namespace_count": 1, "pods": 1`),
		"control character":  img(`"repositories": ["ghcr.io/acme/\u001b[2Jweb"], "namespaces": ["a"], "namespace_count": 1, "pods": 1`),
		"long repository":    img(`"repositories": ["` + strings.Repeat("a", store.MaxRepositoryLength+1) + `"], "namespaces": ["a"], "namespace_count": 1, "pods": 1`),
		"negative unpinned":  `{"pods": 0, "unpinned": -1, "images": []}`,
	}
	for name, body := range bad {
		st := &fakeStore{}
		h, _ := inventoryServer(t, st)
		if rec := report(t, h, body); rec.Code != http.StatusBadRequest || st.inventory != nil {
			t.Errorf("%s: status = %d, stored = %v (body %s)", name, rec.Code, st.inventory != nil, rec.Body)
		}
	}
	st := &fakeStore{}
	h, _ := inventoryServer(t, st)
	huge := `{"pods": 1, "images": [` + strings.Repeat(`{"digest": "`+dg("a")+`"},`, maxInventoryBody/80) + `]}`
	if rec := report(t, h, huge); rec.Code != http.StatusRequestEntityTooLarge || st.inventory != nil {
		t.Errorf("too large: status = %d", rec.Code)
	}
	// An empty cluster is a report too: nothing runs.
	if rec := report(t, h, `{"pods": 0, "unpinned": 0, "images": []}`); rec.Code != http.StatusOK {
		t.Errorf("empty: status = %d, body %s", rec.Code, rec.Body)
	}
}

// The body limit is not what decides how large a report may be: the
// bounds in store.InventoryReport.Validate are, and the largest report
// they allow must fit.
func TestTheLargestInventoryFitsTheBodyLimit(t *testing.T) {
	rep := store.InventoryReport{Pods: 1_000_000, Unpinned: 1_000_000}
	long := func(c byte, n int) string { return strings.Repeat(string(c), n) }
	for i := range store.MaxRunningImages {
		img := store.RunningImage{Digest: fmt.Sprintf("sha256:%064x", i), NamespaceCount: 1_000_000, Pods: 1_000_000}
		for range store.MaxRepositories {
			img.Repositories = append(img.Repositories, long('r', store.MaxRepositoryLength))
		}
		for range store.MaxNamespaces {
			img.Namespaces = append(img.Namespaces, long('n', 63))
		}
		rep.Images = append(rep.Images, img)
	}
	if err := rep.Validate(); err != nil {
		t.Fatalf("the largest report is not valid: %v", err)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > maxInventoryBody {
		t.Fatalf("the largest valid report is %d bytes; the body limit is %d", len(body), maxInventoryBody)
	}
	t.Logf("largest valid report: %d bytes of %d", len(body), maxInventoryBody)
}

func TestTheInventoryListing(t *testing.T) {
	st := &fakeStore{}
	h, _ := inventoryServer(t, st)
	rec := do(h, "GET", "/v1/inventory?state=stale&limit=10", nil)
	if rec.Code != http.StatusOK || st.invState != "stale" {
		t.Fatalf("status = %d, state %q", rec.Code, st.invState)
	}
	want := store.Current{ScannedSince: gateNow.Add(-7 * 24 * time.Hour), ReportedSince: gateNow.Add(-InventoryFreshFor)}
	if st.invView != want {
		t.Errorf("view = %+v, want %+v", st.invView, want)
	}
	for _, target := range []string{"/v1/inventory?state=running", "/v1/inventory?limit=0", "/v1/inventory?offset=-1"} {
		if rec := do(h, "GET", target, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d", target, rec.Code)
		}
	}
}

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Sujith-Taridalu/drawbridge/internal/inventory"
	"github.com/Sujith-Taridalu/drawbridge/internal/store"
)

// The reporter cuts its report to the API's bounds; if the two drifted, a
// valid cluster would be refused and its inventory would go stale.
func TestTheReportersBoundsAreTheAPIs(t *testing.T) {
	for name, pair := range map[string][2]int{
		"images":            {inventory.MaxImages, store.MaxRunningImages},
		"repositories":      {inventory.MaxRepositories, store.MaxRepositories},
		"repository length": {inventory.MaxRepositoryLength, store.MaxRepositoryLength},
		"namespaces":        {inventory.MaxNamespaces, store.MaxNamespaces},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: the reporter allows %d, the API %d", name, pair[0], pair[1])
		}
	}
}

// Whatever pods the cluster has, the report the reporter makes of them is
// one the API accepts: image references are chosen by whoever creates a
// pod, and one odd one must not stop the whole cluster being reported.
func TestTheAPIAcceptsWhatTheReporterSends(t *testing.T) {
	a := dg("a")
	odd := []string{
		"ghcr.io/acme/\x1b[2J@" + a, strings.Repeat("r", 300) + "@" + a, "ghcr.io/\xff@" + a,
		"web:tag@" + a, "localhost:5000/web@" + a, "busybox", "nginx:1.27", "web@sha256:ABC",
	}
	var pods []inventory.Pod
	for i, ref := range odd {
		pods = append(pods, inventory.Pod{Namespace: fmt.Sprintf("ns-%d", i), Images: []string{ref}})
	}
	for i := range 40 {
		pods = append(pods, inventory.Pod{Namespace: fmt.Sprintf("many-%d", i),
			Images: []string{fmt.Sprintf("repo-%d@%s", i, a), fmt.Sprintf("web@sha256:%064x", i)}})
	}
	rep, err := inventory.Collect(pods)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	st := &fakeStore{}
	h, _ := inventoryServer(t, st)
	if rec := report(t, h, string(body)); rec.Code != http.StatusOK {
		t.Fatalf("the API refused the reporter's report: %d %s", rec.Code, rec.Body)
	}
	if len(st.inventory.Images) != 41 || st.inventory.Unpinned != 3 {
		t.Errorf("stored %d images, %d unpinned", len(st.inventory.Images), st.inventory.Unpinned)
	}

	empty, _ := json.Marshal(must(inventory.Collect(nil)))
	if rec := report(t, h, string(empty)); rec.Code != http.StatusOK {
		t.Errorf("the API refused an empty cluster: %d %s", rec.Code, rec.Body)
	}
}

func must(r inventory.Report, err error) inventory.Report {
	if err != nil {
		panic(err)
	}
	return r
}

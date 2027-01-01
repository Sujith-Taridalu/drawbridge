package inventory

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func TestCollect(t *testing.T) {
	a, b := digest("a"), digest("b")
	pods := []Pod{
		// Two containers of one pod on one digest count one pod.
		{Namespace: "shop", Images: []string{"ghcr.io/acme/web@" + a, "ghcr.io/acme/web:1.2@" + a, "busybox:1.36"}},
		{Namespace: "bank", Images: []string{"localhost:5000/acme/web@" + a, "nginx"}},
		{Namespace: "shop", Images: []string{"registry.example.com/b@" + b}},
	}
	rep, err := Collect(pods)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pods != 3 || rep.Unpinned != 2 || len(rep.Images) != 2 {
		t.Fatalf("report = %+v", rep)
	}
	got := rep.Images[0]
	if got.Digest != a || got.Pods != 2 || got.NamespaceCount != 2 ||
		!slices.Equal(got.Namespaces, []string{"bank", "shop"}) ||
		!slices.Equal(got.Repositories, []string{"ghcr.io/acme/web", "localhost:5000/acme/web"}) {
		t.Errorf("a = %+v", got)
	}
	if rep.Images[1].Digest != b || rep.Images[1].Repositories[0] != "registry.example.com/b" {
		t.Errorf("b = %+v", rep.Images[1])
	}
	// Sorted, so the same cluster always makes the same report.
	again, _ := Collect(slices.Clone(pods))
	if fmt.Sprint(again) != fmt.Sprint(rep) {
		t.Error("the report depends on the order of the listing")
	}
}

func TestCollectKeepsAFewOfEach(t *testing.T) {
	a := digest("a")
	var pods []Pod
	for i := range 12 {
		pods = append(pods, Pod{Namespace: fmt.Sprintf("ns-%02d", i), Images: []string{fmt.Sprintf("r%02d@%s", i, a)}})
	}
	rep, err := Collect(pods)
	if err != nil {
		t.Fatal(err)
	}
	img := rep.Images[0]
	if len(img.Namespaces) != MaxNamespaces || img.NamespaceCount != 12 || len(img.Repositories) != MaxRepositories || img.Pods != 12 {
		t.Errorf("image = %+v", img)
	}
}

// A name the API would refuse is left out, not sent: a pod whose image
// reference is odd must not stop the cluster from being reported. The
// digest is kept.
func TestAnOddNameIsLeftOut(t *testing.T) {
	a := digest("a")
	for _, ref := range []string{
		"ghcr.io/acme/\x1b[2J@" + a,
		strings.Repeat("r", MaxRepositoryLength+1) + "@" + a,
		"ghcr.io/\xff@" + a,
	} {
		rep, err := Collect([]Pod{{Namespace: "shop", Images: []string{ref}}})
		if err != nil || len(rep.Images) != 1 || rep.Images[0].Digest != a || len(rep.Images[0].Repositories) != 0 {
			t.Errorf("%q: %+v, %v", ref, rep, err)
		}
	}
	// Not a digest reference at all: counted as unpinned, never as a digest.
	for _, ref := range []string{"web@sha256:ABC", "web@sha512:" + strings.Repeat("a", 128), "web@" + a + " "} {
		rep, _ := Collect([]Pod{{Namespace: "shop", Images: []string{ref}}})
		if len(rep.Images) != 0 || rep.Unpinned != 1 {
			t.Errorf("%q: %+v", ref, rep)
		}
	}
}

func TestCollectRefusesWhatItCannotReportWhole(t *testing.T) {
	var pods []Pod
	for i := range MaxImages + 1 {
		pods = append(pods, Pod{Namespace: "shop", Images: []string{fmt.Sprintf("web@sha256:%064x", i)}})
	}
	if _, err := Collect(pods); err == nil || !strings.Contains(err.Error(), "not reporting a part") {
		t.Errorf("too many digests: %v", err)
	}
	if _, err := Collect([]Pod{{Namespace: "", Images: []string{"web@" + digest("a")}}}); err == nil {
		t.Error("a pod without a namespace was reported")
	}
}

func TestAnEmptyClusterIsAReport(t *testing.T) {
	rep, err := Collect(nil)
	if err != nil || rep.Images == nil || len(rep.Images) != 0 {
		t.Errorf("empty = %+v, %v", rep, err)
	}
}

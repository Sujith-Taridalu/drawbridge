package inventory

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Sujith-Taridalu/drawbridge/internal/admission"
)

// The API's bounds on a report (internal/store, InventoryReport.Validate);
// TestTheReportersBoundsAreTheAPIs in internal/api keeps them equal.
const (
	MaxImages           = 5000
	MaxRepositories     = 4
	MaxRepositoryLength = 255
	MaxNamespaces       = 8
)

// Image is one running digest, as the API receives it.
type Image struct {
	Digest         string   `json:"digest"`
	Repositories   []string `json:"repositories"`
	Namespaces     []string `json:"namespaces"`
	NamespaceCount int      `json:"namespace_count"`
	Pods           int      `json:"pods"`
}

// Report is the complete list of what the cluster runs.
type Report struct {
	Pods     int     `json:"pods"`
	Unpinned int     `json:"unpinned"`
	Images   []Image `json:"images"`
}

var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// Collect turns a pod listing into a report. A digest is what the gate
// judges: the one an image reference pins (admission.Digest). References
// by tag are only counted; nothing says which digest they ran.
//
// Image references are text whoever created the pod chose, so a name the
// API would refuse is left out rather than sent: one odd pod must not stop
// the whole cluster from being reported. The digest itself has already
// passed the gate's pattern.
func Collect(pods []Pod) (Report, error) {
	type seen struct {
		repos, namespaces map[string]bool
		pods              int
	}
	byDigest := map[string]*seen{}
	rep := Report{Pods: len(pods), Images: []Image{}}
	for _, p := range pods {
		if !namespaceName.MatchString(p.Namespace) {
			return Report{}, errors.New("a pod in the listing has no valid namespace; not reporting")
		}
		counted := map[string]bool{} // a pod counts once per digest, whatever its containers
		for _, ref := range p.Images {
			d, ok := admission.Digest(ref)
			if !ok {
				rep.Unpinned++
				continue
			}
			s := byDigest[d]
			if s == nil {
				s = &seen{repos: map[string]bool{}, namespaces: map[string]bool{}}
				byDigest[d] = s
			}
			if repo := repository(ref); validRepository(repo) {
				s.repos[repo] = true
			}
			s.namespaces[p.Namespace] = true
			if !counted[d] {
				counted[d] = true
				s.pods++
			}
		}
	}
	if len(byDigest) > MaxImages {
		return Report{}, fmt.Errorf("the cluster runs %d distinct digests, more than the %d a report may list; not reporting a part of them",
			len(byDigest), MaxImages)
	}
	for _, d := range slices.Sorted(maps.Keys(byDigest)) {
		s := byDigest[d]
		repos := slices.Sorted(maps.Keys(s.repos))
		namespaces := slices.Sorted(maps.Keys(s.namespaces))
		rep.Images = append(rep.Images, Image{
			Digest:         d,
			Repositories:   repos[:min(len(repos), MaxRepositories)],
			Namespaces:     namespaces[:min(len(namespaces), MaxNamespaces)],
			NamespaceCount: len(namespaces),
			Pods:           s.pods,
		})
	}
	return rep, nil
}

// repository is the name part of a reference: without @digest, and without
// a tag (a colon after the last slash; one before it is a registry port).
func repository(ref string) string {
	name, _, _ := strings.Cut(ref, "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return name
}

// validRepository is the API's rule (store.ValidRepository).
func validRepository(name string) bool {
	return name != "" && len(name) <= MaxRepositoryLength && utf8.ValidString(name) &&
		!strings.Contains(name, "@") && strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) < 0
}

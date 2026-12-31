// Package admission is the deploy gate's Kubernetes side: it reads an
// AdmissionReview for a pod, finds every image the pod would run, and asks
// Drawbridge whether each may run. The policy itself lives in the API; this
// package only extracts images, refuses tags, and turns the API's verdicts
// into an admission response.
//
// The AdmissionReview types are written out here instead of importing
// k8s.io/api: the webhook reads about ten fields of a stable (v1) API, and
// the Kubernetes modules would bring dozens of dependencies for that.
package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Review is admission.k8s.io/v1 AdmissionReview, the parts we use.
type Review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *Request  `json:"request,omitempty"`
	Response   *Response `json:"response,omitempty"`
}

// Request is the object being admitted.
type Request struct {
	UID         string          `json:"uid"`
	Kind        GroupKind       `json:"kind"`
	SubResource string          `json:"subResource,omitempty"`
	Namespace   string          `json:"namespace"`
	Name        string          `json:"name,omitempty"`
	Operation   string          `json:"operation"`
	DryRun      *bool           `json:"dryRun,omitempty"`
	UserInfo    UserInfo        `json:"userInfo"`
	Object      json.RawMessage `json:"object"`
	OldObject   json.RawMessage `json:"oldObject,omitempty"`
}

// UserInfo is who made the request, as the kube-apiserver authenticated
// them.
type UserInfo struct {
	Username string `json:"username"`
}

// GroupKind is the request's kind (group "" and kind "Pod" for pods).
type GroupKind struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

// Response is the answer. UID must echo the request's.
type Response struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Status           *Status           `json:"status,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
}

// Status explains a denial; kubectl prints Message.
type Status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// pod is the part of a Pod that names images. A pods/ephemeralcontainers
// request carries the whole Pod too, so one shape covers both.
type pod struct {
	Spec struct {
		InitContainers      []container `json:"initContainers"`
		Containers          []container `json:"containers"`
		EphemeralContainers []container `json:"ephemeralContainers"`
	} `json:"spec"`
}

type container struct {
	Image string `json:"image"`
}

// Image is one image reference and where in the pod it came from.
type Image struct {
	Field string // e.g. spec.initContainers[0].image, as kubectl users see it
	Ref   string
}

// Images lists every image a pod would run: init, regular and ephemeral
// containers. Missing any one of these would let a pod run an unchecked
// image through it.
func Images(object json.RawMessage) ([]Image, error) {
	var p pod
	if err := json.Unmarshal(object, &p); err != nil {
		return nil, fmt.Errorf("the object is not a pod: %w", err)
	}
	var out []Image
	add := func(field string, cs []container) {
		for i, c := range cs {
			out = append(out, Image{Field: fmt.Sprintf("spec.%s[%d].image", field, i), Ref: c.Image})
		}
	}
	add("initContainers", p.Spec.InitContainers)
	add("containers", p.Spec.Containers)
	add("ephemeralContainers", p.Spec.EphemeralContainers)
	return out, nil
}

// byDigest is a reference that pins a manifest digest. A name:tag@digest
// reference is accepted: the runtime pulls the digest and ignores the tag.
var byDigest = regexp.MustCompile(`^[^@\s]+@(sha256:[0-9a-f]{64})$`)

// Digest returns the manifest digest an image reference pins, or false
// for a reference by tag (or by nothing, which means "latest").
func Digest(ref string) (string, bool) {
	m := byDigest.FindStringSubmatch(ref)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Verdict is the API's answer for one digest, the fields the webhook uses.
type Verdict struct {
	Digest  string   `json:"digest"`
	Allowed bool     `json:"allowed"`
	Reasons []string `json:"reasons"`

	// Set by Cache when the API could not answer and this verdict was
	// kept from an earlier answer, Age ago.
	Cached bool          `json:"-"`
	Age    time.Duration `json:"-"`
}

// Verdicts is where verdicts come from: the Drawbridge API in production,
// a fake in tests.
type Verdicts interface {
	Verdicts(ctx context.Context, digests []string, about Admission) (map[string]Verdict, error)
}

// Admission says which admission a verdict request is for, so that the API
// records each denial in its audit log with the pod and who deployed it.
type Admission struct {
	UID       string `json:"uid"` // the AdmissionReview's, also in the API server's audit log
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	User      string `json:"user"`
	Operation string `json:"operation"`
	DryRun    bool   `json:"dry_run"`
	Mode      Mode   `json:"mode"`
}

// maxUser is the API's limit on the deploying user's name.
const maxUser = 256

// admissionOf describes req for the API. The username is the
// authenticator's text: control characters become "?" and a long one is
// cut, so that an odd name cannot make the API refuse the question, which
// would deny the pod as "could not decide".
func admissionOf(req *Request, mode Mode) Admission {
	user := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(req.UserInfo.Username, "?"))
	return Admission{UID: req.UID, Namespace: req.Namespace, Name: req.Name, User: truncate(user, maxUser),
		Operation: req.Operation, DryRun: req.DryRun != nil && *req.DryRun, Mode: mode}
}

// Mode is how the webhook acts on a bad pod.
type Mode string

const (
	// Enforce denies the pod.
	Enforce Mode = "enforce"
	// Audit admits the pod with a warning, and records that it would
	// have been denied. It is the rollout mode, and the break-glass.
	Audit Mode = "audit"
)

// maxDigests matches the API's limit for one verdict request.
const maxDigests = 64

// Limits on what reaches the person deploying: Kubernetes truncates
// warnings over 256 characters, and long messages help nobody.
const (
	maxWarnings   = 10
	maxWarningLen = 256
	maxMessageLen = 4000
)

// Decision is what the webhook decided, for its response and its log.
type Decision struct {
	Response Response
	Reasons  []string
	Checked  int
	Cached   int           // images decided from the webhook's cache because the API could not answer
	CacheAge time.Duration // the oldest cached verdict used
}

// Decide answers one admission request.
func Decide(ctx context.Context, req *Request, src Verdicts, mode Mode) Decision {
	d := Decision{Response: Response{UID: req.UID, Allowed: true}}

	// The webhook configuration sends only pods. Anything else is a
	// configuration mistake, and refusing it would break more than it
	// protects, so it is admitted and said so.
	if req.Kind.Group != "" || req.Kind.Kind != "Pod" {
		d.Response.Warnings = []string{"drawbridge: not a pod, not checked"}
		return d
	}
	if req.Operation != "CREATE" && req.Operation != "UPDATE" {
		return d
	}

	j := podReasons(ctx, req.Object, alreadyAdmitted(req), src, admissionOf(req, mode))
	reasons := j.reasons
	d.Reasons, d.Checked, d.Cached, d.CacheAge = j.reasons, j.checked, j.cached, j.age
	switch {
	case len(reasons) == 0:
		d.Response.AuditAnnotations = map[string]string{"decision": "allow"}
	case mode == Audit:
		d.Response.AuditAnnotations = map[string]string{"decision": "would-deny", "mode": "audit",
			"reasons": truncate(strings.Join(reasons, "; "), maxMessageLen)}
		for i, r := range reasons {
			if i == maxWarnings {
				d.Response.Warnings = append(d.Response.Warnings,
					fmt.Sprintf("drawbridge (audit mode): and %d more", len(reasons)-maxWarnings))
				break
			}
			d.Response.Warnings = append(d.Response.Warnings, truncate("drawbridge (audit mode, would deny): "+r, maxWarningLen))
		}
	default:
		d.Response.Allowed = false
		d.Response.Status = &Status{Code: 403, Message: truncate("drawbridge: "+strings.Join(reasons, "; "), maxMessageLen)}
		d.Response.AuditAnnotations = map[string]string{"decision": "deny"}
	}
	// Said to the deployer and written to the API server's audit log: the
	// API recorded nothing about this admission, so the Kubernetes audit
	// log is where it is found.
	if d.Cached > 0 {
		d.Response.AuditAnnotations["verdicts"] = "cache"
		d.Response.Warnings = append([]string{fmt.Sprintf(
			"drawbridge: the Drawbridge API could not answer; %d image(s) decided from verdicts up to %ds old",
			d.Cached, int(d.CacheAge.Round(time.Second)/time.Second))}, d.Response.Warnings...)
	}
	return d
}

// alreadyAdmitted lists the images an UPDATE leaves as they were. They were
// judged when the pod was created; judging them again would let a stale
// scan block a label change or a controller removing a finalizer, which
// can leave a pod stuck terminating. A pod's running images are not
// re-evaluated after admission (see the threat model).
func alreadyAdmitted(req *Request) map[string]bool {
	if req.Operation != "UPDATE" || len(req.OldObject) == 0 {
		return nil
	}
	old, err := Images(req.OldObject)
	if err != nil {
		return nil // judge every image
	}
	known := make(map[string]bool, len(old))
	for _, img := range old {
		known[img.Ref] = true
	}
	return known
}

// judgement is what podReasons found.
type judgement struct {
	reasons []string
	checked int
	cached  int           // images decided from cached verdicts
	age     time.Duration // the oldest of those
}

// podReasons says why the pod may not run, if it may not.
func podReasons(ctx context.Context, object json.RawMessage, known map[string]bool, src Verdicts, about Admission) judgement {
	all, err := Images(object)
	if err != nil {
		return judgement{reasons: []string{"could not decide: " + err.Error()}}
	}
	var reasons []string
	var images []Image
	for _, img := range all {
		if !known[img.Ref] {
			images = append(images, img)
		}
	}
	// Tags first: they need no lookup, and a tag is wrong whatever the
	// image is. A tag can be moved to other content after it was checked.
	var digests []string
	seen := map[string]bool{}
	pinned := make([]string, len(images))
	for i, img := range images {
		d, ok := Digest(img.Ref)
		if !ok {
			reasons = append(reasons, fmt.Sprintf("%s: %s is referenced by tag; use a digest (name@sha256:...)", img.Field, img.Ref))
			continue
		}
		pinned[i] = d
		if !seen[d] {
			seen[d] = true
			digests = append(digests, d)
		}
	}
	j := judgement{checked: len(images)}
	if len(digests) == 0 {
		j.reasons = reasons
		return j
	}
	if len(digests) > maxDigests {
		j.reasons = append(reasons, fmt.Sprintf("the pod names %d distinct images; the limit is %d", len(digests), maxDigests))
		return j
	}

	verdicts, err := src.Verdicts(ctx, digests, about)
	if err != nil {
		// Not a policy denial: nobody could judge the pod. In enforce mode
		// this still denies (fail closed); the message says why.
		j.reasons = append(reasons, "could not decide: "+err.Error())
		return j
	}
	for i, img := range images {
		if pinned[i] == "" {
			continue
		}
		v, ok := verdicts[pinned[i]]
		if ok && v.Cached {
			j.cached++
			j.age = max(j.age, v.Age)
		}
		switch {
		case !ok:
			reasons = append(reasons, fmt.Sprintf("%s: could not decide: Drawbridge returned no verdict for %s", img.Field, short(pinned[i])))
		case !v.Allowed:
			reasons = append(reasons, fmt.Sprintf("%s (%s): %s", img.Field, short(pinned[i]), strings.Join(v.Reasons, "; ")))
		}
	}
	j.reasons = reasons
	return j
}

// short shortens a digest for messages: sha256:93b4f29a83bd.
func short(digest string) string {
	if len(digest) > 19 {
		return digest[:19]
	}
	return digest
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	cut := n - len("…")
	for cut > 0 && !utf8RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

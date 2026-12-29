// Package parser turns raw scanner reports into normalized findings.
//
// Each scanner gets one file with one function. Adding a scanner means
// writing that function and adding one line to the registry below; nothing
// else in the system changes.
package parser

import (
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// Options carries hints from the uploader that a report cannot supply itself.
type Options struct {
	// DeclaredAsset names the scanned asset for formats that omit it when
	// there is nothing to report. A SonarQube export with zero issues does
	// not say which project it covers, and without that we could not mark
	// the project's old findings as resolved.
	DeclaredAsset string

	// Scanners lists the Trivy scanners that produced the report, as given
	// to trivy's --scanners flag (vuln, misconfig, secret, license). Trivy's
	// JSON does not record them, so the uploader has to. Other formats
	// always cover the same kinds and refuse this option.
	Scanners []string

	// Digest is the image's registry manifest digest (sha256:...), for Trivy
	// scans of a local image or OCI layout, whose report holds only the
	// config digest. It is what a deploy references and what gets signed.
	Digest string
}

// Func parses one report. It reads from an io.Reader rather than a byte
// slice so large reports can be processed as a stream.
type Func func(r io.Reader, opts Options) (finding.ScanResult, error)

// ErrPartial means the report is only part of the scanner's output.
// Ingesting it would wrongly resolve every finding that is missing from it,
// so parsers refuse instead.
var ErrPartial = errors.New("report is partial")

var registry = map[string]Func{
	"trivy":     ParseTrivy,
	"sonarqube": ParseSonarQube,
	"nessus":    ParseNessus,
}

// refuseTrivyOptions rejects options that only Trivy reports use. Ignoring
// them would let a caller believe it had changed something.
func refuseTrivyOptions(format string, opts Options) error {
	if len(opts.Scanners) > 0 {
		return fmt.Errorf("%s: ?scanners= applies only to trivy reports", format)
	}
	if opts.Digest != "" {
		return fmt.Errorf("%s: ?digest= applies only to trivy image reports", format)
	}
	return nil
}

// For returns the parser for a scanner name.
func For(source string) (Func, bool) {
	f, ok := registry[source]
	return f, ok
}

// Sources lists the supported scanner names in a stable order.
func Sources() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

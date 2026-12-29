// Package parser turns raw scanner reports into normalized findings.
//
// Each scanner gets one file with one function. Adding a scanner means
// writing that function and adding one line to the registry below; nothing
// else in the system changes.
package parser

import (
	"errors"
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

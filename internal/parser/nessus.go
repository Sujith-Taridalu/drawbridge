package parser

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Sujith-Taridalu/drawbridge/internal/finding"
)

// nessusHost mirrors one <ReportHost> element of a .nessus (v2) export.
type nessusHost struct {
	Name string `xml:"name,attr"`
	Tags []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"HostProperties>tag"`
	Items []struct {
		Port       int      `xml:"port,attr"`
		Protocol   string   `xml:"protocol,attr"`
		Severity   int      `xml:"severity,attr"`
		PluginID   string   `xml:"pluginID,attr"`
		PluginName string   `xml:"pluginName,attr"`
		Synopsis   string   `xml:"synopsis"`
		CVSS3      string   `xml:"cvss3_base_score"`
		CVSS2      string   `xml:"cvss_base_score"`
		CVEs       []string `xml:"cve"`
	} `xml:"ReportItem"`
}

// ParseNessus reads a Tenable Nessus .nessus (v2 XML) export.
//
// These files can run to hundreds of megabytes, so the parser walks the XML
// token by token and decodes one host at a time instead of loading the whole
// document. Go's encoding/xml never fetches external entities or DTDs, so
// the classic XXE attack against XML parsers does not apply here.
func ParseNessus(r io.Reader, opts Options) (finding.ScanResult, error) {
	if err := refuseTrivyOptions("nessus", opts); err != nil {
		return finding.ScanResult{}, err
	}
	var (
		// A host scan reports vulnerabilities and nothing else.
		out      = finding.ScanResult{Covered: []finding.Kind{finding.KindVulnerability}}
		sawRoot  bool
		seenHost = make(map[string]bool)
	)
	dec := xml.NewDecoder(r)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return finding.ScanResult{}, fmt.Errorf("nessus: invalid XML: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "NessusClientData_v2":
			sawRoot = true
		case "ReportHost":
			var h nessusHost
			if err := dec.DecodeElement(&h, &start); err != nil {
				return finding.ScanResult{}, fmt.Errorf("nessus: invalid ReportHost: %w", err)
			}
			host := nessusHostName(h)
			if host == "" {
				return finding.ScanResult{}, errors.New("nessus: ReportHost without a name")
			}
			if !seenHost[host] {
				seenHost[host] = true
				out.Assets = append(out.Assets, finding.Asset{Type: finding.AssetHost, Name: host})
			}
			out.Findings = append(out.Findings, nessusFindings(host, h)...)
		}
	}
	if !sawRoot {
		return finding.ScanResult{}, errors.New("nessus: not a .nessus v2 file (no NessusClientData_v2 element)")
	}
	return out, nil
}

// nessusHostName prefers the fully qualified name over the scan target,
// which is often a bare IP address that changes with DHCP.
func nessusHostName(h nessusHost) string {
	name := h.Name
	for _, t := range h.Tags {
		if t.Name == "host-fqdn" && strings.TrimSpace(t.Value) != "" {
			name = t.Value
		}
	}
	return strings.ToLower(strings.TrimSpace(name))
}

func nessusFindings(host string, h nessusHost) []finding.Finding {
	var out []finding.Finding
	for _, it := range h.Items {
		// Severity 0 is informational: port scans, OS detection and so on.
		// A single host produces dozens of these and none is actionable.
		if it.Severity < 1 || it.PluginID == "" {
			continue
		}
		out = append(out, finding.Finding{
			Kind:      finding.KindVulnerability,
			AssetType: finding.AssetHost,
			Asset:     host,
			// One plugin can cover many CVEs, so the plugin is the identity
			// and the CVE list is carried alongside for enrichment.
			VulnID:      "NESSUS-" + it.PluginID,
			CVEs:        it.CVEs,
			Component:   strconv.Itoa(it.Port) + "/" + it.Protocol,
			Title:       it.PluginName,
			Description: it.Synopsis,
			Severity:    nessusSeverity(it.Severity),
			CVSS:        nessusCVSS(it.CVSS3, it.CVSS2),
		})
	}
	return out
}

func nessusSeverity(n int) finding.Severity {
	switch {
	case n >= 4:
		return finding.Critical
	case n == 3:
		return finding.High
	case n == 2:
		return finding.Medium
	default:
		return finding.Low
	}
}

// nessusCVSS prefers the CVSS v3 score and falls back to v2.
func nessusCVSS(v3, v2 string) *float64 {
	for _, s := range []string{v3, v2} {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && f >= 0 && f <= 10 {
			return &f
		}
	}
	return nil
}

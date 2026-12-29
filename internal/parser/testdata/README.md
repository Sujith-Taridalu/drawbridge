# Real scanner output

The files here are trimmed output of real scanner runs. They exist because
the hand-written files in `samples/` encode what their author believed the
format to be, and real output disagreed in ways that mattered. Each file
keeps the scanner's structure and field values unchanged; only whole
findings and bulky reference fields were removed.

| File | Made with | Trimmed to |
|---|---|---|
| `trivy-image-nginx-1.25.json` | Trivy 0.77.0, `trivy image --format json nginx:1.25` | 6 of 987 vulnerabilities; `Packages`, `Layers`, `References` and similar removed |
| `trivy-image-oci-layout.json` | Trivy 0.77.0, `trivy image --input oci` over the unpacked OCI tarball of this repository's own image | `ReportID`, `ArtifactID`, `Packages` and the image config removed |
| `trivy-fs-secrets.json` | Trivy 0.77.0, `trivy fs --format json .` over a throwaway directory holding a randomly generated fake AWS key | `ReportID` and `ArtifactID` removed |
| `trivy-config.json` | Trivy 0.77.0, `trivy config --format json .` over the same directory (one Dockerfile, one Kubernetes Deployment) | 3 of 22 failed checks; `References` and `CauseMetadata.Code` removed |

Trivy masks matched secrets with asterisks in its JSON output, so
`trivy-fs-secrets.json` contains no key material, fake or otherwise.
`MisconfSummary` counts still describe the untrimmed report; the parser
does not read them.

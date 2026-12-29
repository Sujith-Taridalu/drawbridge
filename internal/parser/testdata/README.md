# Real scanner output

The files here are trimmed output of real scanner runs. They exist because
the hand-written files in `samples/` encode what their author believed the
format to be, and real output disagreed in ways that mattered. Each file
keeps the scanner's structure and field values unchanged; only whole
findings and bulky reference fields were removed.

| File | Made with | Trimmed to |
|---|---|---|
| `trivy-image-nginx-1.25.json` | Trivy 0.77.0, `trivy image --format json nginx:1.25` | 6 of 987 vulnerabilities; `Packages`, `Layers`, `References` and similar removed |

"""Load test of a running Drawbridge API, as the development identities.

"make loadtest" runs it against a fresh API on an empty database
(scripts/loadtest/run.sh). By hand, with an API already running on an
empty database and the CLI pointed at it (. scripts/dev-env.sh), from the
repository root:

    python3 -I scripts/loadtest/loadtest.py

It talks to the API only, like every other client: uploads through the
CLI, verdicts and listings through vegeta, and /metrics with the
development Prometheus certificate. Results go to .loadtest/results.json
and .loadtest/results.md; docs/LOADTEST.md records a run and what it
showed.

Phases, each building on the last:
  1. seed: 64 images with 300 findings each (19,200 findings)
  2. ingest: three new 10,000-finding images, then the first one again
     (nothing new), three times; about 50,000 findings in all
  3. listings and verdicts at about 50,000 findings
  4. ingest: three new 50,000-finding images, then the first one again
  5. listings and verdicts at about 200,000 findings
"""

import argparse
import hashlib
import json
import os
import ssl
import statistics
import subprocess
import sys
import time
import urllib.request

IMAGES = 64
PER_IMAGE = 300
RATES = [50, 100, 200, 400]
VERDICT_SECONDS = 20
LISTING_RATE, LISTING_SECONDS = 5, 15
REGISTRY = "registry.example/load"
LISTINGS = {
    "default (current images only)": "",
    "every image (stale=include)": "stale=include",
    "critical only": "severity=critical",
    "page at offset 40,000": "offset=40000&stale=include",
}
# (step, findings per image, label, uploads of an unchanged image)
INGESTS = ((2, 10_000, "10k", 3), (4, 50_000, "50k", 1))
OUT = ".loadtest"  # under the current directory; gitignored
FENCE = chr(96) * 3  # a Markdown code fence


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit(f"loadtest: {name} is not set; run . scripts/dev-env.sh first")
    return value


def digest_for(label: str) -> str:
    """A made-up but valid image digest, the same for the same label."""
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def fraction(*parts: object) -> float:
    """A number in [0, 1) that is always the same for the same parts, so
    every run uploads identical data and runs can be compared. Derived
    from SHA-256; not random, and not meant to be."""
    digest = hashlib.sha256("/".join(map(str, parts)).encode()).digest()
    return int.from_bytes(digest[:8], "big") / 2**64


def severity(x: float) -> str:
    """Skewed the way real images are: 40% low, 35% medium, 20% high,
    5% critical."""
    for limit, name in ((0.40, "LOW"), (0.75, "MEDIUM"), (0.95, "HIGH")):
        if x < limit:
            return name
    return "CRITICAL"


def trivy_report(n: int, label: str) -> dict:
    """A Trivy image report with n distinct vulnerabilities."""
    vulns = []
    for i in range(n):
        vulns.append({
            "VulnerabilityID": f"CVE-{2015 + i % 12}-{100000 + i}",
            "PkgName": f"pkg{i % 2000}",
            "InstalledVersion": f"1.{i % 50}.0",
            "FixedVersion": f"1.{i % 50}.1" if i % 3 else "",
            "Severity": severity(fraction(label, i, "severity")),
            "Title": f"load-test vulnerability {i}",
            "CVSS": {"nvd": {"V3Score": round(2 + 8 * fraction(label, i, "cvss"), 1)}},
        })
    return {"SchemaVersion": 2, "ArtifactName": f"{REGISTRY}/{label}", "ArtifactType": "container_image",
            "Results": [{"Target": f"{label} (debian 13)", "Class": "os-pkgs", "Type": "debian",
                         "Vulnerabilities": vulns}]}


def verdict_bodies(digests: list[str], per: int, count: int = 32) -> list[dict]:
    """Request bodies that ask about different images in turn: body i
    starts at image i * per and takes the next per images."""
    return [{"digests": [digests[(i * per + k) % len(digests)] for k in range(per)]} for i in range(count)]


def parse_metrics(text: str) -> dict:
    """The samples this report keeps: database pool waits and the ingest
    histogram's sums and counts."""
    keep = ("drawbridge_db_", "drawbridge_ingest_duration_seconds_sum", "drawbridge_ingest_duration_seconds_count")
    return {line.split(" ")[0]: float(line.split(" ")[1]) for line in text.splitlines() if line.startswith(keep)}


class Run:
    def __init__(self, out: str):
        self.out = out
        self.results: dict = {"machine": machine(), "ingests": [], "listings": [], "verdicts": [], "metrics": {}}
        self.digests: list[str] = []
        os.makedirs(os.path.join(out, "reports"), exist_ok=True)

    def report_file(self, n: int, label: str) -> str:
        path = os.path.join(self.out, "reports", f"{label}-{n}.json")
        if not os.path.exists(path):
            with open(path, "w") as f:
                json.dump(trivy_report(n, label), f)
        return path

    def upload(self, n: int, label: str, digest: str, phase: str, key: str) -> float:
        path = self.report_file(n, label)
        start = time.monotonic()
        done = subprocess.run(
            ["drawbridge", "upload", "--source", "trivy", "--scanners", "vuln,secret",
             "--digest", digest, "--idempotency-key", key, path],
            capture_output=True, text=True)
        seconds = time.monotonic() - start
        if done.returncode != 0:
            sys.exit(f"loadtest: upload of {label} failed: {done.stdout}{done.stderr}")
        self.results["ingests"].append({"phase": phase, "findings": n, "seconds": round(seconds, 3),
                                        "summary": done.stdout.strip().splitlines()[-1]})
        return seconds

    def open_findings(self) -> int:
        done = subprocess.run(["drawbridge", "summary"], capture_output=True, text=True, check=True)
        for line in done.stdout.splitlines():
            if line.startswith("open:"):
                return int(line.split()[1])
        sys.exit(f"loadtest: no open count in: {done.stdout}")

    def vegeta(self, targets: str, rate: int, seconds: int, *, as_gate: bool = False) -> dict:
        # Verdicts go as the gate (run.sh gives this identity the gate role
        # in its own copy of the identities file), within the gate's budget.
        cert, key = ((".dev-pki/loadgate.pem", ".dev-pki/loadgate-key.pem") if as_gate
                     else (env("DRAWBRIDGE_SVID_CERT"), env("DRAWBRIDGE_SVID_KEY")))
        attack = subprocess.run(
            ["vegeta", "attack", "-targets", targets, "-rate", str(rate), "-duration", f"{seconds}s",
             "-timeout", "10s", "-cert", cert, "-key", key, "-root-certs", env("DRAWBRIDGE_SVID_BUNDLE")],
            capture_output=True, check=True)
        report = subprocess.run(["vegeta", "report", "-type", "json"], input=attack.stdout,
                                capture_output=True, check=True)
        r = json.loads(report.stdout)
        lat = r["latencies"]

        def ms(ns: float) -> float:
            return round(ns / 1e6, 1)

        return {"rate": rate, "requests": r["requests"], "throughput": round(r["throughput"], 1),
                "success": round(r["success"], 4), "codes": r["status_codes"],
                "bytes_in_mean": round(r["bytes_in"]["mean"]),
                "p50_ms": ms(lat["50th"]), "p95_ms": ms(lat["95th"]), "p99_ms": ms(lat["99th"]),
                "max_ms": ms(lat["max"]), "errors": r.get("errors") or []}

    def listings(self, at: str) -> None:
        base = env("DRAWBRIDGE_API_URL")
        for name, query in LISTINGS.items():
            path = os.path.join(self.out, "listing.txt")
            with open(path, "w") as f:
                f.write(f"GET {base}/v1/findings{'?' + query if query else ''}\n\n")
            row = self.vegeta(path, LISTING_RATE, LISTING_SECONDS)
            row.update({"at": at, "listing": name})
            self.results["listings"].append(row)
            print(f"  listing {name}: p50 {row['p50_ms']} ms, p99 {row['p99_ms']} ms", flush=True)

    def verdicts(self, at: str) -> None:
        base = env("DRAWBRIDGE_API_URL")
        for per in (1, 64):
            path = os.path.join(self.out, f"verdicts-{per}.txt")
            with open(path, "w") as t:
                for i, request in enumerate(verdict_bodies(self.digests, per)):
                    body = os.path.join(self.out, f"verdicts-{per}-{i}.json")
                    with open(body, "w") as b:
                        json.dump(request, b)
                    t.write(f"POST {base}/v1/verdicts\nContent-Type: application/json\n@{body}\n\n")
            for rate in RATES:
                row = self.vegeta(path, rate, VERDICT_SECONDS, as_gate=True)
                row.update({"at": at, "digests": per})
                self.results["verdicts"].append(row)
                print(f"  verdicts x{per} at {rate}/s: p50 {row['p50_ms']} ms, p99 {row['p99_ms']} ms, "
                      f"success {row['success']:.2%}", flush=True)

    def scrape(self) -> dict:
        """The API's own view: database pool waits and the ingest histogram."""
        ctx = ssl.create_default_context(cafile=env("DRAWBRIDGE_SVID_BUNDLE"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(".dev-pki/prometheus.pem", ".dev-pki/prometheus-key.pem")
        with urllib.request.urlopen(env("DRAWBRIDGE_API_URL") + "/metrics", context=ctx, timeout=10) as resp:
            return parse_metrics(resp.read().decode())

    def go(self) -> None:
        t0 = time.monotonic()
        print("1. seed", flush=True)
        for i in range(IMAGES):
            label = f"seed-{i:02d}"
            self.digests.append(digest_for(label))
            self.upload(PER_IMAGE, label, self.digests[-1], "seed", f"seed-{i}")
        for step, size, phase, again in INGESTS:
            print(f"{step}. ingest {phase}", flush=True)
            for i in range(3):
                label = f"big{phase}-{i}"
                s = self.upload(size, label, digest_for(label), f"{phase} new", f"{label}-new")
                print(f"  {phase} new: {s:.2f} s", flush=True)
            for i in range(again):
                label = f"big{phase}-0"
                s = self.upload(size, label, digest_for(label), f"{phase} again, unchanged", f"{label}-again-{i}")
                print(f"  {phase} again: {s:.2f} s", flush=True)
            at = f"{self.open_findings():,} findings"
            print(f"{step + 1}. at {at}", flush=True)
            self.listings(at)
            self.verdicts(at)
        self.results["metrics"] = self.scrape()
        self.results["seconds"] = round(time.monotonic() - t0)
        with open(os.path.join(self.out, "results.json"), "w") as f:
            json.dump(self.results, f, indent=2)
        with open(os.path.join(self.out, "results.md"), "w") as f:
            f.write(markdown(self.results))
        print(f"done in {self.results['seconds']} s: {os.path.join(self.out, 'results.md')}", flush=True)


def machine() -> dict:
    def sh(*cmd: str) -> str:
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return ""
    return {
        "os": sh("uname", "-srm"),
        "macos": sh("sw_vers", "-productVersion"),
        "model": sh("sysctl", "-n", "hw.model"),
        "cpu": sh("sysctl", "-n", "machdep.cpu.brand_string") or sh("uname", "-p"),
        "cores": os.cpu_count(),
        "memory_gb": round(int(sh("sysctl", "-n", "hw.memsize") or 0) / 2**30),
        "go": sh("go", "version"),
        "vegeta": (sh("vegeta", "-version").splitlines() or [""])[0],
        "docker": sh("docker", "version", "--format", "{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})"),
        "docker_vm": sh("docker", "info", "--format", "{{.NCPU}} CPUs, {{.MemTotal}} bytes"),
        "postgres": sh("docker", "exec", "drawbridge-db", "postgres", "--version"),
    }


def markdown(r: dict) -> str:
    lines = ["## Ingest", "", "| Phase | Findings | Seconds (each run) | Median |", "|---|---|---|---|"]
    phases: dict = {}
    for row in r["ingests"]:
        phases.setdefault((row["phase"], row["findings"]), []).append(row["seconds"])
    for (phase, n), secs in phases.items():
        if len(secs) <= 4:
            shown = ", ".join(f"{s:.2f}" for s in secs)
        else:
            shown = f"{len(secs)} runs, {min(secs):.2f} to {max(secs):.2f}"
        lines.append(f"| {phase} | {n:,} | {shown} | {statistics.median(secs):.2f} |")
    lines += ["", f"## Listings ({LISTING_RATE} requests a second for {LISTING_SECONDS} s)", "",
              "| At | Listing | p50 ms | p99 ms | max ms | Success |", "|---|---|---|---|---|---|"]
    for row in r["listings"]:
        lines.append(f"| {row['at']} | {row['listing']} | {row['p50_ms']} | {row['p99_ms']} | "
                     f"{row['max_ms']} | {row['success']:.2%} |")
    lines += ["", f"## Verdicts ({VERDICT_SECONDS} s at each rate)", "",
              "| At | Digests per request | Rate/s | Throughput/s | p50 ms | p99 ms | max ms | Success | Codes | Answer bytes |",
              "|---|---|---|---|---|---|---|---|---|---|"]
    for row in r["verdicts"]:
        codes = ", ".join(f"{k}: {v}" for k, v in sorted(row["codes"].items()))
        lines.append(f"| {row['at']} | {row['digests']} | {row['rate']} | {row['throughput']} | {row['p50_ms']} | "
                     f"{row['p99_ms']} | {row['max_ms']} | {row['success']:.2%} | {codes} | {row['bytes_in_mean']:,} |")
    lines += ["", "## The API's own metrics at the end", "", FENCE]
    lines += [f"{k} {v:g}" for k, v in sorted(r["metrics"].items())]
    lines += [FENCE, ""]
    return "\n".join(lines)


def main() -> int:
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    for name in ("DRAWBRIDGE_API_URL", "DRAWBRIDGE_SVID_CERT", "DRAWBRIDGE_SVID_KEY", "DRAWBRIDGE_SVID_BUNDLE"):
        env(name)
    Run(OUT).go()
    return 0


if __name__ == "__main__":
    sys.exit(main())

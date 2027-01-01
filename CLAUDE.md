# Drawbridge: instructions for Claude Code

Drawbridge is a security control plane for deployments. It ingests scanner
reports (Trivy, SonarQube, Nessus), tracks each finding's lifecycle, scores
risk with EPSS and CISA KEV, and in later phases gates deployments.

Read `README.md` and `docs/DESIGN.md` before changing anything.

## Who this is for

The owner is a security engineer preparing for a platform security software
engineering interview. He knows Python and security well and is new to Go.
He must be able to explain every line of this repository to an interviewer.
That shapes how you work:

- Prefer simple, readable code over clever code.
- Comments explain why, not what. Match the style already in the code.
- After each task, tell him what changed and why, list the trade-offs you
  considered, and give five interview questions about the new code.

## Layout

```
cmd/drawbridge-api/     server binary: configuration, startup, shutdown
cmd/drawbridge-webhook/ admission webhook binary
cmd/drawbridge-inventory/ inventory reporter binary (lists running pods)
internal/finding/       normalized finding model and fingerprint
internal/parser/        one file per scanner format
internal/store/         Postgres: migrations and all SQL
internal/api/           HTTP routes, middleware, validation
internal/policy/        the gate's rules, shared by CI and the deploy gate
internal/mtls/          SPIFFE identities from files: mutual TLS, reload, re-check
internal/admission/     admission webhook logic (an API client)
internal/inventory/     running digests from the Kubernetes API (an API client)
internal/metrics/       Prometheus text exposition (standard library only)
deploy/kind/            kind cluster, Drawbridge manifests, admission policies
deploy/prometheus/      SLO alert rules, their promtool tests, a local config
policy/                 waivers.json (accepted risks), identities.json (roles)
python/drawbridge/      CLI, API client, threat feeds, risk scoring
samples/                example reports and feed snapshots
docs/                   DESIGN.md (decisions, threat model), WALKTHROUGH.md,
                        DEMO.md (the hand-run demo), INTERVIEW_QUESTIONS.md,
                        LOADTEST.md (load-test figures; raw results in loadtest/)
.github/workflows/      CI: test, sast, build, gate, sign
Dockerfile              the image: API and webhook (distroless, non-root)
```

## Commands

```sh
make db                 # throwaway Postgres in Docker, TLS and certificate sign-in (plus a test database)
make run                # run the API over mutual TLS with dev certificates
. scripts/dev-env.sh    # then point the CLI at it (from the repository root)
make test               # Go and Python tests that need no database
make test-integration   # everything, including SQL against real Postgres and prom-check
make prom-check         # promtool: config, alert rules and their unit tests
make prometheus         # a local Prometheus scraping make run's API
make loadtest           # load test a fresh API; numbers in docs/LOADTEST.md
./scripts/demo.sh       # end-to-end lifecycle demo; needs the API running
make gate-up            # the deploy gate on a local kind cluster
make e2e-kind           # deploy gate end-to-end test on a throwaway cluster
```

## Rules

1. **Tests come with the change.** New behavior needs a test that fails
   without it. Run `make test-integration` before you say a task is done.
2. **SQL is tested against real Postgres**, never a mock. HTTP handlers are
   tested against the fake store in `internal/api/server_test.go`.
3. **Ask before adding a dependency.** The Go service has one (the Postgres
   driver) and the Python tooling has none at runtime. Say what the
   dependency is for and what the standard-library alternative would cost.
4. **Never weaken a security control to make something work.** That
   includes body limits, the token check, input normalization, refusing
   partial reports, TLS verification and the CLI's refusal to send the
   token over plain HTTP. If a control is in the way, stop and explain.
5. **Scanner output is untrusted input.** Bound it, validate it, never log
   it, never store secret values from it.
6. **Only the API talks to the database.** Other components are API clients.
7. **Keep the docs true.** A new design decision goes in `docs/DESIGN.md`
   with the alternative you rejected. A new threat or mitigation goes in
   the threat model table. New code gets a stop in `docs/WALKTHROUGH.md`
   with questions. Update the README status and roadmap.
8. **Do not claim what you did not verify.** Say what you ran and what you
   could not run.
9. **Check current documentation** for tool versions, action versions and
   flags instead of relying on memory.
10. **Small commits** with messages that say why. Do not push; the owner
    reviews and pushes.
11. **Log the interview questions.** After every task, append its five
    interview questions to `docs/INTERVIEW_QUESTIONS.md` under a heading
    for the task, with one line on what changed. Never rewrite earlier
    entries.

## Roadmap

1. Core: ingest, lifecycle, prioritizer, API, CLI. **Done.**
2. Pipeline: container image, CI with Trivy and SonarQube, SBOM, signing.
   **Done.**
3. Deploy gate: Kubernetes admission webhook that blocks images that are
   unsigned, unscanned or over policy. **Built on kind**, and Drawbridge
   knows the running digests. Next: multi-arch release image, in-cluster
   rescans.
4. Zero Trust: SPIFFE/SPIRE identities and mutual TLS; remove the token.
   **Done** (on kind). Next: GitHub OIDC for CI, scans attested by CI.
5. Hardening: short-lived database credentials, hash-chained audit log,
   metrics, rate limits, load test. **Done:** metrics, SLOs, the load
   test, database certificate sign-in, the audit log, limits, the verdict
   cache, two API replicas and the inventory of running digests.
6. Stretch: simulated attestation check before secrets are released.

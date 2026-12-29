-- One row per uploaded report.
CREATE TABLE scans (
    id              BIGSERIAL   PRIMARY KEY,
    source          TEXT        NOT NULL,
    -- Supplied by the uploader (for example a CI run ID). UNIQUE makes a
    -- retried upload a no-op. NULLs never collide, so the key is optional.
    idempotency_key TEXT        UNIQUE,
    -- Recorded for audit only. It is not the dedup key: after a rollback a
    -- scanner can produce byte-identical output that must still be ingested.
    payload_sha256  TEXT        NOT NULL,
    received_at     TIMESTAMPTZ NOT NULL,
    asset_count     INT         NOT NULL DEFAULT 0,
    finding_count   INT         NOT NULL DEFAULT 0,
    new_count       INT         NOT NULL DEFAULT 0,
    reopened_count  INT         NOT NULL DEFAULT 0,
    resolved_count  INT         NOT NULL DEFAULT 0
);

-- Every asset a scan covered, including assets with no findings.
CREATE TABLE scan_assets (
    scan_id    BIGINT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    asset_type TEXT   NOT NULL,
    asset      TEXT   NOT NULL,
    digest     TEXT   NOT NULL DEFAULT '',
    PRIMARY KEY (scan_id, asset_type, asset)
);

-- The deploy gate (phase 3) asks "what do we know about this image digest?"
CREATE INDEX scan_assets_digest_idx ON scan_assets (digest) WHERE digest <> '';

-- One row per distinct problem on a distinct asset.
CREATE TABLE findings (
    id                BIGSERIAL    PRIMARY KEY,
    fingerprint       TEXT         NOT NULL UNIQUE,
    kind              TEXT         NOT NULL,
    asset_type        TEXT         NOT NULL,
    asset             TEXT         NOT NULL,
    vuln_id           TEXT         NOT NULL,
    cves              TEXT[]       NOT NULL DEFAULT '{}',
    component         TEXT         NOT NULL DEFAULT '',
    location          TEXT         NOT NULL DEFAULT '',
    installed_version TEXT         NOT NULL DEFAULT '',
    fixed_version     TEXT         NOT NULL DEFAULT '',
    title             TEXT         NOT NULL,
    description       TEXT         NOT NULL DEFAULT '',
    severity          TEXT         NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss              NUMERIC(3, 1) CHECK (cvss BETWEEN 0 AND 10),
    status            TEXT         NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    first_seen        TIMESTAMPTZ  NOT NULL,
    last_seen         TIMESTAMPTZ  NOT NULL,
    resolved_at       TIMESTAMPTZ,

    -- Filled in by the prioritizer. NULL means "not enriched yet".
    epss              REAL         CHECK (epss BETWEEN 0 AND 1),
    epss_percentile   REAL         CHECK (epss_percentile BETWEEN 0 AND 1),
    kev               BOOLEAN      NOT NULL DEFAULT FALSE,
    kev_due_date      DATE,
    risk_score        REAL         CHECK (risk_score BETWEEN 0 AND 100),
    sla_due           TIMESTAMPTZ,
    enriched_at       TIMESTAMPTZ
);

CREATE INDEX findings_asset_idx ON findings (asset_type, asset);
-- Matches the default listing: open findings, riskiest first.
CREATE INDEX findings_open_risk_idx ON findings (risk_score DESC NULLS LAST, id) WHERE status = 'open';
-- Lets "which assets have CVE-X?" use an index instead of scanning.
CREATE INDEX findings_cves_idx ON findings USING GIN (cves);

-- Which scanner currently reports which finding. A finding stays open while
-- at least one scanner still sees it, and is resolved when none does.
CREATE TABLE sightings (
    finding_id BIGINT NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    source     TEXT   NOT NULL,
    scan_id    BIGINT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, source)
);

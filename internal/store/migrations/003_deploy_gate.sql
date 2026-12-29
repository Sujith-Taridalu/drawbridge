-- Phase 3: waivers for the gate, and an index for "is this image current?".

-- A waiver accepts one risk: a finding with this kind, ID and component on
-- any image of one repository, until it expires. It names the repository,
-- not a finding: a finding's fingerprint includes the image digest, and
-- every build has a new one.
--
-- Waivers are never deleted. Revoking one sets revoked_at, so the table is
-- its own history.
CREATE TABLE waivers (
    id          BIGSERIAL   PRIMARY KEY,
    -- Set for waivers loaded from policy/waivers.json, NULL for ad-hoc ones.
    -- A file entry keeps its key for life; a changed waiver needs a new key.
    file_key    TEXT        UNIQUE,
    repository  TEXT        NOT NULL,
    -- No 'secret': a leaked credential is rotated, not accepted. The policy
    -- refuses to apply a waiver to one anyway; this makes it impossible to
    -- record one.
    kind        TEXT        NOT NULL CHECK (kind IN ('vulnerability', 'misconfiguration', 'code')),
    vuln_id     TEXT        NOT NULL,
    component   TEXT        NOT NULL DEFAULT '',
    -- A claim, not an identity: with one shared API token the server cannot
    -- tell who asked. Phase 4 replaces the token with real identities.
    owner       TEXT        NOT NULL,
    reason      TEXT        NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    CHECK (expires_at > granted_at),
    -- There is no "forever".
    CHECK (expires_at <= granted_at + INTERVAL '90 days')
);

-- The listing's "current image" filter asks, per finding, when its asset
-- was last scanned. The primary key starts with scan_id, so it cannot help.
CREATE INDEX scan_assets_asset_idx ON scan_assets (asset_type, asset);

-- The kinds of finding each scan looked for. Ingestion resolves only these
-- kinds, so this column records why a scan did or did not resolve a finding.
--
-- A new file rather than an edit to 001_init.sql: a migration that has run
-- somewhere is history, and changing it would leave that database and a
-- fresh one with different schemas while both claim to be at version 001.
--
-- Scans recorded before this migration get an empty list: their coverage
-- was never recorded, and an empty list says so rather than guessing.
ALTER TABLE scans
    ADD COLUMN covered TEXT[] NOT NULL DEFAULT '{}'
        CHECK (covered <@ ARRAY['vulnerability', 'misconfiguration', 'secret', 'code']);

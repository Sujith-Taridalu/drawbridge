-- The inventory of running image digests (docs/DESIGN.md, "Inventory of
-- running digests"). Each cluster's reporter sends a complete list of the
-- digests its pods run, and that list replaces whatever the same reporter
-- said before. The reporter is the caller's verified SPIFFE ID, never a
-- name in the request, so one cluster cannot overwrite another's list.
CREATE TABLE inventory_reports (
    reporter    text PRIMARY KEY CHECK (length(reporter) <= 2048),
    reported_at timestamptz NOT NULL,
    pods        integer NOT NULL CHECK (pods >= 0),     -- pods listed, running or pending
    unpinned    integer NOT NULL CHECK (unpinned >= 0)  -- containers whose image is named by tag
);

CREATE TABLE running_images (
    reporter        text NOT NULL REFERENCES inventory_reports ON DELETE CASCADE,
    digest          text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    -- The names pods use for it, and where it runs: a few of each, enough to
    -- find and rescan it, not a copy of the cluster.
    repositories    text[] NOT NULL CHECK (cardinality(repositories) <= 4),
    namespaces      text[] NOT NULL CHECK (cardinality(namespaces) BETWEEN 1 AND 8),
    namespace_count integer NOT NULL CHECK (namespace_count >= cardinality(namespaces)),
    pods            integer NOT NULL CHECK (pods >= 1),
    first_seen      timestamptz NOT NULL, -- kept across reports while it keeps running
    PRIMARY KEY (reporter, digest)
);

-- The "current image" filter looks running digests up by digest alone.
CREATE INDEX running_images_digest ON running_images (digest);

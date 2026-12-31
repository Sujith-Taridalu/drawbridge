-- The audit log: an append-only, hash-chained record of security events
-- (docs/DESIGN.md, "Audit log"). Each event's hash covers its fields and
-- the previous event's hash, so changing, removing or reordering any event
-- breaks every hash from there on. The chain is built here, by a trigger,
-- and not by the API: a caller says what happened, never which sequence
-- number, time or hash it gets.
CREATE TABLE audit_events (
    seq        bigint PRIMARY KEY, -- 1, 2, 3, ... with no gaps, unlike a sequence
    at         timestamptz NOT NULL, -- the database's clock, when the event was chained
    kind       text NOT NULL CHECK (kind ~ '^[a-z]+(\.[a-z_]+)+$' AND length(kind) <= 64),
    actor      text NOT NULL CHECK (length(actor) <= 2048), -- the caller's SPIFFE ID
    request_id text NOT NULL CHECK (length(request_id) <= 64),
    subject    text NOT NULL CHECK (length(subject) <= 512),
    -- JSON, kept as the exact text that was hashed: jsonb would reorder
    -- keys and respace it, and the hashes would no longer match.
    details    text NOT NULL CHECK (octet_length(details) <= 65536 AND details::jsonb IS NOT NULL),
    prev_hash  bytea NOT NULL CHECK (length(prev_hash) = 32),
    hash       bytea NOT NULL CHECK (length(hash) = 32)
);

-- Every function below names its schema and sets its own search_path, so a
-- session cannot slip in an object of its own (a temporary table called
-- audit_events, say) for the trigger to read instead of the real one.

-- One field as hashed: its length in bytes (4, big-endian), then its UTF-8
-- bytes. The length keeps fields apart: without it, kind "a.b" with actor
-- "c" would hash the same as kind "a.bc" with actor "".
CREATE FUNCTION public.audit_field(t text) RETURNS bytea
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog
    AS $$ SELECT int4send(octet_length(convert_to(t, 'UTF8'))) || convert_to(t, 'UTF8') $$;

-- The time as it is hashed and as GET /v1/audit returns it: UTC, to the
-- microsecond, which is all a timestamptz holds.
CREATE FUNCTION public.audit_time(at timestamptz) RETURNS text
    LANGUAGE sql STABLE STRICT
    SET search_path = pg_catalog
    AS $$ SELECT to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') $$;

-- An event's hash. python/drawbridge/audit.py computes the same thing on
-- its own, which is how a verifier checks the chain without trusting the
-- database; testdata/audit_vector.json pins both to one answer.
CREATE FUNCTION public.audit_hash(seq bigint, at text, kind text, actor text, request_id text,
                                  subject text, details text, prev_hash bytea) RETURNS bytea
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog
    AS $$ SELECT sha256(int8send(seq) || public.audit_field(at) || public.audit_field(kind)
        || public.audit_field(actor) || public.audit_field(request_id) || public.audit_field(subject)
        || public.audit_field(details) || prev_hash) $$;

-- Chains each new event onto the last one, whatever the insert said.
CREATE FUNCTION public.audit_chain() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
DECLARE
    last_seq  bigint;
    last_hash bytea;
BEGIN
    -- One writer at a time: the next event must link to the one committed
    -- just before it. The lock lasts until this transaction ends, which is
    -- why every action records its event as its last statement
    -- (commitWithAudit). The query below runs after the lock is granted and
    -- sees what the previous writer committed; were it ever to read an older
    -- snapshot, its seq would collide with the primary key and the insert
    -- would fail rather than fork the chain.
    PERFORM pg_advisory_xact_lock(727003);
    SELECT e.seq, e.hash INTO last_seq, last_hash FROM public.audit_events e ORDER BY e.seq DESC LIMIT 1;
    NEW.seq := COALESCE(last_seq, 0) + 1;
    NEW.prev_hash := COALESCE(last_hash, decode(repeat('00', 32), 'hex'));
    NEW.at := clock_timestamp();
    NEW.hash := public.audit_hash(NEW.seq, public.audit_time(NEW.at), NEW.kind, NEW.actor,
        NEW.request_id, NEW.subject, NEW.details, NEW.prev_hash);
    RETURN NEW;
END $$;

CREATE FUNCTION public.audit_refuse_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER audit_chain BEFORE INSERT ON audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_chain();
-- A second barrier, for the owner: the API's role cannot update or delete
-- at all (below). The owner can drop these triggers, and the superuser can
-- skip them, so they stop accidents, not the owner; the hashes are what
-- show a change made anyway.
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION public.audit_refuse_change();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION public.audit_refuse_change();

-- 005's default privileges gave the API's role UPDATE and DELETE on this
-- table too. It may read the log and add to it, naming only what happened:
-- the columns the trigger fills are not the API's to set, even if the
-- trigger is someday gone.
REVOKE ALL ON audit_events FROM drawbridge_api;
GRANT SELECT ON audit_events TO drawbridge_api;
GRANT INSERT (kind, actor, request_id, subject, details) ON audit_events TO drawbridge_api;

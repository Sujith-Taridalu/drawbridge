-- Phase 4: who did it. Callers now prove an identity (a SPIFFE ID such as
-- spiffe://drawbridge.internal/ns/drawbridge-system/sa/drawbridge-webhook)
-- instead of sharing one token, so each write can record its caller.
--
-- Rows written before phase 4 get ''. Every caller then held the same
-- token, so nobody can say who wrote them, and the column says so rather
-- than guessing.
ALTER TABLE scans   ADD COLUMN uploaded_by TEXT NOT NULL DEFAULT '';
ALTER TABLE waivers ADD COLUMN created_by  TEXT NOT NULL DEFAULT '';
ALTER TABLE waivers ADD COLUMN revoked_by  TEXT NOT NULL DEFAULT '';

-- For waivers loaded from policy/waivers.json: the git commit the file was
-- loaded from, as the loader reported it, so a waiver traces back to one
-- reviewed change. '' when the file was not a clean, committed copy. The
-- API cannot see git, so this is the loader's word, recorded with the
-- loader's identity in created_by.
ALTER TABLE waivers ADD COLUMN source_commit TEXT NOT NULL DEFAULT ''
    CHECK (source_commit ~ '^([0-9a-f]{40}|[0-9a-f]{64})?$');

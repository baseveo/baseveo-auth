-- The security events of accounts (Baseveo/baseveo-auth#20): what happened to which account, never
-- with an address, a secret or anything a client chose. The checks keep other text out.
CREATE TABLE auth.audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    event text NOT NULL CHECK (event ~ '^[a-z_]{1,64}$'),
    outcome text NOT NULL CHECK (outcome IN ('success', 'refused')),
    reason text CHECK (reason ~ '^[a-z_]{1,64}$'),
    actor_type text NOT NULL CHECK (actor_type IN ('client', 'user', 'service_role', 'system')),
    -- Not a foreign key: the events of a deleted account stay.
    user_id uuid,
    request_id text CHECK (request_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    CHECK ((reason IS NOT NULL) = (outcome = 'refused'))
);

CREATE INDEX audit_events_occurred_at_idx ON auth.audit_events (occurred_at);

REVOKE ALL ON auth.audit_events FROM PUBLIC;

-- The service owns the table, so no privilege can keep it from changing events: this trigger does.
-- It guards against a bug or an injected statement, not against whoever may change the schema.
CREATE FUNCTION auth.protect_audit_events() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('baseveo_auth.purging_audit_events', true) = 'on'
        AND OLD.occurred_at < now() - interval '30 days' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'auth.audit_events only accepts new events' USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER protect_rows BEFORE UPDATE OR DELETE ON auth.audit_events
    FOR EACH ROW EXECUTE FUNCTION auth.protect_audit_events();
CREATE TRIGGER protect_table BEFORE TRUNCATE ON auth.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION auth.protect_audit_events();

-- The only way to delete events: at most batch of those older than before, and never one of the
-- last 30 days, whatever before says.
CREATE FUNCTION auth.purge_audit_events(before timestamptz, batch integer) RETURNS bigint
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
    deleted bigint;
BEGIN
    PERFORM set_config('baseveo_auth.purging_audit_events', 'on', true);
    DELETE FROM auth.audit_events WHERE id IN (
        SELECT id FROM auth.audit_events
        WHERE occurred_at < least(before, now() - interval '30 days')
        ORDER BY occurred_at LIMIT batch
    );
    GET DIAGNOSTICS deleted = ROW_COUNT;
    PERFORM set_config('baseveo_auth.purging_audit_events', 'off', true);
    RETURN deleted;
END
$$;

REVOKE ALL ON FUNCTION auth.purge_audit_events(timestamptz, integer) FROM PUBLIC;

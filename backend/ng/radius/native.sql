-- AccountingPlus native RADIUS data path (PostgreSQL 16).
--
-- FreeRADIUS calls these functions through rlm_sql. Nothing here goes through the
-- management API. Each function mirrors the Python reference implementation
-- (ng.radius.service.RadiusPolicy, ng.sessions.engine, ng.domain.admission,
-- ng.domain.quotas, ng.business.services) statement by statement, takes the same
-- locks in the same order, and writes the same rows, so the Python path and this
-- path can serve the same database one after the other. tests/test_native_radius_*.py
-- replays identical packet sequences through both and compares every row.
--
-- The installer (ng.radius.native.install) replaces @APP_SCHEMA@ with the schema
-- that holds the application tables and recreates schema ng_radius as a whole.

CREATE SCHEMA ng_radius;

CREATE FUNCTION ng_radius.version() RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT 'native-4' $$;

-- Session ids and the clock in one place, so the parity tests can make both paths generate the same ids at the same moments.
CREATE FUNCTION ng_radius.new_id() RETURNS text LANGUAGE sql VOLATILE AS $$ SELECT gen_random_uuid()::text $$;
CREATE FUNCTION ng_radius.now() RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT now() $$;

CREATE TYPE ng_radius.policy_t AS (
    customer_id varchar, allowed boolean, deny_reason text, session_cap integer, traffic_quota bigint,
    time_quota bigint, expires_at timestamptz, session_timeout integer, idle_timeout integer,
    must_disconnect boolean, subservice_cap integer);

-- ---------------------------------------------------------------- attribute decoding (ng.radius.bridge)

-- Python str.isprintable() for the characters a RADIUS attribute can realistically carry.
CREATE FUNCTION ng_radius.printable(v text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT v !~ E'[\\x01-\\x1f\\x7f-\\x9f\\u00a0\\u00ad\\u1680\\u2000-\\u200f\\u2028-\\u202f\\u205f-\\u206f\\u3000\\ufeff]'
$$;

-- bridge._text() of a string attribute. FreeRADIUS passes the raw bytes as %{hex:...}.
CREATE FUNCTION ng_radius.attr_text(p_hex text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE v text; d text;
BEGIN
    IF p_hex IS NULL OR p_hex = '' THEN RETURN ''; END IF;
    BEGIN
        v := convert_from(decode(p_hex, 'hex'), 'UTF8');
    EXCEPTION WHEN others THEN
        RETURN '0x' || lower(p_hex);
    END;
    v := regexp_replace(v, E'^[\\s\\x1c-\\x1f\\x85]+|[\\s\\x1c-\\x1f\\x85]+$', '', 'g');
    IF v = '' THEN RETURN ''; END IF;
    IF length(v) >= 2 AND left(v, 1) = '"' AND right(v, 1) = '"' THEN v := substr(v, 2, length(v) - 2); END IF;
    IF lower(left(v, 2)) = '0x' THEN
        BEGIN
            d := convert_from(decode(substr(v, 3), 'hex'), 'UTF8');
        EXCEPTION WHEN others THEN
            RETURN v;
        END;
        IF ng_radius.printable(d) THEN RETURN d; END IF;
    END IF;
    RETURN v;
END $$;

-- bridge._text() of an octets attribute (Class): the old path saw "0x<hex>".
CREATE FUNCTION ng_radius.attr_octets(p_hex text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE d text;
BEGIN
    IF p_hex IS NULL OR p_hex = '' THEN RETURN ''; END IF;
    BEGIN
        d := convert_from(decode(p_hex, 'hex'), 'UTF8');
    EXCEPTION WHEN others THEN
        RETURN '0x' || lower(p_hex);
    END;
    IF ng_radius.printable(d) THEN RETURN d; END IF;
    RETURN '0x' || lower(p_hex);
END $$;

-- bridge._int(): int(value or "0"), 0 when unreadable.
CREATE FUNCTION ng_radius.attr_int(p text) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE v text := btrim(coalesce(p, ''));
BEGIN
    IF v = '' THEN RETURN 0; END IF;
    IF v ~ '^[+-]?[0-9]+(_[0-9]+)*$' THEN RETURN replace(v, '_', '')::numeric::bigint; END IF;
    RETURN 0;
END $$;

-- bridge._radius_seconds()
CREATE FUNCTION ng_radius.radius_seconds(v text, err text) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF v !~ '^[0-9]{1,10}$' OR v::bigint > 4294967295 THEN RAISE EXCEPTION '%', err; END IF;
    RETURN v::bigint;
END $$;

-- ---------------------------------------------------------------- Python-compatible text (fingerprints, audit detail)

-- json.dumps(str) with ensure_ascii=True.
CREATE FUNCTION ng_radius.pyjson(v text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE out text := '"'; ch text; cp integer; hi integer; lo integer; i integer;
BEGIN
    IF v IS NULL THEN RETURN 'null'; END IF;
    IF v ~ '^[ -~]*$' THEN RETURN to_json(v)::text; END IF;
    FOR i IN 1..length(v) LOOP
        ch := substr(v, i, 1);
        cp := ascii(ch);
        IF ch = '"' THEN out := out || '\"';
        ELSIF ch = '\' THEN out := out || '\\';
        ELSIF cp = 10 THEN out := out || '\n';
        ELSIF cp = 13 THEN out := out || '\r';
        ELSIF cp = 9 THEN out := out || '\t';
        ELSIF cp = 8 THEN out := out || '\b';
        ELSIF cp = 12 THEN out := out || '\f';
        ELSIF cp BETWEEN 32 AND 126 THEN out := out || ch;
        ELSIF cp > 65535 THEN
            hi := 55296 + ((cp - 65536) >> 10);
            lo := 56320 + ((cp - 65536) & 1023);
            out := out || '\u' || lpad(to_hex(hi), 4, '0') || '\u' || lpad(to_hex(lo), 4, '0');
        ELSE out := out || '\u' || lpad(to_hex(cp), 4, '0');
        END IF;
    END LOOP;
    RETURN out || '"';
END $$;

-- datetime.isoformat() of an aware UTC datetime.
CREATE FUNCTION ng_radius.iso(t timestamptz) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN t IS NULL THEN NULL
                WHEN extract(microseconds FROM t)::bigint % 1000000 = 0
                     THEN to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS') || '+00:00'
                ELSE to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00' END
$$;

-- datetime.isoformat() of a timestamptz psycopg read back: rendered in the session's TimeZone, as the Python path's audit text shows it.
CREATE FUNCTION ng_radius.iso_session(t timestamptz) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE off integer := extract(timezone FROM t)::integer; body text;
BEGIN
    IF t IS NULL THEN RETURN NULL; END IF;
    body := CASE WHEN extract(microseconds FROM t)::bigint % 1000000 = 0 THEN to_char(t, 'YYYY-MM-DD"T"HH24:MI:SS')
                 ELSE to_char(t, 'YYYY-MM-DD"T"HH24:MI:SS.US') END;
    RETURN body || CASE WHEN off < 0 THEN '-' ELSE '+' END || lpad((abs(off) / 3600)::text, 2, '0') || ':' || lpad(((abs(off) % 3600) / 60)::text, 2, '0');
END $$;

CREATE FUNCTION ng_radius.sha256(v text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(v, 'UTF8')), 'hex')
$$;

CREATE FUNCTION ng_radius.audit(p_customer varchar, p_action text, p_detail text) RETURNS void LANGUAGE sql AS $$
    INSERT INTO audit_events (id, actor_id, action, target_type, target_id, detail, created_at)
    VALUES (gen_random_uuid()::text, NULL, p_action, 'customer', p_customer, p_detail, clock_timestamp())
$$;

-- safe_fields({"auth_type", "nas", "reason", "session", "username"}) as RadiusPolicy._audit writes it. "nas" is the router's record name, or the
-- packet's address when no record has it: the customer's connection log says which router a login came through.
CREATE FUNCTION ng_radius.auth_detail(p_reason text, p_username text, p_auth_type text, p_session text, p_nas text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT '{"auth_type": ' || ng_radius.pyjson(p_auth_type) || ', "nas": ' || ng_radius.pyjson(p_nas) || ', "reason": ' || ng_radius.pyjson(p_reason)
        || ', "session": ' || ng_radius.pyjson(p_session) || ', "username": ' || ng_radius.pyjson(p_username) || '}'
$$;

-- ---------------------------------------------------------------- protocol names (ng.radius.protocol)

CREATE FUNCTION ng_radius.is_address(v text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF v ~ '^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$' THEN RETURN true; END IF;
    IF position(':' IN v) = 0 OR position('/' IN v) > 0 THEN RETURN false; END IF;
    PERFORM v::inet;
    RETURN true;
EXCEPTION WHEN others THEN
    RETURN false;
END $$;

CREATE FUNCTION ng_radius.service_name(raw text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE t text; parts text[]; k text;
    keys text[] := ARRAY['l2tp', 'sstp', 'ovpn', 'openvpn', 'pptp', 'pppoe', 'ikev2', 'ike'];
    vals text[] := ARRAY['l2tp', 'sstp', 'openvpn', 'openvpn', 'pptp', 'pppoe', 'ikev2', 'ikev2'];
    i integer;
BEGIN
    t := lower(btrim(btrim(coalesce(raw, '')), '"'));
    IF t = '' OR ng_radius.is_address(t) THEN RETURN ''; END IF;
    parts := regexp_split_to_array(btrim(translate(t, '<>', '  ')), E'\\s+');
    IF parts IS NULL OR parts[1] IS NULL OR parts[1] = '' THEN RAISE EXCEPTION 'service_name_index'; END IF;
    t := split_part(split_part(split_part(parts[1], ':', 1), '/', 1), '|', 1);
    t := btrim(t, '<>');
    FOR i IN 1..8 LOOP
        IF t = keys[i] THEN RETURN vals[i]; END IF;
    END LOOP;
    FOR i IN 1..8 LOOP
        k := keys[i];
        IF left(t, length(k) + 1) IN (k || '-', k || '_') THEN RETURN vals[i]; END IF;
    END LOOP;
    RETURN '';
END $$;

CREATE FUNCTION ng_radius.classify(p_called text, p_port_id text, p_connect text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE found text;
BEGIN
    found := ng_radius.service_name(p_called);
    IF found <> '' THEN RETURN found; END IF;
    found := ng_radius.service_name(p_port_id);
    IF found <> '' THEN RETURN found; END IF;
    RETURN ng_radius.service_name(p_connect);
END $$;

-- ---------------------------------------------------------------- policy (ng.domain.policy / admission / quotas / business.services)

CREATE FUNCTION ng_radius.tighter(cap integer, ceiling integer) RETURNS integer LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN ceiling = -1 THEN cap WHEN cap = -1 THEN ceiling ELSE least(cap, ceiling) END
$$;

CREATE FUNCTION ng_radius.cap_reached(holding bigint, cap integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN cap IS NULL THEN true WHEN cap = -1 THEN false ELSE holding >= cap END
$$;

CREATE FUNCTION ng_radius.traffic_quota(mode text, customer_bytes bigint, group_bytes bigint, group_mode text) RETURNS bigint
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN mode = 'unlimited' THEN NULL
        WHEN mode = 'limited' THEN CASE WHEN customer_bytes IS NULL OR customer_bytes < 1 THEN 0 ELSE customer_bytes END
        WHEN group_mode = 'unlimited' THEN NULL
        WHEN group_mode = 'limited' THEN CASE WHEN group_bytes IS NULL OR group_bytes < 1 THEN 0 ELSE group_bytes END
        ELSE group_bytes END
$$;

CREATE FUNCTION ng_radius.monthly_deadline(p_now timestamptz, p_day integer) RETURNS timestamptz LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE base timestamp;
BEGIN
    IF p_day < 1 OR p_day > 28 THEN RAISE EXCEPTION 'monthly_expire_day'; END IF;
    base := date_trunc('month', p_now AT TIME ZONE 'UTC') + make_interval(days => p_day - 1);
    IF p_now < (base AT TIME ZONE 'UTC') THEN RETURN base AT TIME ZONE 'UTC'; END IF;
    RETURN (base + interval '1 month') AT TIME ZONE 'UTC';
END $$;

-- policy.customer_expiry()
CREATE FUNCTION ng_radius.expiry(c @APP_SCHEMA@.customers, p_now timestamptz) RETURNS timestamptz LANGUAGE plpgsql STABLE AS $$
DECLARE best timestamptz;
BEGIN
    IF c.temp_extend_until IS NOT NULL AND p_now < c.temp_extend_until THEN RETURN c.temp_extend_until; END IF;
    best := c.expires_at;
    IF c.relative_seconds IS NOT NULL AND c.first_login_at IS NOT NULL THEN
        best := least(best, c.first_login_at + make_interval(secs => c.relative_seconds));
    END IF;
    IF c.renew_seconds IS NOT NULL AND c.renewed_at IS NOT NULL THEN
        best := least(best, c.renewed_at + make_interval(secs => c.renew_seconds));
    END IF;
    IF c.monthly_expire_day IS NOT NULL THEN
        best := least(best, ng_radius.monthly_deadline(p_now, c.monthly_expire_day));
    END IF;
    RETURN best;
END $$;

-- policy.period_window()
CREATE FUNCTION ng_radius.period_window(p_period text, p_now timestamptz, OUT w_start timestamptz, OUT w_end timestamptz)
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE d timestamp := date_trunc('day', p_now AT TIME ZONE 'UTC');
BEGIN
    IF p_period = 'daily' THEN
        w_start := d AT TIME ZONE 'UTC'; w_end := (d + interval '1 day') AT TIME ZONE 'UTC';
    ELSIF p_period = 'weekly' THEN
        d := d - make_interval(days => extract(isodow FROM d)::integer - 1);
        w_start := d AT TIME ZONE 'UTC'; w_end := (d + interval '7 days') AT TIME ZONE 'UTC';
    ELSIF p_period = 'monthly' THEN
        d := date_trunc('month', d);
        w_start := d AT TIME ZONE 'UTC'; w_end := (d + interval '1 month') AT TIME ZONE 'UTC';
    ELSE
        RAISE EXCEPTION 'period';
    END IF;
END $$;

-- quotas.group_limits(): (period, kind, limit) in the Python order.
CREATE FUNCTION ng_radius.group_limits(c @APP_SCHEMA@.customers, g @APP_SCHEMA@.groups)
RETURNS TABLE (period text, kind text, lim bigint) LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF c.quota_mode IN ('unlimited', 'limited') OR g.quota_mode = 'unlimited' THEN RETURN; END IF;
    RETURN QUERY SELECT x.p, x.k, x.l FROM (VALUES
        (1, 'daily', 'traffic', g.daily_bytes), (2, 'weekly', 'traffic', g.weekly_bytes),
        (3, 'monthly', 'traffic', coalesce(c.monthly_override_bytes, g.monthly_bytes)),
        (4, 'daily', 'time', g.daily_seconds), (5, 'weekly', 'time', g.weekly_seconds), (6, 'monthly', 'time', g.monthly_seconds)
    ) AS x(n, p, k, l) WHERE x.l IS NOT NULL ORDER BY x.n;
END $$;

-- quotas._bucket(): the current bucket, created or reset (with its audit row) as Python does.
CREATE FUNCTION ng_radius.bucket(p_customer varchar, p_period text, p_kind text, p_now timestamptz)
RETURNS @APP_SCHEMA@.quota_buckets LANGUAGE plpgsql AS $$
DECLARE b @APP_SCHEMA@.quota_buckets; w record;
BEGIN
    SELECT * INTO b FROM quota_buckets WHERE customer_id = p_customer AND period = p_period AND kind = p_kind;
    w := ng_radius.period_window(p_period, p_now);
    IF NOT FOUND THEN
        INSERT INTO quota_buckets (id, customer_id, period, kind, used, period_start, next_reset_at)
        VALUES (gen_random_uuid()::text, p_customer, p_period, p_kind, 0, w.w_start, w.w_end) RETURNING * INTO b;
        RETURN b;
    END IF;
    IF p_now >= b.next_reset_at THEN
        PERFORM ng_radius.audit(p_customer, 'quota.reset',
            '{"kind": ' || ng_radius.pyjson(p_kind) || ', "next_period_start": ' || ng_radius.pyjson(ng_radius.iso(w.w_start))
            || ', "period": ' || ng_radius.pyjson(p_period) || ', "period_start": ' || ng_radius.pyjson(ng_radius.iso_session(b.period_start))
            || ', "used": ' || b.used || '}');
        UPDATE quota_buckets SET used = 0, period_start = w.w_start, next_reset_at = w.w_end WHERE id = b.id RETURNING * INTO b;
    END IF;
    RETURN b;
END $$;

-- quotas.period_exhausted(..., reset=True): stops at the first exhausted bucket, as Python does.
CREATE FUNCTION ng_radius.period_exhausted(c @APP_SCHEMA@.customers, g @APP_SCHEMA@.groups, p_now timestamptz, p_reset boolean)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE l record; b @APP_SCHEMA@.quota_buckets; v_used bigint;
BEGIN
    FOR l IN SELECT * FROM ng_radius.group_limits(c, g) LOOP
        IF p_reset THEN
            b := ng_radius.bucket(c.id, l.period, l.kind, p_now);
            v_used := b.used;
        ELSE
            SELECT CASE WHEN p_now < q.next_reset_at THEN q.used ELSE 0 END INTO v_used
            FROM quota_buckets q WHERE q.customer_id = c.id AND q.period = l.period AND q.kind = l.kind;
            v_used := coalesce(v_used, 0);
        END IF;
        IF v_used >= l.lim THEN RETURN true; END IF;
    END LOOP;
    RETURN false;
END $$;

-- business.services.parse_protocols()
CREATE FUNCTION ng_radius.parse_protocols(raw text) RETURNS text[] LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE j jsonb;
BEGIN
    j := coalesce(nullif(raw, ''), '[]')::jsonb;
    IF jsonb_typeof(j) <> 'array' OR EXISTS (SELECT 1 FROM jsonb_array_elements(j) e WHERE jsonb_typeof(e) <> 'string') THEN
        RAISE EXCEPTION 'protocols_invalid';
    END IF;
    RETURN ARRAY(SELECT DISTINCT e FROM jsonb_array_elements_text(j) e);
END $$;

CREATE FUNCTION ng_radius.family(f text) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE f WHEN 'classic_vpn' THEN ARRAY['sstp', 'l2tp', 'openvpn', 'ikev2']
                  WHEN 'proxy' THEN ARRAY['vless', 'vmess', 'trojan', 'shadowsocks']
                  WHEN 'wireguard' THEN ARRAY['wireguard']
                  WHEN 'ssh' THEN ARRAY['ssh'] END
$$;

CREATE FUNCTION ng_radius.all_engines() RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY['sstp', 'l2tp', 'openvpn', 'ikev2', 'vless', 'vmess', 'trojan', 'shadowsocks', 'wireguard', 'ssh']
$$;

CREATE FUNCTION ng_radius.intersect(a text[], b text[]) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(ARRAY(SELECT x FROM unnest(a) x WHERE x = ANY(b)), '{}')
$$;

CREATE FUNCTION ng_radius.minus(a text[], b text[]) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(ARRAY(SELECT x FROM unnest(a) x WHERE NOT (x = ANY(coalesce(b, '{}')))), '{}')
$$;

CREATE FUNCTION ng_radius.union_(a text[], b text[]) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(ARRAY(SELECT DISTINCT x FROM unnest(a || b) x), '{}')
$$;

-- business.services.reseller_protocols()
CREATE FUNCTION ng_radius.reseller_protocols(p_reseller varchar) RETURNS text[] LANGUAGE plpgsql STABLE AS $$
DECLARE allowed text[] := ng_radius.all_engines(); seen varchar[] := '{}'; rid varchar := p_reseller; r @APP_SCHEMA@.resellers;
BEGIN
    WHILE rid IS NOT NULL LOOP
        IF rid = ANY(seen) THEN RETURN '{}'; END IF;
        seen := seen || rid;
        SELECT * INTO r FROM resellers WHERE id = rid;
        IF NOT FOUND OR r.status <> 'active' THEN RETURN '{}'; END IF;
        IF coalesce(r.owner_root, 0) = 0 THEN
            allowed := ng_radius.intersect(allowed, ng_radius.parse_protocols(r.allowed_protocols));
        END IF;
        rid := r.parent_id;
    END LOOP;
    RETURN allowed;
END $$;

CREATE FUNCTION ng_radius.loose_json(raw text) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    RETURN coalesce(nullif(raw, ''), '{}')::jsonb;
EXCEPTION WHEN others THEN
    RETURN '{}'::jsonb;
END $$;

-- business.services.effective_protocols()
CREATE FUNCTION ng_radius.effective_protocols(c @APP_SCHEMA@.customers, g @APP_SCHEMA@.groups) RETURNS text[] LANGUAGE plpgsql STABLE AS $$
DECLARE ceiling text[]; allowed text[]; services jsonb; s jsonb; compiled text[] := '{}'; excepted text[] := '{}';
    stored jsonb; item record; engines text[];
BEGIN
    ceiling := ng_radius.reseller_protocols(c.reseller_id);
    allowed := ng_radius.intersect(ng_radius.parse_protocols(g.protocols), ceiling);
    IF c.services IS NOT NULL THEN
        services := c.services::jsonb;
        IF jsonb_typeof(services) <> 'array' THEN RAISE EXCEPTION 'services_invalid'; END IF;
        FOR s IN SELECT * FROM jsonb_array_elements(services) LOOP
            IF jsonb_typeof(s) <> 'string' OR ng_radius.family(s #>> '{}') IS NULL THEN RAISE EXCEPTION 'services_invalid'; END IF;
            compiled := ng_radius.union_(compiled, ng_radius.family(s #>> '{}'));
        END LOOP;
        allowed := ng_radius.intersect(allowed, compiled);
    END IF;
    IF c.legacy_protocol_ceiling IS NOT NULL THEN
        allowed := ng_radius.intersect(allowed, ng_radius.parse_protocols(c.legacy_protocol_ceiling));
    END IF;
    stored := ng_radius.loose_json(c.service_exceptions);
    IF jsonb_typeof(stored) = 'object' THEN
        FOR item IN SELECT * FROM jsonb_each(stored) LOOP
            IF ng_radius.family(item.key) IS NOT NULL AND jsonb_typeof(item.value) = 'object' THEN
                excepted := ng_radius.union_(excepted, ng_radius.family(item.key));
            END IF;
        END LOOP;
    END IF;
    stored := ng_radius.loose_json(c.service_overrides);
    IF jsonb_typeof(stored) = 'object' THEN
        FOR item IN SELECT * FROM jsonb_each(stored) LOOP
            engines := ng_radius.family(item.key);
            CONTINUE WHEN engines IS NULL;
            IF item.value = '"disabled"'::jsonb THEN
                allowed := ng_radius.minus(allowed, engines);
            ELSIF item.value = '"enabled"'::jsonb THEN
                allowed := ng_radius.union_(ng_radius.minus(allowed, engines),
                                            ng_radius.intersect(engines, ng_radius.union_(ceiling, excepted)));
            END IF;
        END LOOP;
    END IF;
    RETURN allowed;
END $$;

-- policy.protocol_allowed()
CREATE FUNCTION ng_radius.protocol_allowed(allowed text[], requested text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN requested IS NULL OR requested IN ('', 'classic', 'unknown') THEN allowed && ARRAY['openvpn', 'sstp', 'l2tp', 'ikev2']
        WHEN requested IN ('wireguard', 'proxy') THEN false
        ELSE requested = ANY(allowed) END
$$;

-- admission.online_in_subtree()
CREATE FUNCTION ng_radius.online_in_subtree(p_root varchar) RETURNS bigint LANGUAGE sql STABLE AS $$
    WITH RECURSIVE tree(id) AS (
        SELECT p_root::varchar UNION SELECT r.id FROM resellers r JOIN tree t ON r.parent_id = t.id)
    SELECT count(*) FROM sessions s JOIN customers c ON c.id = s.customer_id
    WHERE c.reseller_id IN (SELECT id FROM tree) AND s.state IN ('reserved', 'leased', 'open', 'uncertain', 'closing')
$$;

-- admission.latest_usage_unverified()
CREATE FUNCTION ng_radius.usage_unverified(p_customer varchar) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT coalesce((SELECT alarm = 'usage_unverified' FROM sessions WHERE customer_id = p_customer AND state = 'closed'
                     ORDER BY stopped_at DESC LIMIT 1), false)
$$;

-- admission.evaluate_customer(): the RADIUS call (online cap, unverified usage and protocol checked; quota buckets reset as reset_quota asks).
-- p_check_protocol: authorization asks; accounting does not, because the protocol verdict only sets `allowed`, which accounting never
-- reads (must_disconnect and the limits are decided before it). Skipping it is the one intended difference from the Python accounting
-- call, which would also refuse every packet of a customer whose stored protocol JSON is unreadable.
CREATE FUNCTION ng_radius.policy(c @APP_SCHEMA@.customers, g @APP_SCHEMA@.groups, p_now timestamptz, p_protocol text, p_reset boolean,
                                 p_check_protocol boolean DEFAULT true)
RETURNS ng_radius.policy_t LANGUAGE plpgsql AS $$
DECLARE p ng_radius.policy_t; rid varchar := c.reseller_id; seen varchar[] := '{}'; r @APP_SCHEMA@.resellers;
    blocked boolean := false; ancestors varchar[] := '{}'; ceilings integer[] := '{}'; online_caps integer[] := '{}';
    cap integer; ceil integer; i integer; tq bigint; expiry timestamptz;
BEGIN
    WHILE rid IS NOT NULL AND NOT (rid = ANY(seen)) LOOP
        seen := seen || rid;
        SELECT * INTO r FROM resellers WHERE id = rid;
        IF NOT FOUND OR r.status <> 'active' THEN blocked := true; EXIT; END IF;
        ancestors := ancestors || r.id;
        ceilings := ceilings || r.max_session_cap;
        online_caps := online_caps || r.max_online_users;
        rid := r.parent_id;
    END LOOP;
    expiry := ng_radius.expiry(c, p_now);
    IF cardinality(ceilings) = 0 THEN ceilings := ARRAY[1]; END IF;
    cap := coalesce(c.session_cap_override, g.session_cap);
    FOREACH ceil IN ARRAY ceilings LOOP cap := ng_radius.tighter(cap, ceil); END LOOP;
    IF cap <> -1 AND cap < 1 THEN RAISE EXCEPTION 'session_cap'; END IF;
    tq := ng_radius.traffic_quota(c.quota_mode, c.traffic_quota_bytes, g.traffic_quota_bytes, g.quota_mode);
    p := ROW(c.id, false, NULL, cap, tq, g.online_time_quota_seconds, expiry, g.session_timeout_seconds,
             g.idle_timeout_seconds, false, g.subservice_cap)::ng_radius.policy_t;
    IF blocked THEN
        p.deny_reason := 'reseller_disabled'; p.must_disconnect := true; RETURN p;
    END IF;
    FOR i IN 1..cardinality(ancestors) LOOP
        IF online_caps[i] IS NOT NULL AND ng_radius.online_in_subtree(ancestors[i]) >= online_caps[i] THEN
            p.deny_reason := 'reseller_online_cap'; RETURN p;
        END IF;
    END LOOP;
    p.must_disconnect := true;
    IF c.status <> 'active' THEN p.deny_reason := 'disabled'; RETURN p; END IF;
    IF expiry IS NOT NULL AND p_now >= expiry THEN p.deny_reason := 'expired'; RETURN p; END IF;
    IF tq IS NOT NULL AND c.bytes_in + c.bytes_out >= tq THEN p.deny_reason := 'quota_exhausted'; RETURN p; END IF;
    IF coalesce(c.quota_mode, '') NOT IN ('unlimited', 'limited') AND g.renewal_bytes IS NOT NULL AND g.traffic_quota_bytes IS NULL
       AND coalesce(c.renewal_used, 0) >= g.renewal_bytes THEN
        p.deny_reason := 'quota_exhausted'; RETURN p;
    END IF;
    IF g.online_time_quota_seconds IS NOT NULL AND c.online_seconds >= g.online_time_quota_seconds THEN
        p.deny_reason := 'quota_exhausted'; RETURN p;
    END IF;
    IF ng_radius.period_exhausted(c, g, p_now, p_reset) THEN p.deny_reason := 'quota_exhausted'; RETURN p; END IF;
    IF tq IS NOT NULL AND ng_radius.usage_unverified(c.id) THEN p.deny_reason := 'usage_unverified'; RETURN p; END IF;
    p.must_disconnect := false;
    IF p_check_protocol AND NOT ng_radius.protocol_allowed(ng_radius.effective_protocols(c, g), p_protocol) THEN
        p.deny_reason := 'protocol_denied'; RETURN p;
    END IF;
    p.allowed := true;
    RETURN p;
END $$;

-- quotas.apply_usage(): returns 'quota_exhausted' or NULL.
CREATE FUNCTION ng_radius.apply_usage(p_customer varchar, g @APP_SCHEMA@.groups, p_bytes bigint, p_seconds bigint, p_now timestamptz)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE c @APP_SCHEMA@.customers; exhausted text; l record; b @APP_SCHEMA@.quota_buckets; amount bigint; v_used bigint;
BEGIN
    SELECT * INTO c FROM customers WHERE id = p_customer;
    IF coalesce(c.quota_mode, '') NOT IN ('unlimited', 'limited') AND g.renewal_bytes IS NOT NULL AND g.traffic_quota_bytes IS NULL THEN
        UPDATE customers SET renewal_used = coalesce(renewal_used, 0) + coalesce(p_bytes, 0) WHERE id = p_customer RETURNING renewal_used INTO v_used;
        IF v_used >= g.renewal_bytes THEN exhausted := 'quota_exhausted'; END IF;
    END IF;
    FOR l IN SELECT * FROM ng_radius.group_limits(c, g) LOOP
        b := ng_radius.bucket(p_customer, l.period, l.kind, p_now);
        amount := CASE WHEN l.kind = 'traffic' THEN p_bytes ELSE p_seconds END;
        IF amount <> 0 THEN
            UPDATE quota_buckets q SET used = q.used + amount WHERE q.id = b.id RETURNING q.* INTO b;
        END IF;
        IF b.used >= l.lim THEN exhausted := 'quota_exhausted'; END IF;
    END LOOP;
    RETURN exhausted;
END $$;

-- ---------------------------------------------------------------- sessions (ng.sessions.engine / sql)

CREATE FUNCTION ng_radius.lock_customer(p_customer varchar) RETURNS void LANGUAGE sql AS $$
    SELECT 1 FROM customers WHERE id = p_customer FOR UPDATE
$$;

CREATE FUNCTION ng_radius.count_holding(p_customer varchar, p_class text) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
    PERFORM ng_radius.lock_customer(p_customer);
    SELECT count(*) INTO n FROM sessions WHERE customer_id = p_customer
        AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing')
        AND (p_class IS NULL OR coalesce(nullif(service_class, ''), 'master') = p_class);
    RETURN n;
END $$;

CREATE FUNCTION ng_radius.add_usage(p_customer varchar, p_in bigint, p_out bigint, p_seconds bigint) RETURNS void LANGUAGE sql AS $$
    UPDATE customers SET bytes_in = bytes_in + p_in, bytes_out = bytes_out + p_out, online_seconds = online_seconds + p_seconds
    WHERE id = p_customer
$$;

-- engine._close(): changes the record; the caller saves it.
CREATE FUNCTION ng_radius.close(s @APP_SCHEMA@.sessions, p_when timestamptz, p_reason text) RETURNS @APP_SCHEMA@.sessions LANGUAGE plpgsql AS $$
DECLARE online bigint := 0;
BEGIN
    IF s.started_at IS NOT NULL AND p_when IS NOT NULL AND p_when >= s.started_at THEN
        online := floor(extract(epoch FROM (p_when - s.started_at)))::bigint;
    END IF;
    IF s.customer_id IS NOT NULL AND (s.billed_in <> 0 OR s.billed_out <> 0 OR online <> 0) THEN
        PERFORM ng_radius.lock_customer(s.customer_id);
        PERFORM ng_radius.add_usage(s.customer_id, 0, 0, online);
    END IF;
    s.state := 'closed'; s.stopped_at := p_when; s.close_reason := p_reason;
    RETURN s;
END $$;

-- SqlStore.save()
CREATE FUNCTION ng_radius.save(s @APP_SCHEMA@.sessions) RETURNS void LANGUAGE sql AS $$
    UPDATE sessions SET customer_id = nullif(s.customer_id, ''), boot_id = s.boot_id, acct_session_id = nullif(s.acct_session_id, ''),
        attempt_key = s.attempt_key, state = s.state, username = s.username, billed_in = s.billed_in, billed_out = s.billed_out,
        gen_in = s.gen_in, gen_out = s.gen_out, counter_generation = s.counter_generation, last_event_at = s.last_event_at,
        started_at = s.started_at, stopped_at = s.stopped_at, close_reason = s.close_reason, alarm = s.alarm,
        disconnect_status = s.disconnect_status, disconnect_attempts = s.disconnect_attempts, framed_ip = s.framed_ip,
        calling_station_id = coalesce(s.calling_station_id, ''), service_class = coalesce(nullif(s.service_class, ''), 'master'),
        access_protocol = coalesce(s.access_protocol, ''), leased_at = s.leased_at
    WHERE id = s.id
$$;

-- usage.apply_counter() for one direction.
CREATE FUNCTION ng_radius.apply_counter(billed bigint, gv bigint, gen integer, new_value bigint, p_event timestamptz,
                                        p_last timestamptz, allow_reset boolean, legacy boolean,
                                        OUT o_billed bigint, OUT o_gv bigint, OUT o_gen integer, OUT applied boolean)
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    o_billed := billed; o_gv := gv; o_gen := gen; applied := false;
    IF p_last IS NOT NULL AND p_event < p_last THEN RETURN; END IF;
    IF new_value >= gv THEN
        o_billed := billed + (new_value - gv); o_gv := new_value; applied := true; RETURN;
    END IF;
    IF NOT allow_reset OR p_event = p_last THEN RETURN; END IF;
    IF legacy AND 4294967296 - 16777216 <= gv AND gv < 4294967296 AND new_value < 16777216 THEN
        o_billed := billed + 4294967296 - gv + new_value; o_gv := new_value; applied := true; RETURN;
    END IF;
    o_billed := billed + new_value; o_gv := new_value; o_gen := gen + 1; applied := true;
END $$;

CREATE FUNCTION ng_radius.total_bytes(octets bigint, gigawords bigint) RETURNS bigint LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    IF octets < 0 OR octets > 4294967295 OR gigawords < 0 THEN RAISE EXCEPTION 'counter_range'; END IF;
    RETURN (gigawords << 32) + octets;
END $$;

-- ---------------------------------------------------------------- settings

CREATE FUNCTION ng_radius.setting(p_key text, p_default integer) RETURNS integer LANGUAGE sql STABLE AS $$
    SELECT coalesce((SELECT value::integer FROM radius_native_settings WHERE key = p_key), p_default)
$$;

-- ---------------------------------------------------------------- accounting (RadiusPolicy.accounting + engine.handle_accounting)

CREATE FUNCTION ng_radius.accounting(
    p_status text, p_nas_ip text, p_src_ip text, p_user_hex text, p_sid_hex text, p_event text, p_delay text,
    p_in_oct text, p_in_giga text, p_out_oct text, p_out_giga text, p_authenticator text, p_class_hex text,
    p_framed_ip text, p_calling_hex text, p_called_hex text, p_port_id_hex text, p_connect_hex text,
    p_port_type text, p_service_type text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = @APP_SCHEMA@, pg_temp AS $$
DECLARE
    v_status text := btrim(coalesce(p_status, ''));
    v_user text := ng_radius.attr_text(p_user_hex);
    v_sid text := ng_radius.attr_text(p_sid_hex);
    v_nas_ip text := coalesce(nullif(btrim(coalesce(p_nas_ip, '')), ''), btrim(coalesce(p_src_ip, '')));
    v_class text := ng_radius.attr_octets(p_class_hex);
    v_framed text := nullif(btrim(coalesce(p_framed_ip, '')), '');
    v_calling text := ng_radius.attr_text(p_calling_hex);
    v_called text := ng_radius.attr_text(p_called_hex);
    v_port_id text := ng_radius.attr_text(p_port_id_hex);
    v_connect text := ng_radius.attr_text(p_connect_hex);
    v_port_type text := btrim(coalesce(p_port_type, ''));
    v_service text := btrim(coalesce(p_service_type, ''));
    v_auth text := coalesce(p_authenticator, '');
    in_oct bigint := ng_radius.attr_int(p_in_oct); in_giga bigint := ng_radius.attr_int(p_in_giga);
    out_oct bigint := ng_radius.attr_int(p_out_oct); out_giga bigint := ng_radius.attr_int(p_out_giga);
    in_giga_present boolean := btrim(coalesce(p_in_giga, '')) <> '';
    out_giga_present boolean := btrim(coalesce(p_out_giga, '')) <> '';
    counters_present boolean := coalesce(p_in_oct, '') <> '' OR coalesce(p_out_oct, '') <> '' OR coalesce(p_in_giga, '') <> '' OR coalesce(p_out_giga, '') <> '';
    received bigint := floor(extract(epoch FROM ng_radius.now()))::bigint;
    epoch bigint; source text; ev timestamptz; ev_text text; delay text;
    n @APP_SCHEMA@.nas; c @APP_SCHEMA@.customers; g @APP_SCHEMA@.groups; pol ng_radius.policy_t; have_policy boolean := false;
    s @APP_SCHEMA@.sessions; extra @APP_SCHEMA@.sessions; found_s boolean := false; boot integer; fp text; claimed text;
    before_in bigint; before_out bigint; before_online bigint; after_c @APP_SCHEMA@.customers;
    cin record; cout record; incoming bigint; outgoing bigint; over_cap boolean; usage record; elapsed bigint;
    disconnect boolean := false; duplicate boolean := false; settled text; delta_bytes bigint; delta_time bigint;
    reason text; candidates @APP_SCHEMA@.sessions[]; matched @APP_SCHEMA@.sessions[]; k integer; stations integer;
BEGIN
    -- bridge._event_timestamp()
    IF ng_radius.attr_text(encode(convert_to(coalesce(p_event, ''), 'UTF8'), 'hex')) <> '' THEN
        epoch := ng_radius.radius_seconds(ng_radius.attr_text(encode(convert_to(p_event, 'UTF8'), 'hex')), 'invalid_event_timestamp');
        IF NOT (0 < epoch AND epoch <= received + 300) THEN RAISE EXCEPTION 'invalid_event_timestamp'; END IF;
        source := 'nas';
    ELSE
        delay := ng_radius.attr_text(encode(convert_to(coalesce(p_delay, ''), 'UTF8'), 'hex'));
        IF delay <> '' THEN
            epoch := received - ng_radius.radius_seconds(delay, 'invalid_acct_delay_time');
            source := 'delay';
        ELSE
            epoch := received; source := 'receive';
        END IF;
        IF epoch <= 0 THEN RAISE EXCEPTION 'invalid_acct_delay_time'; END IF;
    END IF;
    ev := to_timestamp(epoch);
    ev_text := ng_radius.iso(ev);

    IF v_status IN ('Start', 'Interim-Update', 'Stop') THEN
        PERFORM pg_advisory_xact_lock_shared(1670405744, 2);
    ELSE
        PERFORM pg_advisory_xact_lock(1670405744, 2);
    END IF;
    -- RadiusPolicy.accounting: every receipt received before the sweep's watermark is gone, so an older event cannot be told from a
    -- duplicate any more; acknowledge it, change nothing. Read under the lock the sweep takes to move the watermark.
    IF ev < (SELECT value::timestamptz FROM radius_native_settings WHERE key = 'receipts_swept_before') THEN
        RETURN 'ok:ignored_too_old';
    END IF;
    SELECT * INTO n FROM nas WHERE radius_source_address = v_nas_ip;
    IF NOT FOUND THEN RETURN 'fail:unknown_nas'; END IF;
    IF v_sid <> '' THEN
        PERFORM pg_advisory_xact_lock(hashtextextended('radius-session:' || n.id || ':' || v_sid, 0));
    END IF;
    SELECT * INTO c FROM customers WHERE username = v_user FOR UPDATE;
    IF FOUND THEN
        SELECT * INTO g FROM groups WHERE id = c.group_id;
        pol := ng_radius.policy(c, g, ev, NULL, true, false);
        have_policy := true;
        SELECT * INTO c FROM customers WHERE id = c.id;
        before_in := c.bytes_in; before_out := c.bytes_out; before_online := c.online_seconds;
    END IF;

    -- ---- engine.handle_accounting
    IF v_status IN ('Accounting-On', 'Accounting-Off') THEN
        IF source = 'nas' THEN
            fp := ng_radius.sha256('["nas-event",' || ng_radius.pyjson(n.id) || ',' || ng_radius.pyjson(v_status) || ',' || ng_radius.pyjson(ev_text) || ']');
        ELSE
            fp := ng_radius.sha256(concat_ws('|', v_status, n.id, '0', v_sid, CASE WHEN v_auth = '' THEN ev_text ELSE '' END,
                                             in_oct, in_giga, out_oct, out_giga, v_auth, '0'));
        END IF;
        IF source = 'nas' AND EXISTS (SELECT 1 FROM packet_receipts WHERE fingerprint = ng_radius.sha256(concat_ws('|',
                v_status, n.id, '0', v_sid, ev_text, in_oct, in_giga, out_oct, out_giga, v_auth, '0'))) THEN
            RETURN 'ok:duplicate';
        END IF;
        INSERT INTO packet_receipts (fingerprint, nas_id, received_at) VALUES (fp, n.id, ng_radius.now())
            ON CONFLICT (fingerprint) DO NOTHING RETURNING fingerprint INTO claimed;
        IF claimed IS NULL THEN RETURN 'ok:duplicate'; END IF;
        UPDATE nas SET boot_id = boot_id + 1 WHERE id = n.id RETURNING boot_id INTO boot;
        UPDATE sessions SET state = 'uncertain', alarm = 'nas_reboot'
        WHERE nas_id = n.id AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing') AND boot_id < boot;
        RETURN 'ok:reboot';
    END IF;
    IF v_status NOT IN ('Start', 'Interim-Update', 'Stop') THEN RETURN 'fail:unknown_status'; END IF;

    -- engine._resolve_session()
    boot := n.boot_id;
    IF v_class <> '' THEN
        SELECT * INTO s FROM sessions WHERE id = v_class;
        IF FOUND AND s.nas_id = n.id AND s.username = v_user AND (coalesce(s.acct_session_id, '') = '' OR s.acct_session_id = v_sid) THEN
            IF v_sid <> '' AND coalesce(s.acct_session_id, '') = '' THEN s.acct_session_id := v_sid; END IF;
            found_s := true;
        END IF;
    END IF;
    IF NOT found_s AND v_sid <> '' THEN
        SELECT * INTO s FROM sessions WHERE nas_id = n.id AND boot_id = n.boot_id AND acct_session_id = v_sid;
        found_s := FOUND;
        IF NOT found_s THEN
            SELECT * INTO s FROM sessions WHERE nas_id = n.id AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing')
                AND acct_session_id = v_sid LIMIT 1;
            found_s := FOUND;
        END IF;
    END IF;
    IF NOT found_s AND v_user <> '' AND v_sid <> '' THEN
        -- engine._bind_unassigned_lease()
        candidates := ARRAY(SELECT x FROM sessions x WHERE x.nas_id = n.id AND x.state IN ('reserved', 'leased', 'open', 'uncertain', 'closing')
                            AND x.state = 'leased' AND x.username = v_user AND x.acct_session_id IS NULL);
        IF v_calling <> '' THEN
            matched := ARRAY(SELECT x FROM unnest(candidates) x WHERE x.calling_station_id = v_calling);
            IF cardinality(matched) = 1 THEN candidates := matched; END IF;
        END IF;
        SELECT count(DISTINCT x.calling_station_id) INTO stations FROM unnest(candidates) x;
        IF cardinality(candidates) > 1 AND stations = 1 THEN
            FOR k IN 2..cardinality(candidates) LOOP
                extra := ng_radius.close(candidates[k], ev, 'duplicate_lease');
                PERFORM ng_radius.save(extra);
            END LOOP;
            candidates := ARRAY[candidates[1]];
        END IF;
        IF cardinality(candidates) = 1 THEN
            s := candidates[1];
            s.acct_session_id := v_sid;
            IF s.alarm = 'acct_session_id_missing' THEN s.alarm := NULL; END IF;
            found_s := true;
        END IF;
    END IF;
    IF found_s THEN boot := s.boot_id; END IF;

    -- engine._fingerprint()
    IF source = 'nas' THEN
        fp := ng_radius.sha256('["sample",' || ng_radius.pyjson(n.id) || ',' || boot || ',' || ng_radius.pyjson(v_status) || ','
            || ng_radius.pyjson(ev_text) || ',' || ng_radius.pyjson(v_user) || ',' || ng_radius.pyjson(v_sid) || ','
            || ng_radius.pyjson(v_class) || ',' || in_oct || ',' || in_giga || ',' || out_oct || ',' || out_giga || ','
            || counters_present || ',' || in_giga_present || ',' || out_giga_present || ',' || ng_radius.pyjson(v_framed) || ','
            || ng_radius.pyjson(v_calling) || ',' || ng_radius.pyjson(v_called) || ',' || ng_radius.pyjson(v_port_id) || ','
            || ng_radius.pyjson(v_connect) || ',' || ng_radius.pyjson(v_port_type) || ',' || ng_radius.pyjson(v_service) || ']');
    ELSE
        fp := ng_radius.sha256(concat_ws('|', v_status, n.id, boot, v_sid, CASE WHEN v_auth = '' THEN ev_text ELSE '' END,
                                         in_oct, in_giga, out_oct, out_giga, v_auth, '0'));
    END IF;
    INSERT INTO packet_receipts (fingerprint, nas_id, received_at) VALUES (fp, n.id, ng_radius.now())
        ON CONFLICT (fingerprint) DO NOTHING RETURNING fingerprint INTO claimed;
    IF claimed IS NULL THEN
        duplicate := true; reason := 'duplicate';
    ELSIF found_s AND v_user <> '' AND s.username <> v_user THEN
        RETURN 'ok:ignored_user_mismatch';
    ELSIF found_s AND s.last_event_at IS NOT NULL AND ev < s.last_event_at THEN
        reason := 'ignored_stale';
    END IF;
    IF reason IS NULL THEN
        IF boot = n.boot_id AND n.accounting_seen_boot <> boot THEN
            UPDATE nas SET accounting_seen_boot = boot WHERE id = n.id;
        END IF;
        IF found_s AND s.state = 'closed' THEN
            IF NOT (s.close_reason IN ('lease_expired', 'lease_cleared') AND s.started_at IS NULL) THEN
                duplicate := true; reason := 'ignored_closed';
            ELSE
                -- engine._revive_expired_lease()
                over_cap := false;
                IF have_policy AND s.customer_id IS NOT NULL AND pol.session_cap <> -1 THEN
                    over_cap := ng_radius.cap_reached(ng_radius.count_holding(s.customer_id, coalesce(nullif(s.service_class, ''), 'master')), pol.session_cap);
                END IF;
                s.state := 'open'; s.stopped_at := NULL; s.close_reason := NULL;
                IF s.started_at IS NULL THEN s.started_at := ev; END IF;
                s.alarm := CASE WHEN over_cap THEN 'admission_exceeded' ELSE 'late_start_after_lease_expiry' END;
                IF over_cap THEN s.disconnect_status := 'requested'; END IF;
            END IF;
        ELSIF found_s AND v_status = 'Start' AND s.started_at IS NOT NULL THEN
            duplicate := true; reason := 'duplicate_start';
        END IF;
    END IF;

    IF reason IS NULL THEN
        IF NOT found_s THEN
            -- engine._materialize()
            s := NULL;
            s.id := ng_radius.new_id(); s.nas_id := n.id; s.boot_id := boot; s.acct_session_id := v_sid;
            s.attempt_key := 'acct|' || n.id || '|' || v_sid; s.state := 'open'; s.username := v_user; s.started_at := ev;
            s.customer_id := CASE WHEN have_policy THEN pol.customer_id END;
            s.disconnect_status := 'none'; s.billed_in := 0; s.billed_out := 0; s.gen_in := 0; s.gen_out := 0;
            s.counter_generation := 1; s.disconnect_attempts := 0; s.calling_station_id := ''; s.service_class := 'master';
            IF s.customer_id IS NOT NULL AND pol.session_cap <> -1
               AND ng_radius.cap_reached(ng_radius.count_holding(s.customer_id, 'master'), pol.session_cap) THEN
                s.alarm := 'admission_exceeded'; s.disconnect_status := 'requested';
            END IF;
            s.access_protocol := ng_radius.classify(v_called, v_port_id, v_connect);
            IF s.customer_id IS NOT NULL THEN PERFORM ng_radius.lock_customer(s.customer_id); END IF;
            INSERT INTO sessions (id, customer_id, nas_id, boot_id, acct_session_id, attempt_key, state, username, billed_in, billed_out,
                gen_in, gen_out, counter_generation, last_event_at, started_at, stopped_at, close_reason, alarm, disconnect_status,
                disconnect_attempts, framed_ip, calling_station_id, access_protocol, service_class, leased_at)
            VALUES (s.id, s.customer_id, s.nas_id, s.boot_id, nullif(s.acct_session_id, ''), s.attempt_key, s.state, s.username, 0, 0,
                0, 0, 1, NULL, s.started_at, NULL, NULL, s.alarm, s.disconnect_status, 0, NULL, '', s.access_protocol, 'master', NULL);
            found_s := true;
        END IF;
        IF coalesce(s.access_protocol, '') = '' THEN s.access_protocol := ng_radius.classify(v_called, v_port_id, v_connect); END IF;
        IF counters_present THEN
            -- engine._apply_usage()
            incoming := ng_radius.total_bytes(in_oct, in_giga);
            outgoing := ng_radius.total_bytes(out_oct, out_giga);
            cin := ng_radius.apply_counter(s.billed_in, s.gen_in, s.counter_generation, incoming, ev, s.last_event_at, source = 'nas', NOT in_giga_present);
            cout := ng_radius.apply_counter(s.billed_out, s.gen_out, s.counter_generation, outgoing, ev, s.last_event_at, source = 'nas', NOT out_giga_present);
            IF cin.applied AND cout.applied THEN
                IF s.customer_id IS NOT NULL THEN
                    PERFORM ng_radius.lock_customer(s.customer_id);
                    PERFORM ng_radius.add_usage(s.customer_id, cin.o_billed - s.billed_in, cout.o_billed - s.billed_out, 0);
                END IF;
                s.billed_in := cin.o_billed; s.gen_in := cin.o_gv; s.billed_out := cout.o_billed; s.gen_out := cout.o_gv;
                s.counter_generation := greatest(cin.o_gen, cout.o_gen); s.last_event_at := ev;
            ELSE
                IF v_status = 'Stop' THEN s.alarm := 'usage_unverified'; END IF;
                IF s.customer_id IS NOT NULL THEN PERFORM ng_radius.lock_customer(s.customer_id); END IF;
            END IF;
            IF v_framed IS NOT NULL THEN s.framed_ip := v_framed; END IF;
        ELSIF v_status IN ('Interim-Update', 'Stop') THEN
            s.alarm := 'usage_unverified';
        END IF;
        IF v_status = 'Start' OR s.state = 'leased' THEN
            s.state := 'open';
            IF s.started_at IS NULL THEN s.started_at := ev; END IF;
        END IF;
        IF v_status = 'Stop' THEN
            s := ng_radius.close(s, ev, 'accounting_stop');
            PERFORM ng_radius.save(s);
            reason := 'closed';
        ELSE
            -- engine._enforce_limits()
            IF have_policy AND s.customer_id IS NOT NULL THEN
                IF pol.must_disconnect THEN
                    IF s.disconnect_status = 'none' THEN s.disconnect_status := 'requested'; END IF;
                    s.alarm := coalesce(pol.deny_reason, 'policy');
                    disconnect := true;
                ELSE
                    SELECT bytes_in, bytes_out, online_seconds INTO usage FROM customers WHERE id = s.customer_id;
                    elapsed := 0;
                    IF s.started_at IS NOT NULL AND ev >= s.started_at THEN
                        elapsed := floor(extract(epoch FROM (ev - s.started_at)))::bigint;
                    END IF;
                    IF (pol.traffic_quota IS NOT NULL AND usage.bytes_in + usage.bytes_out >= pol.traffic_quota)
                       OR (pol.time_quota IS NOT NULL AND usage.online_seconds + elapsed >= pol.time_quota)
                       OR (pol.expires_at IS NOT NULL AND ev >= pol.expires_at) THEN
                        IF s.disconnect_status = 'none' THEN s.disconnect_status := 'requested'; END IF;
                        s.alarm := CASE WHEN (pol.traffic_quota IS NOT NULL AND usage.bytes_in + usage.bytes_out >= pol.traffic_quota)
                                          OR (pol.time_quota IS NOT NULL AND usage.online_seconds + elapsed >= pol.time_quota)
                                        THEN 'quota_exhausted' ELSE 'expired' END;
                        disconnect := true;
                    ELSE
                        disconnect := s.disconnect_status = 'requested';
                    END IF;
                END IF;
            END IF;
            PERFORM ng_radius.save(s);
            reason := s.state;
        END IF;
    END IF;

    -- RadiusPolicy.accounting after the engine
    IF have_policy THEN
        SELECT * INTO after_c FROM customers WHERE id = c.id;
        IF found_s AND s.started_at IS NOT NULL AND after_c.first_login_at IS NULL THEN
            UPDATE customers SET first_login_at = s.started_at WHERE id = c.id;
        END IF;
        delta_bytes := (after_c.bytes_in - before_in) + (after_c.bytes_out - before_out);
        delta_time := after_c.online_seconds - before_online;
        IF delta_bytes <> 0 OR delta_time <> 0 THEN
            settled := ng_radius.apply_usage(c.id, g, delta_bytes, delta_time, ev);
        END IF;
        IF settled IS NOT NULL AND found_s AND s.state <> 'closed' THEN
            IF s.disconnect_status = 'none' THEN s.disconnect_status := 'requested'; END IF;
            s.alarm := settled;
            PERFORM ng_radius.save(s);
            disconnect := true;
        END IF;
    END IF;
    IF coalesce(n.disconnect_port, 0) <> 0 AND disconnect AND NOT duplicate AND found_s AND s.state <> 'closed'
       AND coalesce(s.acct_session_id, '') <> '' AND s.disconnect_status <> 'acked' AND s.disconnect_attempts < 3 THEN
        INSERT INTO radius_disconnect_queue (session_id, requested_at) VALUES (s.id, clock_timestamp()) ON CONFLICT (session_id) DO NOTHING;
        PERFORM pg_notify('ng_radius_disconnect', s.id);
    END IF;
    RETURN 'ok:' || coalesce(reason, 'ok');
END $$;

-- business.services.backend_allowed(group, "nas", id): None allows; otherwise `"nas:<id>" in json.loads(permitted_ras)`.
CREATE FUNCTION ng_radius.ras_allowed(permitted text, wanted text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE j jsonb;
BEGIN
    IF permitted IS NULL THEN RETURN true; END IF;
    j := permitted::jsonb;
    RETURN CASE jsonb_typeof(j)
        WHEN 'array' THEN j @> jsonb_build_array(wanted)
        WHEN 'object' THEN j ? wanted
        WHEN 'string' THEN position(wanted IN (j #>> '{}')) > 0
        ELSE false END;
END $$;

-- ---------------------------------------------------------------- Multi-Login (ng.domain.concurrency, channel "radius")

CREATE TYPE ng_radius.blocker_t AS (kind text, protocol text, state text, age bigint, since timestamptz, ref text);

-- concurrency._age(): whole seconds since a moment, never negative.
CREATE FUNCTION ng_radius.age_s(p_now timestamptz, p_then timestamptz) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN p_then IS NULL THEN NULL ELSE greatest(0, trunc(extract(epoch FROM p_now - p_then)))::bigint END
$$;

-- concurrency.family()
CREATE FUNCTION ng_radius.login_family(p text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE lower(coalesce(p, '')) WHEN 'wireguard' THEN 'wireguard' WHEN 'vless' THEN 'proxy' WHEN 'vmess' THEN 'proxy'
        WHEN 'trojan' THEN 'proxy' WHEN 'shadowsocks' THEN 'proxy' ELSE 'classic' END
$$;

-- concurrency.evaluate() + record() for an Access-Request: every connection that uses the customer's Multi-Login allowance, each counted
-- once, across Classic VPN (RADIUS sessions), WireGuard (recent handshakes), panel clients (online read-back) and app profiles handed out
-- but not yet visible. admit calls it under the customer's row lock right after the cap check, where RadiusPolicy._concurrency_gate runs,
-- so two simultaneous logins cannot both pass. Returns 'concurrency_limit_reached' when the rule is enforced and the allowance is used up,
-- NULL otherwise. A failure of the rule never refuses a login (fail open, as the Python gate).
CREATE FUNCTION ng_radius.concurrency_gate(p_customer varchar, p_cap integer, p_now timestamptz, p_protocol text, p_calling text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    st @APP_SCHEMA@.concurrency_settings; v_stale integer; v_evidence integer; v_hold integer; v_user text; services jsonb := '{}';
    radius ng_radius.blocker_t[] := '{}'; wg ng_radius.blocker_t[] := '{}'; px ng_radius.blocker_t[] := '{}'; pending ng_radius.blocker_t[] := '{}';
    waiting ng_radius.blocker_t[] := '{}'; free ng_radius.blocker_t[]; seen ng_radius.blocker_t[]; all_b ng_radius.blocker_t[];
    adm ng_radius.blocker_t; b ng_radius.blocker_t; r record; item jsonb; v_age bigint; i integer; hit integer; keys text[] := '{}';
    fam text; proto text; v_detail text;
BEGIN
    SELECT * INTO st FROM concurrency_settings WHERE id = 'default';
    IF NOT FOUND OR coalesce(st.mode, 'off') NOT IN ('monitor', 'enforce') THEN RETURN NULL; END IF;
    IF st.scope IS DISTINCT FROM 'all' AND NOT EXISTS (SELECT 1 FROM concurrency_scope WHERE customer_id = p_customer) THEN RETURN NULL; END IF;
    BEGIN
        v_stale := coalesce(nullif(st.stale_seconds, 0), 600);
        v_evidence := coalesce(nullif(st.evidence_seconds, 0), 180);
        v_hold := coalesce(nullif(st.hold_seconds, 0), 120);
        -- radius_evidence(): seats AccountingPlus itself holds, minus silent ones and the same station reconnecting
        FOR r IN SELECT * FROM sessions WHERE customer_id = p_customer AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing') ORDER BY id LOOP
            v_age := ng_radius.age_s(p_now, coalesce(r.last_event_at, r.started_at, r.leased_at));
            CONTINUE WHEN v_age IS NOT NULL AND v_age > v_stale;
            CONTINUE WHEN r.state = 'uncertain' AND p_calling <> '' AND r.calling_station_id = p_calling;
            radius := radius || ROW('radius', coalesce(nullif(r.access_protocol, ''), 'classic'), r.state, v_age, coalesce(r.started_at, r.leased_at), '')::ng_radius.blocker_t;
        END LOOP;
        -- wireguard_evidence(): one place per peer whose handshake (corrected for the read's age) is recent
        FOR r IN SELECT p.id AS peer_id, pl.handshake_seconds, pl.observed_at, pl.actual_state FROM wg_placements pl JOIN wg_peers p ON pl.peer_id = p.id
                 WHERE p.customer_id = p_customer AND p.enabled = 1 AND pl.handshake_seconds IS NOT NULL ORDER BY pl.id LOOP
            CONTINUE WHEN r.actual_state IN ('disabled', 'missing', 'duplicate');
            v_age := ng_radius.age_s(p_now, r.observed_at);
            CONTINUE WHEN v_age IS NULL OR v_age > v_evidence;
            v_age := r.handshake_seconds + v_age;
            CONTINUE WHEN v_age > 180;
            b := ROW('wireguard', 'wireguard', 'handshake', v_age, p_now - make_interval(secs => v_age), r.peer_id)::ng_radius.blocker_t;
            hit := NULL;
            FOR i IN 1 .. coalesce(array_length(wg, 1), 0) LOOP
                IF wg[i].ref = b.ref THEN hit := i; END IF;
            END LOOP;
            IF hit IS NULL THEN wg := wg || b; ELSIF b.age < wg[hit].age THEN wg[hit] := b; END IF;
        END LOOP;
        -- proxy_evidence(): one place per online panel client
        v_user := coalesce((SELECT username FROM customers WHERE id = p_customer), '');
        FOR r IN SELECT * FROM ras_assignments WHERE customer_id = p_customer AND online_state = 'online' AND sync_state <> 'removed' ORDER BY id LOOP
            v_age := ng_radius.age_s(p_now, r.last_readback);
            CONTINUE WHEN v_age IS NULL OR v_age > v_evidence;
            b := ROW('proxy', 'proxy', 'online', v_age, r.last_readback, r.endpoint_id || ':' || coalesce(nullif(r.remote_email, ''), v_user))::ng_radius.blocker_t;
            hit := NULL;
            FOR i IN 1 .. coalesce(array_length(px, 1), 0) LOOP
                IF px[i].ref = b.ref THEN hit := i; END IF;
            END LOOP;
            IF hit IS NULL THEN px := px || b; ELSIF b.age < px[hit].age THEN px[hit] := b; END IF;
        END LOOP;
        -- service_protocols() and admission_evidence() for the families a router cannot see (WireGuard, panel protocols)
        FOR item IN SELECT e.value FROM client_settings cs, jsonb_array_elements(coalesce(nullif(cs.services_json, ''), '[]')::jsonb) e WHERE cs.id = 'default' LOOP
            IF jsonb_typeof(item) = 'object' AND coalesce(item ->> 'id', '') <> '' AND coalesce(item ->> 'protocol', '') <> '' THEN
                services := services || jsonb_build_object(item ->> 'id', item ->> 'protocol');
            END IF;
        END LOOP;
        SELECT services || coalesce(jsonb_object_agg('px-' || id, protocol), '{}') INTO services FROM ras_assignments WHERE customer_id = p_customer;
        SELECT services || coalesce(jsonb_object_agg('wg-' || id, 'wireguard'), '{}') INTO services FROM wg_peers WHERE customer_id = p_customer;
        FOR r IN SELECT i2.service_id, i2.used_at, s.id AS sid FROM client_intents i2 JOIN client_sessions s ON i2.session_id = s.id
                 WHERE s.customer_id = p_customer AND i2.used_at >= p_now - make_interval(secs => v_hold) ORDER BY i2.used_at DESC, i2.id DESC LOOP
            CONTINUE WHEN (r.sid || chr(31) || r.service_id) = ANY (keys);
            proto := services ->> r.service_id;
            CONTINUE WHEN ng_radius.login_family(proto) NOT IN ('wireguard', 'proxy');
            keys := keys || (r.sid || chr(31) || r.service_id);
            pending := pending || ROW('app_admission', coalesce(nullif(proto, ''), 'unknown'), 'profile_issued', ng_radius.age_s(p_now, r.used_at), r.used_at, '')::ng_radius.blocker_t;
        END LOOP;
        -- unmatched_admissions(): an observed connection that appeared after an admission accounts for it, once
        FOREACH fam IN ARRAY ARRAY['wireguard', 'proxy'] LOOP
            seen := CASE WHEN fam = 'wireguard' THEN wg ELSE px END;
            SELECT coalesce(array_agg(ROW(u.kind, u.protocol, u.state, u.age, u.since, u.ref)::ng_radius.blocker_t ORDER BY u.since, u.o), '{}') INTO free
              FROM unnest(seen) WITH ORDINALITY AS u(kind, protocol, state, age, since, ref, o) WHERE u.since IS NOT NULL;
            FOR adm IN SELECT u.kind, u.protocol, u.state, u.age, u.since, u.ref FROM unnest(pending) WITH ORDINALITY AS u(kind, protocol, state, age, since, ref, o)
                       WHERE ng_radius.login_family(u.protocol) = fam ORDER BY u.since, u.o LOOP
                hit := NULL;
                FOR i IN 1 .. coalesce(array_length(free, 1), 0) LOOP
                    IF free[i].since >= adm.since - interval '5 seconds' THEN hit := i; EXIT; END IF;
                END LOOP;
                IF hit IS NULL THEN waiting := waiting || adm; ELSE free := free[1:hit - 1] || free[hit + 1:]; END IF;
            END LOOP;
        END LOOP;
        all_b := radius || wg || px || waiting;
        IF p_cap = -1 OR coalesce(array_length(all_b, 1), 0) < p_cap THEN RETURN NULL; END IF;
        -- record(): sanitized, the json.dumps(sort_keys=True) the Python path writes
        SELECT '[' || coalesce(string_agg('{"age_seconds": ' || coalesce(u.age::text, 'null') || ', "kind": ' || ng_radius.pyjson(u.kind) || ', "protocol": '
                   || ng_radius.pyjson(u.protocol) || ', "state": ' || ng_radius.pyjson(u.state) || '}', ', ' ORDER BY u.o), '') || ']'
          INTO v_detail FROM unnest(all_b[1:12]) WITH ORDINALITY AS u(kind, protocol, state, age, since, ref, o);
        PERFORM ng_radius.audit(p_customer, CASE WHEN st.mode = 'enforce' THEN 'concurrency.denied' ELSE 'concurrency.would_deny' END,
            '{"active": ' || array_length(all_b, 1) || ', "blockers": ' || v_detail || ', "channel": "radius", "maximum": ' || p_cap
            || ', "mode": ' || ng_radius.pyjson(st.mode) || ', "protocol": ' || ng_radius.pyjson(coalesce(p_protocol, '')) || ', "reason": "SIMULTANEOUS_LIMIT_REACHED"}');
        RETURN CASE WHEN st.mode = 'enforce' THEN 'concurrency_limit_reached' END;
    EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'Multi-Login rule could not be evaluated, the login proceeds: %', SQLERRM;
        RETURN NULL;
    END;
END $$;

-- exclusive.login_refused(): one service family at a time. Classic VPN may not start while WireGuard or Proxy is live, unless Classic is already the
-- live family (the session cap decides then) or the customer's own app has just taken a Classic profile (an announced switch). Independent of the
-- Multi-Login mode and of how many connections the customer may have. Fails open.
CREATE FUNCTION ng_radius.exclusive_gate(p_customer varchar, p_now timestamptz) RETURNS text LANGUAGE plpgsql AS $$
DECLARE v_on integer; v_fresh integer; r record;
BEGIN
    SELECT coalesce(exclusive_family, 1) INTO v_on FROM concurrency_settings WHERE id = 'default';
    IF FOUND AND v_on = 0 THEN RETURN NULL; END IF;
    BEGIN
        v_fresh := greatest(180, 3 * ng_radius.setting('interim_seconds', 60));
        IF EXISTS (SELECT 1 FROM sessions WHERE customer_id = p_customer AND state = 'open' AND last_event_at >= p_now - make_interval(secs => v_fresh)) THEN RETURN NULL; END IF;
        IF EXISTS (SELECT 1 FROM client_settings cs, jsonb_array_elements(coalesce(nullif(cs.services_json, ''), '[]')::jsonb) e,
                        client_intents i JOIN client_sessions s ON i.session_id = s.id
                   WHERE cs.id = 'default' AND jsonb_typeof(e.value) = 'object' AND i.service_id = e.value ->> 'id' AND ng_radius.login_family(e.value ->> 'protocol') = 'classic'
                     AND s.customer_id = p_customer AND i.used_at >= p_now - interval '120 seconds') THEN RETURN NULL; END IF;
        FOR r IN SELECT pl.handshake_seconds + ng_radius.age_s(p_now, pl.observed_at) AS age, ng_radius.age_s(p_now, pl.observed_at) AS read_age
                 FROM wg_placements pl JOIN wg_peers p ON pl.peer_id = p.id
                 WHERE p.customer_id = p_customer AND p.enabled = 1 AND pl.handshake_seconds IS NOT NULL AND pl.observed_at IS NOT NULL
                   AND pl.actual_state NOT IN ('disabled', 'missing', 'duplicate') LOOP
            IF r.read_age <= 180 AND r.age <= 180 THEN RETURN 'other_family_active'; END IF;
        END LOOP;
        IF EXISTS (SELECT 1 FROM ras_assignments WHERE customer_id = p_customer AND online_state = 'online' AND sync_state <> 'removed'
                   AND ng_radius.age_s(p_now, last_readback) <= 180) THEN RETURN 'other_family_active'; END IF;
        RETURN NULL;
    EXCEPTION WHEN OTHERS THEN
        RAISE WARNING 'The one-family rule could not be evaluated, the login proceeds: %', SQLERRM;
        RETURN NULL;
    END;
END $$;

-- ---------------------------------------------------------------- authorization

-- The authorize step: RAS gate, NAS, policy (the same evaluation and quota side effects the Python authorize makes) and the NT hash
-- FreeRADIUS verifies PAP and MS-CHAPv2 against. Returns 'ok:0x<nt hash>', 'reject:<reason>' or 'fallback' (no NT hash on record:
-- the Python path verifies that one login).
CREATE FUNCTION ng_radius.authorize(p_user_hex text, p_nas_ip text, p_src_ip text, p_auth_type text, p_protocol text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = @APP_SCHEMA@, pg_temp AS $$
DECLARE
    v_user text := ng_radius.attr_text(p_user_hex);
    v_nas_ip text := coalesce(nullif(btrim(coalesce(p_nas_ip, '')), ''), btrim(coalesce(p_src_ip, '')));
    n @APP_SCHEMA@.nas; c @APP_SCHEMA@.customers; g @APP_SCHEMA@.groups; pol ng_radius.policy_t; nt bytea;
BEGIN
    -- the route's RAS gate (business.services.backend_allowed), before AAA
    SELECT * INTO c FROM customers WHERE username = v_user;
    SELECT * INTO n FROM nas WHERE radius_source_address = v_nas_ip;
    IF c.id IS NOT NULL AND n.id IS NOT NULL THEN
        SELECT * INTO g FROM groups WHERE id = c.group_id;
        IF g.id IS NULL OR NOT ng_radius.ras_allowed(g.permitted_ras, 'nas:' || n.id) THEN
            PERFORM ng_radius.audit(c.id, 'radius.reject', ng_radius.auth_detail('ras_denied', v_user, p_auth_type, NULL, n.name));
            RETURN 'reject:ras_denied';
        END IF;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(1670405744, 2);
    SELECT * INTO n FROM nas WHERE radius_source_address = v_nas_ip;
    IF NOT FOUND OR n.status <> 'active' THEN
        PERFORM ng_radius.audit((SELECT id FROM customers WHERE username = v_user), 'radius.reject',
                                ng_radius.auth_detail('unknown_nas', v_user, p_auth_type, NULL, coalesce(n.name, v_nas_ip)));
        RETURN 'reject:unknown_nas';
    END IF;
    SELECT * INTO c FROM customers WHERE username = v_user FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM ng_radius.audit(NULL, 'radius.reject', ng_radius.auth_detail('unknown_user', v_user, p_auth_type, NULL, n.name));
        RETURN 'reject:unknown_user';
    END IF;
    SELECT * INTO g FROM groups WHERE id = c.group_id;
    pol := ng_radius.policy(c, g, ng_radius.now(), nullif(p_protocol, ''), true);
    IF NOT pol.allowed THEN
        PERFORM ng_radius.audit(c.id, 'radius.reject', ng_radius.auth_detail(pol.deny_reason, v_user, p_auth_type, NULL, n.name));
        RETURN 'reject:' || pol.deny_reason;
    END IF;
    SELECT nt_hash INTO nt FROM radius_credentials WHERE customer_id = c.id AND nt_hash_ref = c.nt_hash_ref;
    IF nt IS NULL OR length(nt) <> 16 THEN RETURN 'fallback'; END IF;
    RETURN 'ok:0x' || encode(nt, 'hex');
END $$;

-- Rejected credentials (Post-Auth-Type REJECT after authorize said ok): the audit row the Python path writes.
CREATE FUNCTION ng_radius.reject(p_user_hex text, p_nas_ip text, p_src_ip text, p_auth_type text, p_reason text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = @APP_SCHEMA@, pg_temp AS $$
DECLARE
    v_user text := ng_radius.attr_text(p_user_hex);
    v_nas_ip text := coalesce(nullif(btrim(coalesce(p_nas_ip, '')), ''), btrim(coalesce(p_src_ip, '')));
    cid varchar;
BEGIN
    SELECT id INTO cid FROM customers WHERE username = v_user;
    PERFORM ng_radius.audit(cid, 'radius.reject', ng_radius.auth_detail(coalesce(nullif(p_reason, ''), 'bad_credentials'), v_user, p_auth_type, NULL,
                                                                        coalesce((SELECT name FROM nas WHERE radius_source_address = v_nas_ip), v_nas_ip)));
    RETURN 'reject:' || coalesce(nullif(p_reason, ''), 'bad_credentials');
END $$;

-- engine.lease_is_stale() + LeaseAdmin.veto() (router evidence published by the API's router monitor).
CREATE FUNCTION ng_radius.router_lists(s @APP_SCHEMA@.sessions) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
DECLARE e record; wanted text := lower(coalesce(s.username, '')); owner text;
BEGIN
    SELECT * INTO e FROM radius_router_evidence WHERE nas_id = s.nas_id;
    IF NOT FOUND THEN RETURN false; END IF;
    IF extract(epoch FROM (ng_radius.now() - e.read_at)) < 0 OR extract(epoch FROM (ng_radius.now() - e.read_at)) > 90 THEN RETURN false; END IF;
    IF coalesce(s.acct_session_id, '') <> '' THEN
        owner := e.ids::jsonb ->> s.acct_session_id;
        RETURN owner IS NOT NULL AND (wanted = '' OR owner IN ('', wanted));
    END IF;
    RETURN wanted <> '' AND e.names::jsonb ? wanted;
END $$;

-- The post-auth step after FreeRADIUS verified the credential: RadiusPolicy.authorize from the locked policy on, with engine.admit.
-- Returns 'accept|<class>|<session timeout>|<idle timeout>|<interim>' or 'reject|<reason>'.
CREATE FUNCTION ng_radius.admit(p_user_hex text, p_nas_ip text, p_src_ip text, p_sid_hex text, p_calling_hex text, p_authenticator text,
                                p_auth_type text, p_protocol text DEFAULT NULL, p_service_class text DEFAULT 'master')
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = @APP_SCHEMA@, pg_temp AS $$
DECLARE
    v_user text := ng_radius.attr_text(p_user_hex);
    v_nas_ip text := coalesce(nullif(btrim(coalesce(p_nas_ip, '')), ''), btrim(coalesce(p_src_ip, '')));
    v_sid text := ng_radius.attr_text(p_sid_hex);
    v_calling text := ng_radius.attr_text(p_calling_hex);
    v_class text := coalesce(nullif(p_service_class, ''), 'master');
    v_now timestamptz := ng_radius.now();
    ttl integer := ng_radius.setting('lease_ttl_seconds', 180);
    interim integer := ng_radius.setting('interim_seconds', 60);           -- NG_INTERIM_SECONDS's default; the API publishes the real value at start
    n @APP_SCHEMA@.nas; c @APP_SCHEMA@.customers; g @APP_SCHEMA@.groups; pol ng_radius.policy_t;
    attempt text; existing @APP_SCHEMA@.sessions; s @APP_SCHEMA@.sessions; cap integer; reason text; sid text;
BEGIN
    IF p_auth_type = 'eap-mschapv2' THEN
        -- ntlm_auth.py's _clean() and its calling-station default, so EAP leases keep the keys the Python path gave them
        v_user := replace(replace(v_user, ' ', ''), ':', '');
        v_sid := replace(replace(v_sid, ' ', ''), ':', '');
        v_calling := replace(replace(v_calling, ' ', ''), ':', '');
        IF v_calling = '' THEN v_calling := v_nas_ip || '|' || v_user; END IF;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(1670405744, 2);
    SELECT * INTO n FROM nas WHERE radius_source_address = v_nas_ip;
    IF NOT FOUND OR n.status <> 'active' THEN
        PERFORM ng_radius.audit((SELECT id FROM customers WHERE username = v_user), 'radius.reject',
                                ng_radius.auth_detail('unknown_nas', v_user, p_auth_type, NULL, coalesce(n.name, v_nas_ip)));
        RETURN 'reject|unknown_nas';
    END IF;
    IF v_sid <> '' THEN
        PERFORM pg_advisory_xact_lock(hashtextextended('radius-session:' || n.id || ':' || v_sid, 0));
    END IF;
    SELECT * INTO c FROM customers WHERE username = v_user FOR UPDATE;
    IF NOT FOUND THEN
        PERFORM ng_radius.audit(NULL, 'radius.reject', ng_radius.auth_detail('unknown_user', v_user, p_auth_type, NULL, n.name));
        RETURN 'reject|unknown_user';
    END IF;
    SELECT * INTO g FROM groups WHERE id = c.group_id;
    pol := ng_radius.policy(c, g, v_now, nullif(p_protocol, ''), true);
    attempt := n.id || '|' || v_user || '|' || coalesce(nullif(v_sid, ''), nullif(v_calling, ''), nullif(coalesce(p_authenticator, ''), ''), ng_radius.new_id());

    -- engine.admit()
    IF NOT pol.allowed THEN
        reason := coalesce(pol.deny_reason, 'denied');
    ELSE
        SELECT * INTO existing FROM sessions WHERE attempt_key = attempt AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing') LIMIT 1;
        IF FOUND AND existing.customer_id IS NOT NULL AND existing.customer_id = pol.customer_id THEN
            IF existing.state = 'leased' THEN
                existing.leased_at := v_now;
                PERFORM ng_radius.save(existing);
            END IF;
            s := existing; reason := 'reused';
        ELSE
            cap := CASE WHEN v_class = 'master' THEN pol.session_cap ELSE pol.subservice_cap END;
            IF v_class <> 'master' AND cap IS NULL THEN
                reason := 'subservice_not_configured';
            ELSE
                IF ttl > 0 THEN
                    -- engine._expire_customer_leases(), with the router-evidence veto
                    PERFORM ng_radius.lock_customer(pol.customer_id);
                    FOR existing IN SELECT * FROM sessions WHERE customer_id = pol.customer_id
                            AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing') AND state = 'leased'
                            AND leased_at IS NOT NULL AND v_now - leased_at >= make_interval(secs => ttl) FOR UPDATE LOOP
                        CONTINUE WHEN ng_radius.router_lists(existing);
                        existing := ng_radius.close(existing, v_now, 'lease_expired');
                        PERFORM ng_radius.save(existing);
                        PERFORM ng_radius.audit(existing.customer_id, 'radius.lease_expired',
                            '{"acct_session_id": ' || ng_radius.pyjson(coalesce(existing.acct_session_id, '')) || ', "age_seconds": '
                            || floor(extract(epoch FROM (v_now - existing.leased_at)))::bigint || ', "session": ' || ng_radius.pyjson(existing.id)
                            || ', "username": ' || ng_radius.pyjson(existing.username) || '}');
                    END LOOP;
                END IF;
                IF v_calling <> '' THEN
                    -- engine._release_uncertain_same_station()
                    PERFORM ng_radius.lock_customer(pol.customer_id);
                    FOR existing IN SELECT * FROM sessions WHERE customer_id = pol.customer_id
                            AND state IN ('reserved', 'leased', 'open', 'uncertain', 'closing')
                            AND coalesce(nullif(service_class, ''), 'master') = v_class LOOP
                        IF existing.state = 'uncertain' AND existing.calling_station_id = v_calling THEN
                            existing := ng_radius.close(existing, v_now, 'replaced_uncertain_session');
                            PERFORM ng_radius.save(existing);
                        END IF;
                    END LOOP;
                END IF;
                IF ng_radius.cap_reached(ng_radius.count_holding(pol.customer_id, v_class), cap) THEN
                    reason := 'session_cap';
                ELSIF v_class = 'master' AND ng_radius.exclusive_gate(pol.customer_id, v_now) IS NOT NULL THEN
                    reason := 'other_family_active';
                ELSIF v_class = 'master' AND ng_radius.concurrency_gate(pol.customer_id, cap, v_now, coalesce(p_protocol, ''), v_calling) IS NOT NULL THEN
                    reason := 'concurrency_limit_reached';
                ELSE
                    sid := ng_radius.new_id();
                    INSERT INTO sessions (id, customer_id, nas_id, boot_id, acct_session_id, attempt_key, state, username, billed_in, billed_out,
                        gen_in, gen_out, counter_generation, last_event_at, started_at, stopped_at, close_reason, alarm, disconnect_status,
                        disconnect_attempts, framed_ip, calling_station_id, access_protocol, service_class, leased_at)
                    VALUES (sid, pol.customer_id, n.id, n.boot_id, nullif(v_sid, ''), attempt, 'leased', v_user, 0, 0, 0, 0, 1, NULL, NULL, NULL, NULL,
                        CASE WHEN v_sid = '' THEN 'acct_session_id_missing' END, 'none', 0, NULL, v_calling, '', v_class, v_now)
                    RETURNING * INTO s;
                    reason := 'leased';
                END IF;
            END IF;
        END IF;
    END IF;
    IF s.id IS NULL THEN
        PERFORM ng_radius.audit(pol.customer_id, 'radius.reject', ng_radius.auth_detail(reason, v_user, p_auth_type, NULL, n.name));
        RETURN 'reject|' || reason;
    END IF;
    PERFORM ng_radius.audit(pol.customer_id, 'radius.accept', ng_radius.auth_detail(reason, v_user, p_auth_type, s.id, n.name));
    RETURN 'accept|' || s.id || '|' || coalesce(pol.session_timeout::text, '') || '|' || coalesce(pol.idle_timeout::text, '') || '|' || interim;
END $$;

-- Health probe for FreeRADIUS and the agent: the schema answers and the database accepts writes.
CREATE FUNCTION ng_radius.health() RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = @APP_SCHEMA@, pg_temp AS $$
    SELECT 'ok:' || ng_radius.version() || ':' || (SELECT count(*) FROM radius_disconnect_queue)
$$;

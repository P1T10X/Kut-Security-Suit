-- +goose Up
-- Role hardening on top of the role model of 00002.
--
--   kut_assert_app_role(name)  refuses an application role that could escape row-level security.
--   kut_platform               NOLOGIN role for cross-tenant platform operations; member of kut_admin.
--   kut_app                    loses the platform-only tables and the write side of ota_releases.
--   schema public              CREATE is taken away from PUBLIC and kut_app.
--
-- The migration role needs no CREATEROLE and no ADMIN OPTION when the operator created kut_admin,
-- kut_platform (as a member of kut_admin) and kut_app beforehand (see db/README.md). Otherwise it
-- needs CREATEROLE and, on PostgreSQL 16 and later, ADMIN OPTION on kut_admin. Before PostgreSQL 15
-- the schema public belongs to the bootstrap superuser, and only its owner can revoke CREATE from
-- PUBLIC; the migration then warns and prints the statements to run.

-- Guard for an application role. Raises, with the statement that fixes it, when the role
--   * has SUPERUSER, BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION;
--   * is a member, directly or through other roles, of kut_admin, kut_platform, a role with one of
--     those attributes, or any role whose name starts with pg_ (predefined roles that read or write
--     all data, run programs or touch server files, including ones added by newer versions);
--   * is, or is a member of, a role that owns an object of this database or a shared object. An
--     owner can switch off row-level security and the append-only triggers on its tables.
-- Membership counts whatever its INHERIT and SET options are.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.kut_assert_app_role(role_name text) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    r        pg_roles%ROWTYPE;
    offender text;
    problem  text;
    fix      text;
BEGIN
    SELECT * INTO r FROM pg_roles WHERE rolname = role_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'role % does not exist', role_name;
    END IF;
    IF r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role % must be NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; fix: ALTER ROLE % NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION',
            role_name, quote_ident(role_name);
    END IF;

    SELECT string_agg(g.rolname, ', ' ORDER BY g.rolname) INTO offender
      FROM pg_roles g
     WHERE g.oid <> r.oid
       AND pg_has_role(r.oid, g.oid, 'MEMBER')
       AND (g.rolsuper OR g.rolbypassrls OR g.rolcreaterole OR g.rolcreatedb OR g.rolreplication
            OR g.rolname IN ('kut_admin', 'kut_platform')
            OR left(g.rolname, 3) = 'pg_');
    IF offender IS NULL THEN
        SELECT string_agg(DISTINCT g.rolname, ', ') INTO offender
          FROM pg_shdepend d
          JOIN pg_roles g ON g.oid = d.refobjid
         WHERE d.refclassid = 'pg_authid'::regclass
           AND d.deptype = 'o'
           AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
           AND pg_has_role(r.oid, g.oid, 'MEMBER');
        IF offender IS NULL THEN
            RETURN;
        END IF;
        problem := 'is, or is a member of, a role that owns objects';
    ELSE
        problem := 'must not be a member of a privileged role';
    END IF;

    -- Only direct memberships can be revoked, so those are what the fix names.
    SELECT string_agg(format('REVOKE %I FROM %I', p.rolname, role_name), '; ' ORDER BY p.rolname) INTO fix
      FROM pg_auth_members m
      JOIN pg_roles p ON p.oid = m.roleid
     WHERE m.member = r.oid
       AND EXISTS (SELECT 1 FROM pg_roles g
                    WHERE g.rolname = ANY (string_to_array(offender, ', ')) AND pg_has_role(p.oid, g.oid, 'MEMBER'));
    IF fix IS NULL THEN
        fix := format('REASSIGN OWNED BY %I TO <migration role>', role_name);
    END IF;
    RAISE EXCEPTION 'role % % (%); fix: %', role_name, problem, offender, fix;
END
$fn$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.kut_assert_app_role(text) FROM PUBLIC;

-- Platform role. Created only when missing; an existing one is kept but must be unprivileged. The
-- bypass policies need the privileges of kut_admin, so the membership must be inherited.
-- +goose StatementBegin
DO $$
DECLARE
    r        pg_roles%ROWTYPE;
    migrator name := current_user;
    v16      boolean := current_setting('server_version_num')::int >= 160000;
BEGIN
    SELECT * INTO r FROM pg_roles WHERE rolname = 'kut_platform';
    IF NOT FOUND THEN
        BEGIN
            CREATE ROLE kut_platform NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'role kut_platform is missing and % may not create roles; as a superuser run: CREATE ROLE kut_platform NOLOGIN; GRANT kut_admin TO kut_platform;', migrator
                USING ERRCODE = 'insufficient_privilege';
        END;
    ELSIF r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role kut_platform must be NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION; fix: ALTER ROLE kut_platform NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION';
    END IF;
    IF NOT pg_has_role('kut_platform', 'kut_admin', 'MEMBER') THEN
        BEGIN
            IF v16 THEN
                EXECUTE 'GRANT kut_admin TO kut_platform WITH INHERIT TRUE';
            ELSE
                GRANT kut_admin TO kut_platform;
            END IF;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'role % may not grant kut_admin; as a superuser run: GRANT kut_admin TO kut_platform;', migrator
                USING ERRCODE = 'insufficient_privilege';
        END;
    END IF;
    IF NOT pg_has_role('kut_platform', 'kut_admin', 'USAGE') THEN
        IF v16 THEN
            RAISE EXCEPTION 'kut_platform is a member of kut_admin without inheriting its privileges, so the bypass policies show it no rows; as a superuser run: GRANT kut_admin TO kut_platform WITH INHERIT TRUE;';
        ELSE
            RAISE EXCEPTION 'kut_platform does not inherit the privileges of kut_admin, so the bypass policies show it no rows; as a superuser run: ALTER ROLE kut_platform INHERIT;';
        END IF;
    END IF;
END
$$;
-- +goose StatementEnd

-- The bypass policies are written TO kut_admin, so every kut_admin member passes them. The table
-- privileges go to kut_platform, not to kut_admin: kut_admin stays a bare policy target and
-- grows no rights of its own, and a login attached to kut_platform inherits both the privileges
-- and, through membership, the bypass. Append-only tables stay SELECT and INSERT only.
GRANT SELECT, INSERT, UPDATE, DELETE ON
    devices, enrollment_tokens, agent_certificates, policies, policy_rules, device_policies,
    ota_releases, event_logs, event_ack, discovered_hosts, device_commands, artifacts,
    scim_users, cases, verify_checks, tokens, msp_customers, admins, pending_wipes,
    incidents, saved_searches
    TO kut_platform;
GRANT SELECT, INSERT ON audit_log, evidence_custody TO kut_platform;

-- Platform-only tables leave the application role; ota_releases becomes read-only for it.
REVOKE ALL ON tokens, msp_customers, discovered_hosts FROM kut_app;
REVOKE INSERT, UPDATE, DELETE ON ota_releases FROM kut_app;

-- Object creation in the schema public. Only the schema owner (or a member of the owning role) can
-- change its privileges; for anyone else REVOKE is a silent warning, so the result is verified
-- rather than assumed. When PUBLIC loses CREATE, the migration role and the owner of the
-- application tables keep it explicitly, so later migrations still run: a superuser applying this
-- migration would otherwise leave a non-superuser table owner that had CREATE only through PUBLIC
-- unable to run its next migration.
-- +goose StatementBegin
DO $$
DECLARE
    migrator name := current_user;
    can_alter boolean;
    grantee   name;
BEGIN
    SELECT pg_has_role(current_user, n.nspowner, 'USAGE') INTO can_alter
      FROM pg_namespace n WHERE n.nspname = 'public';
    IF can_alter THEN
        FOR grantee IN
            SELECT DISTINCT x FROM (VALUES (current_user::name),
                   ((SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = to_regclass('public.devices'))::name)) v(x)
             WHERE x IS NOT NULL
        LOOP
            EXECUTE format('GRANT CREATE ON SCHEMA public TO %I', grantee);
        END LOOP;
        GRANT USAGE ON SCHEMA public TO kut_platform;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        REVOKE CREATE ON SCHEMA public FROM kut_app;
    END IF;
    IF has_schema_privilege('kut_app', 'public', 'CREATE') THEN
        RAISE WARNING 'kut_app can still create objects in schema public; as the schema owner run: REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO %;', migrator;
    END IF;
END
$$;
-- +goose StatementEnd

SELECT public.kut_assert_app_role('kut_app');

-- +goose Down
-- Restores the privileges Up changed in this database. The roles stay, and so does the
-- membership of kut_platform in kut_admin: both are cluster-wide, other databases of the server
-- may rely on them, and dropping or revoking them here would break those databases.
GRANT SELECT, INSERT, UPDATE, DELETE ON tokens, msp_customers, discovered_hosts TO kut_app;
GRANT INSERT, UPDATE, DELETE ON ota_releases TO kut_app;

REVOKE ALL ON
    devices, enrollment_tokens, agent_certificates, policies, policy_rules, device_policies,
    ota_releases, event_logs, event_ack, discovered_hosts, device_commands, artifacts,
    scim_users, cases, verify_checks, tokens, msp_customers, admins, pending_wipes,
    incidents, saved_searches, audit_log, evidence_custody
    FROM kut_platform;

-- +goose StatementBegin
DO $$
DECLARE
    owner_oid oid;
    grantee   name;
BEGIN
    SELECT n.nspowner INTO owner_oid FROM pg_namespace n WHERE n.nspname = 'public';
    IF pg_has_role(current_user, owner_oid, 'USAGE') THEN
        REVOKE USAGE ON SCHEMA public FROM kut_platform;
        -- Before PostgreSQL 15 PUBLIC could create in the schema by default.
        IF current_setting('server_version_num')::int < 150000 THEN
            GRANT CREATE ON SCHEMA public TO PUBLIC;
        END IF;
        -- The explicit grants to the migration role and the table owner are withdrawn, except for
        -- the role that owns the schema itself.
        FOR grantee IN
            SELECT DISTINCT x FROM (VALUES (current_user::name),
                   ((SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = to_regclass('public.devices'))::name)) v(x)
             WHERE x IS NOT NULL
        LOOP
            IF (SELECT oid FROM pg_roles WHERE rolname = grantee) <> owner_oid THEN
                EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', grantee);
            END IF;
        END LOOP;
    END IF;
END
$$;
-- +goose StatementEnd

DROP FUNCTION IF EXISTS public.kut_assert_app_role(text);

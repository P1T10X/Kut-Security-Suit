-- +goose Up
-- Role hardening on top of the role model of 00002.
--
--   kut_assert_app_role(name)  refuses an application role that could escape row-level security.
--   kut_platform               NOLOGIN role for cross-tenant platform operations; member of kut_admin.
--   kut_app                    loses the platform-only tables and the write side of ota_releases.
--   schema public              CREATE is taken away from PUBLIC and kut_app.
--
-- What the migration role needs: CREATEROLE (or a pre-created kut_platform that is already a
-- member of kut_admin) and, on PostgreSQL 16 and later, ADMIN OPTION on kut_admin:
--   GRANT kut_admin TO <migration role> WITH ADMIN OPTION;
-- Before PostgreSQL 15 the schema public belongs to the bootstrap superuser, and only its owner
-- can revoke CREATE from PUBLIC; the migration then warns and prints the statements to run.

-- Guard for an application role. Raises when the role has a dangerous attribute, or is a member,
-- directly or through other roles, of kut_admin, kut_platform, any role with such an attribute,
-- or a predefined role that reads or writes all data or reaches the server host. Predefined roles
-- are matched by name, so the function works on versions where a role does not exist.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION public.kut_assert_app_role(role_name text) RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    r        pg_roles%ROWTYPE;
    offender text;
BEGIN
    SELECT * INTO r FROM pg_roles WHERE rolname = role_name;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'role % does not exist', role_name;
    END IF;
    IF r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role % must be NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION', role_name;
    END IF;
    SELECT string_agg(g.rolname, ', ' ORDER BY g.rolname) INTO offender
      FROM pg_roles g
     WHERE g.oid <> r.oid
       AND pg_has_role(r.oid, g.oid, 'MEMBER')
       AND (g.rolsuper OR g.rolbypassrls OR g.rolcreaterole OR g.rolcreatedb OR g.rolreplication
            OR g.rolname IN ('kut_admin', 'kut_platform')
            OR g.rolname IN ('pg_read_all_data', 'pg_write_all_data', 'pg_execute_server_program',
                             'pg_read_server_files', 'pg_write_server_files', 'pg_read_all_stats',
                             'pg_monitor'));
    IF offender IS NOT NULL THEN
        RAISE EXCEPTION 'role % must not be a member of: %', role_name, offender;
    END IF;
END
$fn$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION public.kut_assert_app_role(text) FROM PUBLIC;

-- Platform role. Created only when missing; an existing one is kept but must be unprivileged.
-- +goose StatementBegin
DO $$
DECLARE
    r        pg_roles%ROWTYPE;
    migrator name := current_user;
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
        RAISE EXCEPTION 'role kut_platform must be NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION';
    END IF;
    IF NOT pg_has_role('kut_platform', 'kut_admin', 'MEMBER') THEN
        BEGIN
            GRANT kut_admin TO kut_platform;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE EXCEPTION 'role % may not grant kut_admin; as a superuser run: GRANT kut_admin TO % WITH ADMIN OPTION; (or GRANT kut_admin TO kut_platform;)', migrator, migrator
                USING ERRCODE = 'insufficient_privilege';
        END;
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
GRANT USAGE ON SCHEMA public TO kut_platform;

-- Platform-only tables leave the application role; ota_releases becomes read-only for it.
REVOKE ALL ON tokens, msp_customers, discovered_hosts FROM kut_app;
REVOKE INSERT, UPDATE, DELETE ON ota_releases FROM kut_app;

-- Object creation in the schema public. The migration role keeps CREATE explicitly so later
-- migrations still run once PUBLIC loses it. Only the schema owner (or a member of the owning
-- role) can change the privileges; for anyone else REVOKE is a silent warning, so the result is
-- verified rather than assumed.
-- +goose StatementBegin
DO $$
DECLARE
    migrator name := current_user;
    can_alter boolean;
BEGIN
    SELECT pg_has_role(current_user, n.nspowner, 'USAGE') INTO can_alter
      FROM pg_namespace n WHERE n.nspname = 'public';
    IF can_alter THEN
        EXECUTE format('GRANT CREATE ON SCHEMA public TO %I', migrator);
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
REVOKE USAGE ON SCHEMA public FROM kut_platform;

-- +goose StatementBegin
DO $$
DECLARE
    owner_oid oid;
BEGIN
    SELECT n.nspowner INTO owner_oid FROM pg_namespace n WHERE n.nspname = public;
    IF pg_has_role(current_user, owner_oid, USAGE) THEN
        -- Before PostgreSQL 15 PUBLIC could create in the schema by default.
        IF current_setting(server_version_num)::int < 150000 THEN
            GRANT CREATE ON SCHEMA public TO PUBLIC;
        END IF;
        -- The explicit grant to the migration role is withdrawn unless that role owns the schema.
        IF owner_oid <> (SELECT oid FROM pg_roles WHERE rolname = current_user) THEN
            EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', current_user);
        END IF;
    END IF;
END
$$;
-- +goose StatementEnd

DROP FUNCTION IF EXISTS public.kut_assert_app_role(text);

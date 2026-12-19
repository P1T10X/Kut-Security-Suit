-- Test database roles for CI. Run as the bootstrap superuser inside the PostgreSQL service
-- container, before the migrations and again after them; every statement is repeatable.
--   kut_admin  NOLOGIN, target of the row-level security bypass policies
--   kut_owner  owns the database and runs the migrations. Member of kut_admin so its seeding
--              passes the bypass policies; CREATEDB for scratch databases; CREATEROLE so the
--              migrations can create kut_app and kut_platform; ADMIN OPTION on kut_admin so it can
--              make kut_platform a member (required since PostgreSQL 16).
--   kut_app    created by the migrations; the second run gives it a login.
-- The passwords are throwaway values for a disposable CI database, not secrets.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kut_admin') THEN
        CREATE ROLE kut_admin NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kut_owner') THEN
        CREATE ROLE kut_owner LOGIN PASSWORD 'kut' CREATEDB CREATEROLE NOSUPERUSER NOBYPASSRLS;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kut_app') THEN
        ALTER ROLE kut_app LOGIN PASSWORD 'kut';
    END IF;
END
$$;

-- PostgreSQL 16 lets a role without ADMIN OPTION on kut_admin grant no membership in it, and the
-- role migration makes kut_platform a member. kut_owner therefore needs the option.
GRANT kut_admin TO kut_owner WITH ADMIN OPTION;
ALTER DATABASE kut OWNER TO kut_owner;

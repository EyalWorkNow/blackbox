-- Per-tenant PostgreSQL prerequisites for the OpenBao database engine.
-- __SCHEMA__ and __ROOT_PASSWORD__ are substituted by TenantDBSQL (validated
-- identifiers / quoted literal). Run as the database owner, once per tenant.
-- Dynamic users get only __SCHEMA___reader (read-only, own schema).
-- The engine root is CREATEROLE (not SUPERUSER) and can grant only the
-- reader role; pg_signal_backend lets revocation end live sessions.
CREATE ROLE __SCHEMA___reader NOLOGIN;
GRANT USAGE ON SCHEMA __SCHEMA__ TO __SCHEMA___reader;
GRANT SELECT ON ALL TABLES IN SCHEMA __SCHEMA__ TO __SCHEMA___reader;
-- Tables created LATER in the schema by the role running this script get the
-- same grant. Tables created by any other role need their own grant.
ALTER DEFAULT PRIVILEGES IN SCHEMA __SCHEMA__ GRANT SELECT ON TABLES TO __SCHEMA___reader;
CREATE ROLE bao_root___SCHEMA__ LOGIN CREATEROLE PASSWORD __ROOT_PASSWORD__;
GRANT __SCHEMA___reader TO bao_root___SCHEMA__ WITH ADMIN OPTION;
GRANT pg_signal_backend TO bao_root___SCHEMA__;

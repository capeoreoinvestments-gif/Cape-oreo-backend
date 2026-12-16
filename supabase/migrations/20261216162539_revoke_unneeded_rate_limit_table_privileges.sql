-- 1investor backend: remove unnecessary table-level privileges from public API roles.
-- The backend accesses PostgreSQL through its server-side DATABASE_URL connection.
-- These roles do not need REFERENCES, TRIGGER, or TRUNCATE on the rate-limit table.
REVOKE REFERENCES, TRIGGER, TRUNCATE
ON TABLE public.rate_limit_buckets
FROM anon, authenticated;

-- Run once in Supabase SQL Editor. No existing application rows are changed.
INSERT INTO storage.buckets (id, name, public)
VALUES ('monera-private-backups', 'monera-private-backups', false)
ON CONFLICT (id) DO NOTHING;
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM storage.buckets WHERE id='monera-private-backups' AND public) THEN
   RAISE EXCEPTION 'Backup bucket must be private';
 END IF;
END $$;
CREATE OR REPLACE FUNCTION public.monera_backup_snapshot()
RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path = '' AS $$
 SELECT coalesce(jsonb_agg(jsonb_build_object('key',k.key,'value',k.value,'updated_at',k.updated_at) ORDER BY k.key),'[]'::jsonb)
 FROM public.monera_kv k WHERE k.expires_at IS NULL AND k.key <> 'pend';
$$;
CREATE OR REPLACE FUNCTION public.monera_backup_restore(snapshot jsonb)
RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = '' AS $$
DECLARE row_count bigint; distinct_count bigint; users jsonb; epoch bigint;
BEGIN
 IF jsonb_typeof(snapshot) IS DISTINCT FROM 'array' OR octet_length(snapshot::text)>12000000 THEN RAISE EXCEPTION 'Invalid snapshot'; END IF;
 SELECT count(*),count(DISTINCT x.key) INTO row_count,distinct_count FROM jsonb_to_recordset(snapshot) AS x(key text,value jsonb);
 IF row_count<>distinct_count OR EXISTS (SELECT 1 FROM jsonb_to_recordset(snapshot) AS x(key text,value jsonb) WHERE x.key IS NULL OR x.key='' OR x.key='pend' OR x.value IS NULL) THEN RAISE EXCEPTION 'Invalid rows'; END IF;
 SELECT x.value->'users' INTO users FROM jsonb_to_recordset(snapshot) AS x(key text,value jsonb) WHERE x.key='db';
 IF jsonb_typeof(users) IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Missing user database'; END IF;
 LOCK TABLE public.monera_kv IN SHARE ROW EXCLUSIVE MODE;
 -- Revoke all existing non-root sessions, including those for restored accounts.
 epoch := (extract(epoch FROM clock_timestamp())*1000)::bigint;
 DELETE FROM public.monera_kv WHERE expires_at IS NULL OR key LIKE 'google:ticket:%' OR key='pend';
 INSERT INTO public.monera_kv(key,value,expires_at,updated_at)
 SELECT x.key, CASE WHEN x.key='db' THEN jsonb_set(x.value,'{users}',coalesce((SELECT jsonb_agg(jsonb_set(u,'{sessionVersion}',to_jsonb(epoch))) FROM jsonb_array_elements(x.value->'users') AS u),'[]'::jsonb)) WHEN x.key='telegram:v2' THEN jsonb_set(x.value,'{pending}','{}'::jsonb) ELSE x.value END, NULL, now()
 FROM jsonb_to_recordset(snapshot) AS x(key text,value jsonb)
 ON CONFLICT(key) DO UPDATE SET value=excluded.value,expires_at=NULL,updated_at=excluded.updated_at;
END $$;
REVOKE ALL ON FUNCTION public.monera_backup_snapshot() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.monera_backup_restore(jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.monera_backup_snapshot() TO service_role;
GRANT EXECUTE ON FUNCTION public.monera_backup_restore(jsonb) TO service_role;

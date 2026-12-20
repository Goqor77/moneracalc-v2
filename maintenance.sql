-- Run in the existing Supabase SQL Editor as project owner.
-- Does not delete permanent user data, signals, notes or account history.
CREATE INDEX IF NOT EXISTS monera_kv_expiration_idx
ON public.monera_kv (expires_at) WHERE expires_at IS NOT NULL;

SELECT cron.schedule(
  'monera-daily-maintenance',
  '15 0 * * *',
  $$
  DELETE FROM public.monera_kv WHERE expires_at < now();
  DELETE FROM cron.job_run_details WHERE end_time < now() - interval '7 days';
  $$
);

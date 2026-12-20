-- First create a Vault secret named monera_backup_cron_secret, identical to BACKUP_CRON_SECRET in Render.
-- Change the URL if the deployed hostname differs.
SELECT cron.schedule('monera-daily-backup','0 0 * * *', $$
 SELECT net.http_post(
 url := 'https://moneracalc-v2.onrender.com/jobs/backup',
 headers := jsonb_build_object('Content-Type','application/json','Authorization','Bearer '||(SELECT decrypted_secret FROM vault.decrypted_secrets WHERE name='monera_backup_cron_secret')),
 body := '{}'::jsonb, timeout_milliseconds := 180000
 );
$$);

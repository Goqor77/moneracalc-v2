Monera v2 — maintenance update
Replace only server.mjs in moneracalc-v2. Based on the sync/block update.
Run maintenance.sql in Supabase SQL Editor separately, never as a web asset.
Cron P2P remains unchanged, every minute. The maintenance job runs daily at 00:15 in cron's configured timezone (UTC by default).
A duplicate P2P request while a previous job is queued or running returns HTTP 200 with skipped:true. This guard is per Node process, not a distributed lock. Failed checks are still reported as HTTP 502.
P2P history already retains seven days. No change to user history, OAuth, Telegram or PWA.
Check cron.job_run_details for maintenance success and net._http_response for P2P results. SQL was not executed on your database.

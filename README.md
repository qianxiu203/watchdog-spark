# watchdog-spark

UPPcoder Spark adaptation of the Oracle/Alibaba traffic watchdog (reference:
the four `.py` files one level up). One Python process, stdlib only:

- **HTTP server** on `HOST`/`PORT` (UPPcoder convention, default `127.0.0.1:8000`)
  - `GET /health` — open health endpoint
  - `GET /status` — operational detail, needs the `X-Signal-Secret` header
  - `POST /signal` — VPS → watchdog signal ingest, needs the secret header;
    writes the same flag files the old SSH forced-command path used
- **Scheduler** (replaces cron): OCI usage checks every 30 min staggered
  :00/:30, :10/:40, :20/:50; signal poller every 5 min; monthly-1st instance
  restarts at 00:05/00:15/00:25 UTC
- **Telegram bot** — long polling in its own thread: `/vnstat`, `/aliusage`
  (only with Aliyun env creds), `/help`; answers only chat `1379913858`

## Run

```sh
python3 app.py            # the UPPcoder start command
python3 app.py --check-env   # validate env/.env, don't start
python3 selftest.py       # offline unit checks
```

## Configuration (env vars or app-root `.env`, 0600, never committed)

Required: `TG_BOT_TOKEN`, `SIGNAL_SHARED_SECRET` (≥16 chars).
Per-OCI-account (optional, all four together or none):
`OCI_<ASHBURN|TOKYO|SINGAPORE>_{USER_OCID,FINGERPRINT,PRIVATE_KEY,REGION}`
(`PRIVATE_KEY` = PEM text or base64 of the PEM; `REGION` = tenancy home
region). Optional: `ALIYUN_ACCESS_KEY_ID` + `ALIYUN_ACCESS_KEY_SECRET`,
`VNSTAT_SSH_KEY`, `HC_PING_URL_<ACCT>`, `TG_ALERT_CHAT_ID` (default
`1379913858`), `DATA_DIR`, `HOST`/`PORT`, cadence knobs
(`OCI_CHECK_INTERVAL_MIN`, `SIGNAL_POLL_SECONDS`, `SCHED_TICK_SECONDS`,
`BOT_POLL_TIMEOUT`, `BOT_BACKOFF_MAX`), `LOG_LEVEL`.

See `../DEPLOY.md` for portal steps and `../WATCHDOG_SPARK_REPORT.md` for
what was verified. No secret is ever logged — a scrubbing filter redacts
registered secret values as defense in depth.

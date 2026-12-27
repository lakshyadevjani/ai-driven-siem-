# AI-driven SIEM — security monitoring & investigation lab

A local-first, single-host security monitoring prototype built in Python. Explore a complete SOC triage exercise using fictional authentication and connection events, then optionally monitor metadata on your own machine.

This is an academic project, **not** an enterprise or production SIEM. Correlation rules produce investigation candidates, not proof of compromise.

![Synthetic incident investigation console](screenshot.png)

*Actual screenshot of the synthetic lab; no real host or network data is shown.*

## What you can demonstrate

- **Synthetic SOC lab**: 19 seeded fictional events, a 14-event sample batch, six deterministic rules, authenticated normalized ingestion, a 60-scenario synthetic evaluation, ATT&CK hypothesis mapping, severity/status search, related-event timelines, persistent review history, false-positive disposition and JSON report export.
- **Native authentication collector**: explicit Windows Security 4624/4625 and Linux systemd SSH journal readers, pseudonymized account aliases, durable checkpoints, bounded reads and local correlation; fixture-tested adapters.
- **Local monitoring**: CPU, memory and disk metrics; optional Scapy IPv4 TCP/UDP connection metadata, with no payload storage or mandatory external lookups.
- **Optional AI assistant**: explicit user-entered questions via Groq or local Ollama. Rules and triage operate without an API key.
- **Security controls**: hashed passwords, session and CSRF protection, bounded authentication/chat requests, strict browser security headers, local-only default bind, SQL parameters and non-root container build.
- **Engineering**: SQLite, Flask, Gunicorn, Docker Compose, GitHub Actions, optional Jenkins build pipeline, automated tests.

## Quick start — no keys, no capture

Requirements: Python 3.12, Git. The dashboard uses local assets, so after installing packages it works offline.

```powershell
git clone https://github.com/lakshyadevjani/ai-driven-siem-.git
cd ai-driven-siem-
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app_groq.py
```

Linux/macOS: activate with `source .venv/bin/activate` instead. Open <http://127.0.0.1:5000/register>, create a local account, then sign in. No default password. The demo database is `data/demo.db`; it does not inspect the real host or share the live database.

### 3-minute investigation

1. Open the three seeded incidents. The data is generated, not captured.
2. Select **Successful login after repeated failures**. Correlate the five preceding failed attempts and subsequent success using evidence IDs.
3. Mark it **Investigating**, note how you would verify the account owner and session, and save.
4. Reload the dashboard: the status, note and review history persist. Compare the separate network anomaly. Filter or search incidents by severity, status, source, target, rule or ATT&CK ID.
5. Record a reason before marking a false positive; download its JSON report with matched evidence versus related context.
6. Load the example batch and select **Ingest & correlate**. Three additional candidate alerts appear. Repeat the import to verify duplicates are skipped. View the evaluation mistakes. No automated blocking or external requests occur.

| Rule | Finding | Demo threshold |
|---|---|---|
| AUTH-001 | Repeated failed authentication | ≥5 failures for the same source/account within 60 seconds |
| AUTH-002 | Success after repeated failures | Success for the same source/account within the failure window |
| NET-001 | Multiple destination ports contacted | ≥8 distinct ports for the same source/destination within 60 seconds |
| AUTH-003 | Multi-account failures | ≥5 distinct accounts for one source within 60 seconds |
| AUTH-004 | Distributed failures | ≥4 distinct sources for one account within 60 seconds |
| NET-002 | Multi-destination service activity | ≥5 distinct destinations for one source/port within 60 seconds |

These thresholds are illustrative, not tuned for a production network. Rules use sliding event-time windows and a 60-second cooldown per correlation key. Each accepted batch re-correlates the bounded stored event set; the console refreshes every five seconds. The native authentication collector can feed normalized records continuously while its explicit CLI is running; packet capture is not automatically correlated. Legitimate users or authorized infrastructure scans can produce similar patterns. See [investigation guide](docs/SOC_INVESTIGATION.md). The ATT&CK technique mappings are analyst hypotheses: [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1046](https://attack.mitre.org/techniques/T1046/). Reports include the most recent 100 actual review changes; older changes remain in local SQLite. Reports can include local analyst notes, so share only intentionally.

## Normalized ingestion and evaluation

Use the dashboard importer (JSON array or JSONL, paste or select a file) or authenticated `POST /api/events/ingest` with `{"events":[...]}`, session cookie and CSRF token. The normalized schema is `id, timestamp, kind, src, target, port` (port only for connections). UTC seconds, canonical IPv4, event kinds `auth_failed/auth_success/connection`; demo accounts end in `@demo` and IPs are documentation-only. Omit raw message text, credentials and personal data. Batches are capped at 100 events and 16 KiB; the database at 2,000 events. Exact duplicates are no-ops, conflicting IDs and late timestamps are rejected atomically. New events must follow the last timestamp/ID, so archived/out-of-order logs require a separate offline normalization process. The importer does not prune existing records. Back up local data before starting a new database.

The local live mode can opt in with `SIEM_LIVE_INGEST=1`; existing native metrics and optional Scapy capture still do not feed the correlation stream directly. Keep real metadata private. The web ingestion endpoint requires authenticated operators and rate limits; the separate native CLI uses authorized local filesystem access instead.

Run `python evaluation.py` for 60 independent, manually labeled fictional scenarios (304 events): 36 original baseline cases and 24 additional timing-boundary/interleaving challenges. Overall results (any candidate alert): 19 TP, 12 FP, 18 TN, 11 FN; accuracy 61.7%, precision 61.3%, recall 63.3%, F1 62.3%, FPR 40.0%. Per-focus-rule metrics now require the specific named rule to fire; an unrelated alert cannot hide its miss. The original baseline remains 66.7% accuracy. Thresholds are unchanged: the intentionally harder set is not representative real-world traffic and should not be used alone to tune them. These are exercise results, not representative operational performance or model validation. `python examples/build_evaluation.py` regenerates the fixtures. The dashboard displays the confusion matrix counts and mistakes; the public browser demo applies the same six rules on fictional data only.

## Architecture

```text
Synthetic / normalized batches ──> correlation ──> SQLite alerts + evidence
Native Windows / Linux auth ──> normalize + checkpoint ──┘
                                                     │
Optional local metrics / IPv4 metadata ──> SQLite ──> Flask JSON API
                                                     │
                                        Authenticated dashboard (5s polling)
                                                     │
                         Explicit questions only ───> optional Groq/Ollama
```

The previous unused SecIDS-CNN download/loading path is removed from startup (it was never wired to packet classification). TensorFlow is no longer required. The old socket-based client publishing path is replaced by read-only polling; data no longer streams to Groq automatically. Unverified external IP enrichment is disabled: reputation is labelled **Not checked**.

## Docker (local demonstration)

Copy `.env.example` to `.env` and run:

```powershell
Copy-Item .env.example .env
docker compose up --build -d siem
docker compose ps
```

Open <http://127.0.0.1:5000/register>. The service binds only to loopback, drops Linux capabilities and does not enable packet capture. The `siem_data` named volume persists data. Do not remove volumes to troubleshoot.

**Upgrading an existing installation:** prior versions ran as root and used `system_metrics.db`. Back up the database and named volume before upgrading. The new demo uses its own DB and a non-root UID/GID 10001; an old root-owned volume may need an administrator to migrate/correct ownership before mounting it. No automatic migration or deletion of old volumes occurs. For a prior native install, set `DATA_DIR` to its original directory to use its database in live mode.

## Optional live monitoring — trusted local environment only

Copy the example env file, set `SIEM_MODE=live`, `SIEM_ALLOW_REGISTRATION=0`, and set a private random `FLASK_SECRET_KEY` (generate locally with `python -c "import secrets; print(secrets.token_urlsafe(32))"`). Create an operator account using `python app_groq.py --create-user`, then start `python app_groq.py`. Docker operators can create the account with `docker compose exec siem python app_groq.py --create-user`.

The native app can optionally collect IPv4 TCP/UDP source/destination/port records on a network/interface you are authorized to monitor: set `SIEM_CAPTURE=1` and arrange OS-specific capture permissions/libpcap or Npcap. Capture is **off by default** and disabled in Compose. No payload capture, geolocation, blacklist requests or remote machine monitoring. Windows Docker Desktop sees only its container/VM environment. Live metrics have bounded persistence; the most recent 5,000 rows per live table are retained once new samples arrive. Back up existing logs before switching an old database into live mode.

All signed-in local operators share the same local lab data. Do not expose the service to an untrusted network or use it as a multi-tenant hosted system. For local HTTPS deployments only, set `SIEM_SECURE_COOKIE=1`. Keep `.env` and data private.

## Native authentication collection (opt-in, local host only)

The collector is a separate read-only CLI. It never starts with the web server, does not change audit settings, and never sends data to the portfolio, Groq, Ollama or any external endpoint.

1. On your own authorized host, back up any existing SIEM database. Install the requirements and use a private directory for `DATA_DIR`. In a local, ignored `.env` file set `SIEM_MODE=live`, `SIEM_ALLOW_REGISTRATION=0`, `SIEM_LIVE_INGEST=1`, `SIEM_AUTH_COLLECTOR=1`, `SIEM_CAPTURE=0`, `SIEM_AI_PROVIDER=disabled`, and a private `FLASK_SECRET_KEY` of at least 32 characters. Never share that key or commit `.env`.
2. Create a local operator using `python app_groq.py --create-user` and start the dashboard with `python app_groq.py`. Keep it bound to localhost. This initializes the **live** database and records its mode; no synthetic records are copied.
3. In a second native terminal in the same project with the same configuration, run **one** collector:

   Windows (native PowerShell, account already authorized to read the Security channel):

   ```powershell
   python collect_auth.py --source windows --follow --lookback-minutes 5
   ```

   Linux (native systemd host, account already authorized to read the system journal):

   ```bash
   python collect_auth.py --source linux --follow --lookback-minutes 5
   ```

   Use `--once` in place of `--follow` for a bounded catch-up and exit; omit lookback to monitor from the current time. The lookback applies only to the first run. Ctrl+C stops polling; restart resumes the last committed checkpoint. No administrator privileges are requested by the application; if access is denied, consult the authorized administrator rather than weakening audit permissions.
4. Sign in at <http://127.0.0.1:5000/> and watch **Local authentication collector**, the normalized event table, separate Windows service activity table, and investigation queue. The status shows saved aggregate counts and checkpoint, not a live-process heartbeat.

**Collection scope:** Windows Security Event IDs [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) and [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) with network (3) or remote interactive (10) logon type and valid IPv4 source, plus service (5) successes and failures with no IP requirement, read locally with [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil). Linux uses [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) for system `sshd` and `sshd-session` final accepted/failed authentication records. Type 5 observations retain only a pseudonymous record ID, UTC timestamp, success/failure, account alias, source and logon type. They are displayed separately, never assigned artificial IPv4 addresses, and are not fed to the six IP-based rules. PAM intermediate messages, local interactive logins, missing or native IPv6 addresses for IP-based records, and unsupported message formats are skipped, not treated as benign. IPv4-mapped IPv6 is normalized to IPv4. Raw XML/JSON, passwords, journal cursors, hostnames, usernames and message content are not saved; account aliases and event IDs are HMAC pseudonyms using the stable local Flask secret. IPv4 source addresses remain sensitive metadata in SQLite. Pseudonymization is not anonymization or encryption.

**Bounded and fail-closed:** the collector reads half-open UTC time windows (30 seconds by default, configurable 1–60), with a 15-second settling delay and at most 500 native records per window. On source warnings, malformed records, excessive volume, database capacity, checkpoint conflicts or access errors the failed window is not committed. Prior successful windows remain. If a native window is too large, retry with a smaller `--window-seconds`; a still-overfull one-second window requires a separate reviewed ingestion workflow. The database retains at most 2,000 normalized events and service observations combined, never silently deletes them, and stops accepting new records when full. One database is reserved for one native source/key on first run, and manual imports are then blocked in that live database to preserve append-only event order. Do not modify checkpoints manually. Upgrading adds the service table without changing the existing checkpoint; previously skipped windows are not replayed. New type 5 records are collected from that checkpoint onward. For another source or rotated secret, back up data and use a separate live `DATA_DIR`.

**Limits:** fixture-driven tests validate both source adapters, timestamps, correlation, restart and atomicity; actual native permissions, audit policy, journal availability and operating-system variations must be validated on your own authorized host. The collector is not a lossless event shipper: late-arriving records after the settling interval, clock changes, overwritten/rotated logs, missing audit settings and inaccessible journal records can create gaps. A checkpoint only describes intervals successfully queried, not proof of complete audit coverage. Docker/WSL sees its own environment, not the Windows host Security channel; use native Windows for Windows logs. No privileged mounts, remote collector, automatic firewall response or raw packet correlation.

## Optional AI

Set `SIEM_AI_PROVIDER=groq` and supply your own `GROQ_API_KEY` and compatible `GROQ_MODEL`, or use `SIEM_AI_PROVIDER=ollama` with a configured local model. For Docker Ollama: `docker compose --profile ai up -d`, then `docker compose exec ollama ollama pull llama3.2`. Only explicit chat text is sent; no automatic raw telemetry/context. Do not enter secrets or private logs. AI is advisory and may be incorrect.

## Tests & CI

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
node --check static/dashboard.js
```

Previous release validation included 14 automated tests, real Gunicorn HTTP smoke, and Chromium desktop/mobile investigation flows. The expanded automated suite additionally checks the ATT&CK mapping, false-positive changes, persistent review history, and authenticated JSON report. The suite covers correlation thresholds, evidence, benign events, authentication, CSRF, limits, triage persistence, live/demo separation, and opt-in AI privacy. GitHub Actions also builds and checks the container health endpoint. The optional Jenkins profile provides a localhost-only Jenkins server (`docker compose --profile jenkins up -d`); the Jenkinsfile now tests, builds and smoke-checks instead of automatically deploying on every change. Docker socket access gives Jenkins powerful local permissions; never expose it to an untrusted network.

## Limitations

- No production readiness claim, remote collectors, continuous raw packet correlation, general-purpose log parsing, trained ML classification or automated response.
- The default lab has simulated metrics and event data; synthetic rule evaluation is included, but no real-world detection accuracy is claimed.
- Live-mode native authentication, packet capture and external AI providers require separate real-environment validation. No external integration is required by the offline test suite.
- Local single-process rate controls are not a production rate-limiting service; use one worker. Local account registration is intended for a trusted lab, not an Internet-facing service.
- Read [SECURITY.md](SECURITY.md) for the trust boundary.

## Public hosted investigation lab

`render.yaml` deploys the **same Flask correlation, evidence, review, and report APIs** with a dedicated public-safe entrypoint. On Render, use the Free web service blueprint (no disk/database) or configure the Python web service from this repo with the start command in the blueprint and a generated private `FLASK_SECRET_KEY`. Health check: `/health`. Keep exactly one Gunicorn worker because the guest state is process-local.

Visitors need no account. Each browser receives a separate, bounded in-memory SQLite workspace seeded with the fictional dataset. It permits the built-in 14-event exercise and preset review notes only; custom files, registration, live ingestion, host telemetry, packet capture, native collection, and external AI are disabled. Reports contain fictional evidence. Workspaces expire after one hour, may be evicted at the 64-session capacity, and reset on a restart or the visitor's Reset my demo action. No guest data or telemetry is intentionally retained in a database on the server. Hosting access logs may still contain request metadata. Free hosting may sleep or restart. This is an educational demonstration, not a multi-tenant production SOC platform.

Local Windows/Linux collection and the original local Flask modes remain separately configured. Do not deploy a local database, `.env`, or raw Security logs to the public service.

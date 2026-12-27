# AI-driven SIEM — security monitoring & investigation lab

A local-first, single-host security monitoring prototype built in Python. Explore a complete SOC triage exercise using fictional authentication and connection events, then optionally monitor metadata on your own machine.

This is an academic project, **not** an enterprise or production SIEM. Correlation rules produce investigation candidates, not proof of compromise.

![Synthetic incident investigation console](screenshot.png)

*Actual screenshot of the synthetic lab; no real host or network data is shown.*

## What you can demonstrate

- **Synthetic SOC lab**: 19 labelled fictional events, three deterministic alerts, ATT&CK hypothesis mapping, severity/status search, related-event timelines, persistent review history, false-positive disposition and JSON report export.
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
6. Review the benign events as a negative control. No automated blocking or external requests occur.

| Rule | Finding | Demo threshold |
|---|---|---|
| AUTH-001 | Repeated failed authentication | ≥5 failures for the same source/account within 60 seconds |
| AUTH-002 | Success after repeated failures | Success for the same source/account within the failure window |
| NET-001 | Multiple destination ports contacted | ≥8 distinct ports for the same source/destination within 60 seconds |

These thresholds are illustrative, not tuned for a production network. Rules alert once per rule/source/target in this fixed fixture; they are not a continuous live correlation engine. Legitimate users or authorized infrastructure scans can produce similar patterns. See [investigation guide](docs/SOC_INVESTIGATION.md). The ATT&CK technique mappings are analyst hypotheses: [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/), [T1046](https://attack.mitre.org/techniques/T1046/). Reports include the most recent 100 actual review changes; older changes remain in local SQLite. Reports can include local analyst notes, so share only intentionally.

## Architecture

```text
Synthetic JSON events ──> offline correlation ──> SQLite alerts + evidence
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

- No production readiness claim, remote collectors, live incident correlation, trained ML classification or automated response.
- The default lab has simulated metrics and event data; no model evaluation or real-world detection accuracy is claimed.
- Live-mode native packet capture and external AI providers require a separate real-environment validation. No external integration is required by the offline test suite.
- Local single-process rate controls are not a production rate-limiting service; use one worker. Local account registration is intended for a trusted lab, not an Internet-facing service.
- Read [SECURITY.md](SECURITY.md) for the trust boundary.

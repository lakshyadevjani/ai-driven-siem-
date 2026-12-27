# Security and scope

This is a single-machine, trusted-local-operator academic prototype. It is not designed for public registration, shared tenant isolation or production SOC use. Default demo mode uses exclusively fictional data and no external API calls or packet capture.

- Use a private Flask secret in live mode, disable registration and keep the server bound to localhost. Use HTTPS with secure cookies if served through an authorized local reverse proxy.
- Do not store secrets or user data in Git. The local database, .env, cached models and virtual environment are ignored.
- Passwords use Werkzeug hashes. POSTs require a session CSRF token; the browser's default CSP blocks inline scripts and external resources. User-derived UI values are assigned as text.
- The live monitoring path collects only authorized local IPv4 metadata if explicitly enabled. It retains 5,000 recent rows per live telemetry table as new records arrive; back up historical data before upgrade.
- The explicit native authentication CLI is disabled by default; it requires a live database, local authorization, separate opt-in and stable private secret. It never modifies operating system audit policy or sends logs externally. Stored account names/record IDs are pseudonymized; Windows type 5 service logons are stored separately, without IPs or automatic IP-based alerts; source IPv4 metadata remains private and SQLite is not encrypted. Never publish the live database. Checkpoints are transactional but do not guarantee lossless collection.
- Optional Groq/Ollama chat sends only the explicitly submitted question; no automatic log or IP enrichment requests occur.
- Docker Compose binds localhost and drops capabilities; native capture requires separate permission. Jenkins is opt-in and its Docker socket is privileged.
- Findings are heuristics, not a legal or security certification. Human review is required.

Report suspected vulnerabilities privately to the repository owner; do not post credentials or sensitive traces in public issues.

### Hosted public demonstration

The dedicated `create_public_app()` factory forces synthetic-only configuration, secure session cookies, CSRF checks, no credentials/registration, disabled outbound AI and native collection, fixed fictional import and note allowlists, and an isolated process-local SQLite database for each guest. The host is not a log collector. Guest state is bounded (64 workspaces, one-hour maximum lifetime, 100 review changes each); a restart/eviction/reset discards it. The app's rate limits and single-worker design are for a small educational demo, not a production-grade availability boundary. Do not enter real data or connect a local database.

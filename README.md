# CVEnom

CVEnom is a self-hosted vulnerability and threat radar. It pulls CVE, exploitation, threat-activity and security-news feeds into one live dashboard, and sends email or webhook alerts when a CVE matching your rules gets exploited.

## Features

- **A live radar.** A globe shows where scanning, botnet C2, outages and ransomware activity are happening. Four lanes sit beside it:
  - **Exploited now:** on the CISA or VulnCheck KEV lists.
  - **Likely next:** high EPSS.
  - **Loud now:** heavy news coverage.
  - **Fresh criticals:** newly published, CVSS 9 or above.
- **CVE and story detail.** A drawer shows scores, affected products, related stories and geo activity. You can share a link straight to a CVE.
- **Live updates** over a WebSocket, so the page refreshes when new data arrives.
- **Threat intel.** Threats has tabs for advisories, threat actors (each with the CVEs and stories that name it) and, for signed-in users, an indicator search: paste an IP, CIDR range, domain, URL or file hash, or a malware name, and see every feed that has flagged it.
- **Watchlist.** Each user follows vendors, or one product of a vendor, in a private list. Every followed vendor shows its exploited CVEs, public exploits, new CVEs and patch deadlines, and Threats has a "My vendors and software" filter. They can opt in to an email as soon as one of those CVEs is known to be exploited (needs SMTP). A single CVE can be followed from its page: the brief then says when it is exploited, or gets a public exploit or a fix.
- **Your software.** Each user can list the products and versions they run (typed, CSV or a CycloneDX SBOM) and see only the CVEs that affect those versions. CVEs that name a product without saying which versions are counted separately as not confirmed. The list also feeds the brief and the alerts.
- **Story pages.** Every article about one incident, grouped by shared CVE or matching headline, on a timeline with what happened to its CVEs.
- **Breaches.** New Have I Been Pwned breaches under Threats → Breaches; one at a vendor you follow is shown in your brief.
- **Daily brief.** What changed since you last marked it as read (or in the last 24 hours): your vendors first, each row with the reason it is there, then new exploited CVEs, public exploits, KEV deadlines and the most-covered news. Users can also get it by email each day at an hour they pick (needs SMTP; set `APP_URL` for links back to CVEnom).
- **Alerts.** Admins write rules that fire when a CVE joins KEV: any KEV listing, CVSS minimum, EPSS minimum, or a keyword. Matches go out by email (SMTP), by HMAC-signed webhooks (which work with Slack, Discord and generic receivers), as ntfy push notifications (optional access token), or to Microsoft Teams through a Workflows webhook as an Adaptive Card. Deliveries are deduplicated, retried with backoff, and can be tested from the UI.
- **Users.** Admins and members, invites by email (or a link to pass on when SMTP is not set up), password resets, session management, and user deactivation.
- **Public or private.** By default anyone can view the read-only radar, and signing in adds the rest. Set `PUBLIC_READ=false` to put everything behind the login.

## Data sources

| Source | What it adds | Updated | Key |
| --- | --- | --- | --- |
| NVD | CVE records, CVSS scores and CISA's SSVC assessment (exploitation, automatable, impact) | every 2 h | optional (`NVD_API_KEY`, for higher rate limits) |
| CISA KEV | known-exploited CVEs | hourly | none |
| VulnCheck KEV | earlier known-exploited signal | hourly | `VULNCHECK_API_TOKEN` (free; skipped without it) |
| FIRST EPSS | exploit prediction scores, and how each CVE's score changed since 2021 (weekly for older history, then daily) | every 2 h, history every 6 h (FIRST publishes daily) | none |
| Exploit-DB, Metasploit | public exploits: an Exploit-DB entry or a Metasploit `exploit/` module naming a CVE marks it as having a public exploit. A Metasploit scanner or module with a check also marks it detectable | Exploit-DB every 15 min, Metasploit daily | none |
| PoC-in-GitHub | public proof-of-concept repos per CVE: PoC badge, plus a timeline event when a CVE first appears on the list | every 6 h | none |
| Nuclei templates | whether a public detection template exists for a CVE, with a link to it, plus a timeline event when one is added | every 6 h | none |
| OSV | affected packages | every 2 h | optional (`GITHUB_TOKEN`) |
| News RSS: Krebs, The Hacker News, BleepingComputer, SecurityWeek, Cisco Talos, Palo Alto Unit 42, Check Point Research, Kaspersky Securelist, Microsoft Security Blog, Zero Day Initiative, Tenable Research, CERT/CC, NCSC UK, JVN, SANS ISC, Google Project Zero, DataBreaches.net, Cloudflare Zero Wire | stories linked to CVEs and threat actors; breach headlines naming one country become map victim events | every 15 min | none |
| CIRCL OSINT (MISP feed) | OSINT events that name CVEs, as stories | hourly | none |
| Advisories: GitHub Security Advisories, CISA ICS, Cisco, Fortinet and Palo Alto Networks PSIRT | advisories linked to CVEs, and affected versions (GitHub, Fortinet, Palo Alto) before NVD lists them; listed under Threats → Advisories and in the CVE drawer, never counted as news | hourly | none (`GITHUB_TOKEN` raises the GitHub rate limit) |
| Breaches: Have I Been Pwned | data breaches with their size and exposed data, never counted as news. CC BY 4.0, credited wherever shown | hourly | none |
| MISP galaxy threat actors | actor catalog (aliases, suspected country, MITRE group id); stories naming an actor are linked to it | daily | none |
| DShield | scanning activity by country | hourly | none |
| abuse.ch | Feodo Tracker (botnet C2): no key needed. ThreatFox, URLhaus and MalwareBazaar: need a key. All feed the indicator search; Feodo and ThreatFox also feed the globe | hourly | `ABUSECH_AUTH_KEY` (all but Feodo) |
| Tor Project, Spamhaus DROP/DROPv6 | Tor exit IPs and hijacked IP ranges for the indicator search | Tor hourly; DROP twice a day, as Spamhaus asks | none |
| Cloudflare Radar | outages and BGP events | every 5 min | `CF_RADAR_TOKEN` (off without it) |
| ransomware.live | ransomware victim posts | hourly | `RANSOMWARE_LIVE_API_KEY`, the Pro key (off without it) |
| MaxMind GeoLite2 | IP to country, so activity appears on the globe | checked every 6 h, downloaded when over 7 days old | `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` (free) |

Each source also runs as soon as the worker starts if it is overdue, so a fresh install fills in without waiting for the first interval. A run's data appears when the whole run finishes. ransomware.live is polled hourly, in line with their fair-use policy. Anonymous visitors see per-country counts only; individual victim records are shown to signed-in users.

## Architecture

```
browser ──► nginx (frontend container, :8080)
               ├── /            React app
               ├── /api/*       ──► FastAPI (api)
               └── /api/ws/live ──► WebSocket (api)
                                      │
       Celery worker + beat ──► collectors ──► Postgres
                                alerts     ──► Redis (queue, cache, rate limits)
```

- **Backend** (`backend/`): Python 3.12+, FastAPI, SQLAlchemy and Alembic, Celery, Postgres and Redis.
- **Frontend** (`frontend/`): React, TypeScript, Vite, TanStack Query and MapLibre GL, served by an unprivileged nginx with a strict Content-Security-Policy.
- **Deployment** (`docker-compose.prod.yml`, `deploy/postgres-init/`): Docker Compose. nginx is the only container with a published port; the api, Postgres and Redis sit on an internal network.

## Quick start (Docker)

You need Docker with Compose.

```sh
cp .env.example .env
# Fill in POSTGRES_PASSWORD, APP_DB_PASSWORD and REDIS_PASSWORD (openssl rand -hex 24),
# SECRETS_KEY (openssl rand -base64 32), and any API keys you have.

docker compose -f docker-compose.prod.yml up -d

# Create the first admin. The password comes from your shell, never from .env.
export ADMIN_PASSWORD='a-long-passphrase'
docker compose -f docker-compose.prod.yml run --rm -e ADMIN_PASSWORD api create-admin --email you@example.com
```

Open `http://localhost:8080`, sign in, and enroll an authenticator app when prompted. Other users can be invited from **Admin → Invites**. Collectors run on their own schedules, so the radar fills in over the first couple of hours:
- news: after 15 minutes;
- KEV, DShield and abuse.ch: after 1 hour;
- NVD, EPSS and OSV: after 2 hours.

[`docs/deploy.md`](docs/deploy.md) has the rest: security headers, key rotation, backups and API fair-use notes.

## Local development

Postgres and Redis for development come from `docker-compose.dev.yml` (only those two services):

```sh
cp .env.dev.example .env.dev               # once; compose needs the file to exist
docker compose -f docker-compose.dev.yml up -d postgres redis   # on localhost

cd backend
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
# backend/.env needs at least DATABASE_URL, REDIS_URL and SECRETS_KEY (see .env.example)
alembic upgrade head
uvicorn cvenom.api.app:create_app --factory --port 8000
celery -A cvenom.tasks:celery_app worker --loglevel=INFO   # add --pool=solo on Windows
celery -A cvenom.tasks:celery_app beat --loglevel=INFO

cd ../frontend
npm ci
npm run dev                                # http://localhost:5173, proxies /api to :8000
```

Use `http://localhost` rather than `127.0.0.1`: the sign-in cookie is marked `Secure`, and browsers only allow that over plain http on `localhost`.

## Tests

```sh
cd backend  && python -m pytest -q              # needs the dev Postgres (uses the cvenom_test database)
cd frontend && npm test                          # unit tests (Vitest)
cd frontend && npm run lint && npm run typecheck
cd frontend && npx playwright install && npm run e2e   # Chromium and Firefox, including a CSP check
```

GitHub Actions runs all of these on every push, along with Trivy scans of the dependencies and both
images. Commits to `main` publish rolling images to GHCR, and `v*` tags publish versioned releases
([details](docs/deploy.md#cicd-and-published-images)).

## Security

- **MFA.** Every account signs in with a password plus an authenticator app (TOTP).
- **Passwords and tokens.**
  - Passwords are hashed with argon2id.
  - Access tokens are short-lived EdDSA JWTs, held only in browser memory.
  - Refresh tokens rotate on every use and detect reuse.
  - They travel in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie, plus a CSRF header.
- **Rate limits.** Every route is rate-limited before authentication. Logins fail closed if Redis is down.
- **Webhooks.** Outbound webhooks are checked against SSRF and pinned to the resolved IP. Their URLs and secrets are encrypted at rest.
- **Response headers.** nginx sends a strict CSP with no `unsafe-*` sources, HSTS, `nosniff`, `no-referrer` and frame denial.
- **Containers.** Every container runs as non-root on a read-only filesystem, with all capabilities dropped.

[`docs/superpowers/reports/`](docs/superpowers/reports/) holds the review and security-review records for each build phase.

## Roadmap

Planned and parked ideas, such as breach-catalog monitoring, per-user watch terms and more alert channels, are in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## License

Copyright (C) 2026 Dylan Pinsonneault. Licensed under the [GNU Affero General Public License v3.0](LICENSE): if you run a modified version as a network service, you must offer its users the source of your changes. Data pulled from the feeds above stays under each source's own terms (for example, MaxMind GeoLite2 has its own license).

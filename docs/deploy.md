# Deploying CVEnom

CVEnom is a self-hosted, internet-facing service. Cloudflare in front is welcome but the origin must
be safe without it.

Looking to hack on CVEnom instead? See [development.md](development.md) (hot-reload dev stack).

## First run

```sh
cp .env.example .env
# fill in the blanks: POSTGRES_PASSWORD, APP_DB_PASSWORD, REDIS_PASSWORD (openssl rand -hex 24),
# SECRETS_KEY (openssl rand -base64 32), plus any API keys you have
docker compose -f docker-compose.prod.yml up -d
```

Run compose from the repo root. It fills the `${VAR:?}` references from the `.env` next to
`docker-compose.prod.yml`, and aborts if one is unset.

- `migrate` runs automatically (`alembic upgrade head`) and `api` starts only after it succeeds.
- Postgres creates the non-superuser role `cvenom_app` (owner of the `cvenom` database) on first
  init of an empty `pgdata` volume. The app connects as that role.
- Create the first admin (the password is read from `ADMIN_PASSWORD` or stdin, never argv):

  ```sh
  docker compose -f docker-compose.prod.yml run --rm -e ADMIN_PASSWORD api create-admin --email you@example.com
  ```

  Export `ADMIN_PASSWORD` in your shell first (or pipe it on stdin with `-T`). Do not put it in
  `.env`: it would stay on disk long after the one run that needs it.
- Every account must use an authenticator app (TOTP MFA); the admin enrolls at the first sign-in.
  If the last admin loses their device, this break-glass command forgets their MFA and revokes
  their sessions. They enroll again at the next sign-in:

  ```sh
  docker compose -f docker-compose.prod.yml run --rm api reset-mfa --email you@example.com
  ```
- DB and Redis passwords must be URL-safe (`openssl rand -hex 24`): compose builds `DATABASE_URL`
  and `REDIS_URL` from them without escaping.
- Sign in as the admin and invite further users from the admin UI (Admin → Invites). Invite and
  password-reset links carry their token in the URL fragment (`/invite#<token>`, `/reset#<token>`),
  which browsers never send to the server, so it stays out of nginx and Cloudflare access logs.

Only `frontend` (nginx) publishes a port, and only on `127.0.0.1:8080`. The api, Postgres and Redis
publish nothing: the api is reachable only through nginx. The `frontend` container runs
unprivileged (uid 101) with a read-only root filesystem, tmpfs for `/tmp` and `/var/cache/nginx`,
and all capabilities dropped. All app containers run read-only, as uid 10001, with all capabilities dropped. Postgres and
Redis run read-only as their images' own unprivileged users, also with all capabilities dropped.
Every container has a memory and process limit, and its logs rotate at 3 x 10 MB.

No container receives the whole `.env`: compose passes each one only the variables listed for it.
The app gets the Postgres and Redis passwords only inside `DATABASE_URL` / `REDIS_URL`, the data
source API keys reach only the worker, and `migrate` and `beat` get just the two connections. A
new setting must be added to `docker-compose.prod.yml` as well as `.env.example` (a packaging test
fails otherwise), or the containers never see it.
`REQUIRE_SECRETS_KEY=true` makes the API refuse to start when `SECRETS_KEY` is missing or invalid
(the worker logs the error and keeps running).

## First scrape and manual runs

When the worker starts it queues a run of every stale collector: one that has never run (no
`collector_run` row, or NULL `last_run`) or whose last run is older than its cadence. A fresh deploy
fills in right away, while an ordinary restart only re-runs what is due. If the database is
unreachable at that moment nothing is queued and the beat schedule covers it. Collectors without a
key skip, and the per-collector Redis lock prevents double runs. To force every collector
regardless of staleness:

```sh
docker compose -f docker-compose.prod.yml exec worker python -c "from cvenom.tasks import REGISTRY, run_collector_task as t; [t.delay(n) for n in REGISTRY]"
```

The `worker` container is health-checked with `celery inspect ping`; `beat` has its health check
disabled (it serves no HTTP) and is supervised by `restart: unless-stopped`.

## Cloudflare and reverse proxies

The `frontend` service is an unprivileged nginx (`frontend/nginx.conf`). It serves the built SPA
and proxies `/api/` and the WebSocket `/api/ws/live` to `api:8000` on the same origin, so the
browser only ever talks to one origin and the CSP needs no remote sources. It is the only
service that publishes a port: `127.0.0.1:8080`. The api publishes nothing.

Compose pins the `cvenom` network to `172.28.0.0/24` with gateway `172.28.0.1`, and pins nginx to
`172.28.0.10`. The chain is:

```
visitor -> Cloudflare -> cloudflared (host) -> 127.0.0.1:8080
        -> bridge gateway 172.28.0.1 -> nginx 172.28.0.10 -> api:8000
```

**(a) Point cloudflared (or any reverse proxy on the host) at `http://127.0.0.1:8080`.** Docker
NATs the published port, so nginx sees the bridge **gateway `172.28.0.1`** as its TCP peer.
Cloudflare puts the visitor in `X-Forwarded-For`. These are the defaults in compose and
`.env.example`:

```
TRUSTED_PROXY_CIDRS='["172.28.0.1/32","172.28.0.2/32","172.28.0.10/32"]'
FORWARDED_ALLOW_IPS=172.28.0.1,172.28.0.2,172.28.0.10
```

(`172.28.0.2` is the reserved address for a proxy container, case (b) below.)

How the real client IP is resolved:

1. nginx trusts only the gateway and the reserved proxy address (`set_real_ip_from 172.28.0.1` and `172.28.0.2`, `real_ip_recursive on`). It uses
   the real visitor for its own coarse `limit_req` (20 r/s, burst 40 per client), never as a
   security decision.
2. nginx hands the api `X-Forwarded-For: <incoming chain>, 172.28.0.1`, i.e. the gateway is
   appended as the last hop. (This is written out explicitly instead of
   `$proxy_add_x_forwarded_for`, because `real_ip` rewrites `$remote_addr` to the visitor and the
   gateway hop would otherwise be lost.)
3. The api's TCP peer is nginx, `172.28.0.10`, which is in `FORWARDED_ALLOW_IPS`. uvicorn
   (`--proxy-headers`) walks `X-Forwarded-For` right to left, skips every trusted hop
   (`172.28.0.1`) and takes the first untrusted address as the client. A client that forges
   `X-Forwarded-For: 1.2.3.4` only ends up further left, behind the real address that Cloudflare
   appended, so it is never reached.
4. The app's own check (`client_ip`, using `TRUSTED_PROXY_CIDRS`) then sees the visitor as the
   peer, which is not a trusted proxy, and uses it as is. Both settings hold the same two hops so
   that either layer alone resolves the same client.

`CF-Connecting-IP` is **stripped** by nginx (`proxy_set_header CF-Connecting-IP ""`), so it never
reaches the api, and `TRUST_CF_CONNECTING_IP` must stay `false` (the default). Cloudflare's
`X-Forwarded-For` is the source of truth. If you ever want the header forwarded, remove that line
from `nginx.conf` deliberately and set `TRUST_CF_CONNECTING_IP=true` only when every request
comes through Cloudflare.

**(b) A reverse proxy in a container** (Caddy, Traefik, nginx-proxy). It cannot reach the host's
`127.0.0.1:8080`, so attach it to the `cvenom` network at the reserved address **`172.28.0.2`**.
nginx, `FORWARDED_ALLOW_IPS` and `TRUSTED_PROXY_CIDRS` already trust that address, and Docker
never hands it to another container (automatic addresses come from `172.28.0.128/25`). Any other
address is not trusted: every visitor would share the proxy's rate-limit and login buckets. In
the proxy's own compose file:

```yaml
services:
  caddy:
    networks:
      default:
      cvenom:
        ipv4_address: 172.28.0.2
networks:
  cvenom:
    external: true
    name: cvenom-prod_cvenom   # created by this stack: start it first
```

Point the proxy at `http://cvenom-prod-frontend-1:8080`. It must overwrite `X-Forwarded-For` with the
connecting client (Caddy does by default; with Caddy `trusted_proxies` set, use
`header_up X-Forwarded-For {client_ip}`) and must not add a `Content-Security-Policy` of its
own: the browser enforces both policies and the stricter one breaks the app.

**(b2) Cloudflare proxy (orange cloud) -> your own reverse proxy on the host -> `127.0.0.1:8080`.**
nginx cannot tell your proxy from any other local process: everything on the published port
arrives as the gateway `172.28.0.1`, and nginx trusts the `X-Forwarded-For` it brings. So the proxy
must **overwrite** `X-Forwarded-For` with exactly one address, the visitor, and take that address
from `CF-Connecting-IP` only when the TCP peer is Cloudflare. Two common mistakes:

- *Appending* (`$proxy_add_x_forwarded_for`, or Caddy's default with `trusted_proxies`) puts the
  Cloudflare edge IP last. The api then sees every visitor as a handful of Cloudflare edges, and
  they share one login and rate-limit bucket.
- *Passing a client's header through* lets anyone who reaches the proxy without Cloudflare choose
  their IP, to dodge per-IP limits or lock another IP out.

nginx on the host:

```nginx
# https://www.cloudflare.com/ips/ - one line per range, IPv4 and IPv6; refresh when it changes
set_real_ip_from 173.245.48.0/20;
# ...
real_ip_header CF-Connecting-IP;   # $remote_addr = visitor only when the peer is Cloudflare

location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, never append
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header Host $host;
  proxy_set_header CF-Connecting-IP "";
  # WebSocket (/api/ws/live)
  proxy_http_version 1.1;
  proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection $connection_upgrade;  # map $http_upgrade -> "upgrade" / "close"
}
```

Caddy:

```caddy
{
  servers {
    trusted_proxies static 173.245.48.0/20 # ... every Cloudflare range
    client_ip_headers CF-Connecting-IP
  }
}
example.com {
  reverse_proxy 127.0.0.1:8080 {
    header_up X-Forwarded-For {client_ip}   # overwrite, never append
    header_up -CF-Connecting-IP
  }
}
```

Keep `TRUST_CF_CONNECTING_IP=false` and the default `TRUSTED_PROXY_CIDRS`. Also allow only
Cloudflare to reach the proxy (firewall to Cloudflare's ranges, or Authenticated Origin Pulls),
and keep `127.0.0.1:8080` closed to anything else on the host. Check with (d) below: the api log
must show your own public IP, not a Cloudflare address.

**(c) `127.0.0.1` is wrong for the published-port topology.** The connection arrives from the
bridge gateway, not loopback. If `FORWARDED_ALLOW_IPS` omitted the gateway or nginx, uvicorn
would ignore the forwarded headers, and every visitor would collapse into one rate-limit and
login-throttle bucket (the nginx peer). Keep both hops in both settings. If you change the
network subnet, also change `set_real_ip_from` in `frontend/nginx.conf`.

**(d) Verify.**

1. Confirm the gateway: `docker network inspect cvenom-prod_cvenom --format '{{(index .IPAM.Config 0).Gateway}}'`
   (the project name is pinned to `cvenom-prod` in `docker-compose.prod.yml`). It should print
   `172.28.0.1`.
2. Request `/api/health` through the tunnel or proxy, then read the api access log. uvicorn logs
   access by default, so no rebuild is needed:

   ```sh
   docker compose -f docker-compose.prod.yml logs api
   ```

   The client address on that line must be the real visitor's, not `172.28.0.1`, `172.28.0.2`
   or `172.28.0.10`. It is the peer after uvicorn's rewrite, so one of those two addresses there
   means `FORWARDED_ALLOW_IPS` does not match the chain.
3. **Docker Desktop (Windows/macOS):** published ports are forwarded through Docker Desktop's VM,
   so the peer nginx sees may not be the bridge gateway. Request `127.0.0.1:8080` directly, read
   which address nginx forwards (`docker compose -f docker-compose.prod.yml logs frontend`, and the api log), and adjust
   `set_real_ip_from`, `FORWARDED_ALLOW_IPS` and `TRUSTED_PROXY_CIDRS` to that hop.

**Lock down the origin.** Do not rely on Cloudflare alone. Keep `127.0.0.1:8080` bound to loopback
(or firewall the port to the proxy), and if the origin is reachable from the internet, require
Cloudflare Authenticated Origin Pulls (mTLS) or restrict the firewall to Cloudflare's published
ranges. nginx's own limits (64 KB request bodies, bounded headers, a per-client request rate) are a
backstop, not a replacement. A request that bypasses Cloudflare must not be able to spoof client
IPs or skip its rate limits.

`FORWARDED_ALLOW_IPS` is passed to uvicorn `--forwarded-allow-ips`; it must match the proxies that
connect to the container, otherwise forwarded headers are ignored (the image default is
`127.0.0.1`; compose sets `172.28.0.1,172.28.0.2,172.28.0.10`).

**TLS is required in front of nginx.** nginx itself speaks plain http on `127.0.0.1:8080`; the
browser must reach it over https (Cloudflare, cloudflared or your reverse proxy terminates TLS).
Served over plain http on any other host name or IP:

- the CSP's `upgrade-insecure-requests` makes the browser fetch every script, stylesheet and font
  over https, which nothing answers, so the page comes up blank;
- the refresh cookie is `Secure`, so the browser drops it: sign-in lasts only until the next reload
  or the access token's expiry.

For local evaluation use `http://localhost:8080` (or `http://127.0.0.1:8080`). Current Chromium and
Firefox treat loopback as a secure context: they do not upgrade its requests, and they keep a
`Secure` cookie set by `http://localhost`. `frontend/e2e/csp.spec.ts` loads the production headers,
`upgrade-insecure-requests` included, over `http://127.0.0.1` in both browsers. A LAN address or
host name over http is not exempt.

## Content Security Policy and security headers

nginx sends these on every response (`always`, including errors); proxied `/api` responses keep
the API's other headers (such as `Cache-Control`). The CSP depends on the path:

```
# the SPA (everything outside /api/)
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; frame-ancestors 'none';
  base-uri 'none'; form-action 'self'; upgrade-insecure-requests
# /api/ (JSON, the /api/ws/live handshake, and nginx's own 502/504 pages for /api/)
Content-Security-Policy: default-src 'none'; frame-ancestors 'none'
# both
Strict-Transport-Security: max-age=63072000; includeSubDomains
X-Content-Type-Options: nosniff    Referrer-Policy: no-referrer    X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin    Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
```

There is no `unsafe-inline`, `unsafe-eval`, `blob:` or remote origin. `connect-src 'self'` covers
the same-origin `wss://` live socket in current Chromium and Firefox (checked by
`frontend/e2e/csp.spec.ts`, which serves `dist/` with exactly the headers parsed from
`nginx.conf`, the per-path CSP map included). The policy is picked by a single `map $uri $csp`
and one server-level `add_header`; `$uri` is the normalised path nginx also matches locations
against, so a request gets the `/api/` policy exactly when one of the `/api/` locations serves
it. Fonts are real files (never `data:` URIs) because of `font-src 'self'`; the map worker is a
same-origin module worker; React and MapLibre set styles through the CSSOM, which
`style-src 'self'` allows. `index.html` carries no inline script or style.

- **API docs.** FastAPI mounts `/docs`, `/redoc` and `/openapi.json` at the root, outside `/api/`,
  so through nginx they fall into `location /` and return the SPA's `index.html`. With
  `API_DOCS=true` they are reachable only by hitting the api container directly (for example
  `docker compose -f docker-compose.prod.yml exec api ...` from inside, or a
  temporary loopback port), and the api's own CSP would blank Swagger UI there anyway. There is
  deliberately no nginx route for them; keep `API_DOCS=false`.
- **Response headers.** The api sets CSP, HSTS, nosniff, Referrer-Policy and X-Frame-Options itself;
  nginx hides those five from `/api/` responses (`proxy_hide_header`) and sends its own, so each
  appears exactly once. All five match or exceed the api's; on `/api/` the CSP nginx sends is the
  api's own `default-src 'none'; frame-ancestors 'none'`. Any other api header (`Cache-Control`,
  ...) passes through untouched.
- **X-Forwarded-Proto.** nginx passes the gateway's `X-Forwarded-Proto` through only when the peer is
  the trusted gateway and the value is exactly `http` or `https` (cloudflared connects over plain
  http, so `$scheme` alone would always say `http`); otherwise it sends `$scheme`.
- **Rate limit and timeouts.** `limit_req` (20 r/s, burst 40 per visitor) covers `/api/` and the
  WebSocket only, never static files. `/api/` waits up to 60 s, above the 45 s alert test-send cap.
- **Adding an origin.** Only when you truly need one (for example a tile server): add it to the
  one directive that needs it in `frontend/nginx.conf` (for tiles, `connect-src 'self'
  https://tiles.example.com`), never to `default-src`, then rebuild the frontend image. The
  packaging tests still require no `unsafe-*`, no `blob:` and no wildcard. Update the e2e and
  `src/test/project.test.ts` (which forbids remote URLs in the bundle) in the same change.
- Headers are declared only at server level in `nginx.conf`: nginx drops inherited `add_header`
  lines in any `location` that declares its own, so do not add one inside a `location`.

## Exposure settings

- `OPERATOR_NAME`, `CONTACT_EMAIL`: who runs this deployment and how to reach them. Shown publicly on
  `/privacy`, `/terms`, `/accessibility` and `/security`, so set both before going public. The text
  is in `frontend/src/pages/Policy.tsx` and describes the default settings: read it first, and
  change it if yours differ (session length, retention, hosting). It also makes promises in your
  name (reply times, no legal action against good-faith researchers).
  Users delete their own account under Settings. To do it for someone who cannot sign in, remove their
  `app_user` row and `invite` rows; sessions and watchlists go with the user. Either way, alert rules
  keep the address until an admin removes it there.
- `PUBLIC_READ` (default `true`): anonymous read-only access to radar data. Set `false` to require
  login for everything.
- `CORS_ORIGINS`: JSON list of exact origins, e.g. `'["https://cvenom.example.com"]'`. No wildcards.
  Empty means same-origin only, and that includes the live WebSocket: its `Origin` host[:port] must
  equal the `Host` header (nginx forwards the client's `Host` unchanged, port included). A WebSocket
  without an `Origin` header (non-browser clients) is still accepted.
- `API_DOCS` (default `false`): enables `/docs`, `/redoc` and `/openapi.json` on the api. Keep off in
  production. They are not reachable through nginx (see "Content Security Policy" above).

## MFA

- Two-factor sign-in (an authenticator app, TOTP) is mandatory for every account; there is no
  opt-out. The upgrade that introduces it signs everyone out, and **every account must enroll at
  its next sign-in**.
- **Enroll the admin first**, right after upgrading.
- **Deactivate dormant accounts** (Admin → Users). Until an account has enrolled, whoever knows its
  password can bind their own authenticator to it. The same applies after an MFA reset.
- The admin **Users** page shows each account's **Two-factor** status ("On" / "Not set up") and
  offers "Reset MFA" (signs the user out everywhere; they enroll again at the next sign-in).
- Lost device: sign in with a recovery code, then generate new ones (Settings → Two-factor). If the
  last admin has neither, use `reset-mfa --email` (see "First run").

## Alert rules

- Rules fire only on **KEV additions** (CISA KEV or VulnCheck KEV), by design: that keeps alerts
  to "exploited in the wild" and prevents a firehose.
- `kev_added` matches every KEV addition. `keyword` matches the summary or affected products.
- `cvss_min` and `epss_min` filter by **known** scores: a CVE whose CVSS / EPSS percentile is known
  and below the threshold does not fire.
- An **unknown** score fires: a CVE added to KEV before NVD/EPSS have scored it still alerts
  rather than being silently dropped.

## Key rotation

- **JWT signing keys** rotate automatically every 7 days (`JWT_ROTATION_DAYS`); no action needed.
- **`SECRETS_KEY`** re-encryption is **not automated in v1**. Changing the value makes everything
  encrypted under the old key unreadable:
  - **JWT keys rotate automatically** on the first login or refresh after the change: the
    undecryptable signing key is retired (a warning is logged) and a new one is created. Sessions
    survive, and access tokens already issued keep verifying until they expire (verification
    uses only the public key).
  - **Webhook URLs and secrets** become unreadable. The API masks them as "(unavailable)", and
    their deliveries are deferred (retried hourly, no attempts burned) until they expire after 7
    days. An admin must delete and re-add those recipients.
  - **Every TOTP (two-factor) secret** becomes unreadable, so no authenticator code works for
    anyone. Recovery codes still work (they are hashes, not encrypted). The way back is an admin's
    "Reset MFA" on the Users page, or `reset-mfa --email` (see "First run") for the admins
    themselves; each reset user enrolls again at the next sign-in.

  Back the key up; do not change it casually.

## Backups

- Database: `docker compose -f docker-compose.prod.yml exec -T postgres pg_dump -U postgres -Fc cvenom > cvenom-$(date +%F).dump`
- `.env` (notably `SECRETS_KEY`): store it separately from the database dump, in a secrets manager
  or encrypted vault. A dump without the key cannot recover webhook secrets or sessions.
- The `geoip` volume is re-downloadable and need not be backed up.

## Redis memory policy

The `redis` service runs Valkey, a Redis fork; its name and the `REDIS_*` settings are unchanged.
Upgrading from a release that ran Redis 7 starts it on a new, empty `valkeydata` volume, because
Valkey cannot read Redis 7.4 files. Only the job queue, caches and rate-limit counters start over;
accounts, sessions and pending alerts are in Postgres. Once it runs well, remove the old volume with
`docker volume rm cvenom-prod_redisdata`.

It runs with `--maxmemory 256mb --maxmemory-policy volatile-ttl --appendonly yes`.
`volatile-ttl` evicts only keys that have a TTL, shortest TTL first. API cache entries (30 s) go
before rate-limit counters (60 s and 900 s), and Celery broker messages have no TTL so they are
never evicted. Under memory pressure, caching degrades first and queued work stays safe.

The Redis password is passed as the `--requirepass` argument, so it is visible in
`docker inspect` and `ps`. That is acceptable when only the operator has Docker access; the upgrade
path is a mounted `redis.conf` or a Docker secret.

## API keys

| Setting | Source |
| --- | --- |
| `NVD_API_KEY` | https://nvd.nist.gov/developers/request-an-api-key |
| `VULNCHECK_API_TOKEN` | https://vulncheck.com/community |
| `GITHUB_TOKEN` | https://github.com/settings/tokens (no scopes needed). Used by OSV and GitHub Security Advisories. |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | https://www.maxmind.com/en/geolite2/signup |
| `CF_RADAR_TOKEN` | Cloudflare dashboard, API Tokens (Radar read) |
| `ABUSECH_AUTH_KEY` | https://auth.abuse.ch/ |
| `RANSOMWARE_LIVE_API_KEY` | ransomware.live Pro key (paid). The collector is OFF while this is blank. Polls hourly per their fair-use policy. |

All keys are optional. A blank key means that source is skipped, or runs unauthenticated where it
supports that: the ransomware.live, Cloudflare Radar and abuse.ch ThreatFox, URLhaus and
MalwareBazaar collectors are **off** while their key is blank, and DShield and Feodo need no key.

### ransomware.live fair use

- CVEnom polls ransomware.live hourly, which respects their 30-minute cache.
- Anonymous/public viewers see only aggregated per-country victim counts; individual victim
  records (names, groups, post URLs) are shown only to signed-in users and never re-served
  to anonymous viewers.
- Use a single key; do not rotate multiple keys to avoid quotas.
- Raw ransomware.live data must not be exported or published.
- The UI credits the source wherever a ransomware.live story is shown ("Ransomware data:
  ransomware.live", a link to https://www.ransomware.live). Anonymous viewers of a CVE whose story
  count includes hidden sources see "Some sources are visible to signed-in users only."
- Story and per-CVE counts (`recent_story_count`) and lane placement include ransomware.live
  stories for everyone: they are aggregate statistics, not records.

## Lock file

`backend/requirements.lock` pins every runtime dependency with sha256 hashes, and the image
installs it with `pip install --require-hashes`. The build backend (setuptools, wheel) is pinned
the same way in `backend/build-constraints.lock`, compiled from `backend/build-requirements.in`
with the same flags; the app is then installed with `--no-build-isolation`. It targets Linux and CPython 3.14. Regenerate from
`backend/` (requires [uv](https://docs.astral.sh/uv/)) after changing `[project] dependencies`:

```sh
uv pip compile pyproject.toml --no-build --generate-hashes --python-platform linux --python-version 3.14 --no-header -o requirements.lock
uv pip compile pyproject.toml --extra dev --no-build -c requirements.lock --generate-hashes --python-platform linux --python-version 3.14 --no-header -o requirements-dev.lock
```

`requirements-dev.lock` is what CI installs: the runtime pins plus the `dev` extras, all hashed.
`--no-build` keeps resolution to wheel metadata, so no package's build code runs while locking.
Then re-add the three-line comment header at the top of each file (it is checked by the tests),
run the test suite, and rebuild: `docker build -t cvenom-backend backend`.

Dependabot cannot read these files, so `.github/workflows/python-locks.yml` refreshes all three every
Monday with `--upgrade` and opens (or updates) a PR from `deps/python-locks`, with CI dispatched on
it. It needs "Allow GitHub Actions to create and approve pull requests" under Settings > Actions.

CI scans the lock files and both built images with Trivy on every push (see below).

## CI/CD and published images

`.github/workflows/ci.yml` runs on every push and pull request:

- backend `pytest` (Postgres 16 and Valkey 9 service containers), frontend lint, typecheck and Vitest,
  and the full Playwright e2e suite in Chromium and Firefox;
- a Trivy repo scan (dependencies, secrets, Dockerfile misconfigurations);
- both images built and scanned with Trivy. Any fixable HIGH or CRITICAL finding shows as a warning on the run; it does not fail it.
  Findings are also uploaded to the repository's Security tab (Code scanning), except on fork PRs.

Nothing is published unless every one of those passes. Then:

| Trigger | Images (`ghcr.io/dpinse/cvenom-backend`, `…/cvenom-frontend`) | GitHub release |
| --- | --- | --- |
| push to `main` | `:edge`, `:sha-<short>` | none |
| push of tag `vX.Y.Z` | `:X.Y.Z`, `:X.Y`, `:latest` | `vX.Y.Z`, with generated notes |
| push of tag `vX.Y.Z-rc.N` | `:X.Y.Z-rc.N` | `vX.Y.Z-rc.N`, marked prerelease |

To cut a release: `git tag v1.2.3 && git push origin v1.2.3`. Images carry SBOM and provenance
attestations. Every action is pinned to a commit SHA; Trivy is installed from its GitHub release
with a pinned version and SHA-256 (`.github/actions/setup-trivy`). To bump Trivy, change both
`version` and `sha256` there (the hash is in the release's `trivy_<version>_checksums.txt`).

`docker-compose.prod.yml` runs the published images, `ghcr.io/dpinse/cvenom-backend` and
`ghcr.io/dpinse/cvenom-frontend`, at one tag: `CVENOM_VERSION` in `.env` (default `2026.12.2`). To
upgrade, set the new version and run `docker compose -f docker-compose.prod.yml pull`,
then `up -d`. New GHCR packages are private: make them public in the package settings, or
`docker login ghcr.io` on the host first.

**Run a local build.** Build both images under the names compose expects, with a version that
is not a published tag, and set `CVENOM_VERSION` to it:
`docker build -t ghcr.io/dpinse/cvenom-backend:local backend`, the same for `frontend`, then
`CVENOM_VERSION=local`.

## Security notes

- After a user is deactivated or a session revoked, an already-open live WebSocket is closed within
  30 seconds (the next session check). It carries only "data changed" hints and no data.

# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **SOC / security analysts:** daily triage of what is being exploited right now; want dense, scannable data and fast drill-down.
- **IT / patch teams:** need to know what to patch, in which product, and by when (KEV due dates, fixed versions).
- **Executives / CISO:** need a glanceable, presentable read of current risk that holds up in a meeting.
- Anonymous visitors can read the public radar when `PUBLIC_READ` is on; they are not a design priority.

## Product Purpose

CVEnom is a self-hosted vulnerability and threat radar. It pulls CVE, exploitation, threat-activity and security-news feeds into one live dashboard and sends email or webhook alerts when a CVE matching an admin's rules gets exploited. Success: a user learns in seconds what is being exploited, what is likely next, and what to do about it.

## Positioning

One self-hosted radar that joins exploitation signals (CISA and VulnCheck KEV, EPSS, public exploits), news coverage, and live geographic activity for each CVE, instead of separate feeds and vendor portals.

## Operating Context

- Dashboard: summary line, a map/globe of activity by country, and four lanes (Exploited now, Likely next, Loud now, Fresh criticals), with a range control (24h/7d/14d/30d).
- Threats: a filterable list of CVEs, news and ransomware reports; a full page per threat with evidence ladder, timeline, what-to-do, affected versions and context.
- Admin: alert rules, deliveries, users, invites, sessions; sign-in with mandatory TOTP MFA.
- Live updates over a WebSocket; data refreshes while the page is open.

## Capabilities and Constraints

- Web app: React, TypeScript, Vite, MapLibre GL; served by nginx under a strict Content-Security-Policy (no third-party origins; fonts and assets self-hosted).
- Light and dark themes; the default follows the visitor's system setting (confirmed).
- Data is real feed data; ransomware victim records are shown only to signed-in users, with ransomware.live credited wherever they appear.
- Terminology: KEV, EPSS, CVSS, PoC, CVE ids are used as-is.

## Brand Commitments

- Name: CVEnom.
- Keep the radar identity (live map and lanes as the product's centre), rendered with the polish of a modern enterprise SaaS product (Stripe / Linear craft level). Confirmed by the user, 2026-12-10.

## Evidence on Hand

- Real feed data in production; e2e fixtures under `frontend/e2e/fixtures/` for demonstrations.
- No customers, testimonials, logos or benchmarks exist; none may be invented.

## Product Principles

1. Exploitation first: what is being exploited now outranks everything else on screen.
2. Every number leads to its evidence (source, date, link).
3. One screen serves the analyst and the executive: dense where it must be, legible at a glance.
4. Nothing leaves the user's own deployment: no third-party requests from the browser.

## Accessibility & Inclusion

WCAG 2.2 AA; axe runs in the e2e suite and must stay clean. Severity is never conveyed by colour alone.

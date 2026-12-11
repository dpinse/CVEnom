---
version: 1
slug: "frontend-src-pages-dashboard-tsx"
primary_target: "frontend/src/pages/Dashboard.tsx"
related_targets: ["frontend/src/styles/tokens.css"]
---

# Dashboard (radar) surface brief

Scope: the dashboard route `/` and the shared shell/tokens it establishes; Threats and the threat page inherit the world afterwards. Visitor mode: Operate.

Audience and job: SOC analysts triage what is exploited now; patch teams see what to patch by when; executives read the day's risk at a glance. Data is real feed data; nothing is invented.

Constraints: strict CSP (self-hosted fonts and assets only), WCAG 2.2 AA, theme follows the system, severity never by colour alone, ransomware.live credited wherever its records appear.

Risk level rule (confirmed by the user 2026-12-10): computed in the frontend from /api/summary, new KEV normalised to a weekly rate. High: KEV deadlines this week >= 3 or weekly new KEV >= 8. Moderate: new KEV >= 1 and deadlines this week >= 1. Enhanced: new KEV >= 1. Slight: public exploits >= 1 or new critical >= 1. Marginal: otherwise. The banner names the inputs that set the level.

Map: real per-country activity counts binned into the outlook's five tints, legend states count ranges (confirmed).

## Direction contract

THESIS: The radar issued as a daily threat outlook, the way a weather service issues a convective outlook: one categorical risk level, dated, with warnings and watches. It refuses the dark neon SOC wall and the KPI-card console.
OWN-WORLD: White and cool-grey ground, ink #1c2733; a five-step categorical outlook scale (marginal green, slight yellow, enhanced amber, moderate red, high magenta) used only for the outlook level and the map; warning red and watch amber tags; Public Sans for text, a mono for ids and numbers; hairline rules, 6–8px radii, no glow.
STORY: The visitor reads today's level and why, sees where activity is on the map, then the warnings (exploited) and watches (likely next), and opens a CVE to act.
FIRST VIEWPORT: Top bar with logo, nav, range. Full-width outlook banner: level chip, factual headline, the five-step scale with the current step marked, updated-at stamp. Below, map (left, wide) tinted by binned activity with a key; right column keeps Top countries and the country panel (existing function). Lanes follow: Exploited now tagged Warning, Likely next tagged Watch, then Loud now and Fresh criticals.
FORM: candidate 1 of 7 on my ordered list (IMPECCABLE'S PICK, chosen over the roll), seed:1e0ef3bdd556d129. Signature move: the outlook banner and its five-step scale, which recolour the map key.
FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

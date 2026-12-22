---
name: CVEnom
description: A self-hosted vulnerability radar issued as a daily threat outlook.
colors:
  scope: "#79b4e8"
  scope-light: "#1d5c96"
  live: "#ff5a4f"
  live-light: "#b3261e"
  on-live: "#13202d"
  on-live-light: "#ffffff"
  sev-crit: "#fb5f64"
  sev-crit-light: "#b3363d"
  sev-high: "#f49e39"
  sev-high-light: "#703406"
  sev-med: "#f2dd5a"
  sev-med-light: "#89691b"
  sev-low: "#46d193"
  sev-low-light: "#195c2e"
  bg: "#0f1720"
  bg-light: "#f3f5f8"
  panel: "#141e29"
  panel-light: "#ffffff"
  panel-2: "#1a2633"
  panel-2-light: "#eef2f6"
  line: "#263445"
  line-light: "#d9e0e8"
  text: "#e6edf4"
  text-light: "#1c2733"
  muted: "#9aa9b9"
  muted-light: "#4f5f70"
  faint: "#8c9bab"
  faint-light: "#56667a"
  ocean: "#0b1520"
  ocean-light: "#dde7f0"
  land: "#2c3e53"
  land-light: "#f8fafc"
  border-geo: "#3d5166"
  border-geo-light: "#b4c3d1"
typography:
  level-chip:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 700
    lineHeight: 1
  headline:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "24px"
    fontWeight: 700
    lineHeight: 1.15
  page-title:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "26px"
    fontWeight: 700
    lineHeight: 1.2
  title:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 600
  body:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "Public Sans, system-ui, sans-serif"
    fontSize: "11.5px"
    fontWeight: 500
  data:
    fontFamily: "IBM Plex Mono, ui-monospace, Menlo, monospace"
    fontSize: "12.5px"
    fontWeight: 500
    fontFeature: "tnum"
  data-lead:
    fontFamily: "IBM Plex Mono, ui-monospace, Menlo, monospace"
    fontSize: "18px"
    fontWeight: 600
    fontFeature: "tnum"
rounded:
  hair: "2px"
  tag: "3px"
  chip: "4px"
  base: "6px"
  pill: "999px"
spacing:
  gutter: "16px"
  stack: "14px"
  lane-gap: "12px 32px"
components:
  outlook-chip:
    backgroundColor: "{colors.live}"
    textColor: "{colors.on-live}"
    typography: "{typography.level-chip}"
    rounded: "{rounded.base}"
    padding: "11px 16px"
  outlook-scale-step:
    textColor: "{colors.muted}"
    typography: "{typography.label}"
    rounded: "{rounded.tag}"
    padding: "3px 8px"
  lane-tag-warning:
    textColor: "{colors.live}"
    typography: "{typography.label}"
    rounded: "{rounded.tag}"
    padding: "2px 7px"
  lane-tag-watch:
    textColor: "{colors.sev-high}"
    typography: "{typography.label}"
    rounded: "{rounded.tag}"
    padding: "2px 7px"
  panel:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.base}"
  segmented-range:
    textColor: "{colors.muted}"
    typography: "{typography.data}"
    rounded: "{rounded.base}"
    padding: "5px 11px"
  chip:
    textColor: "{colors.muted}"
    rounded: "{rounded.chip}"
    padding: "1px 7px"
  nav-link-active:
    textColor: "{colors.text}"
    padding: "4px 2px"
---

# Design System: CVEnom

## Overview

**Creative North Star: "The Severe-Weather Outlook"**

The radar is issued the way a weather service issues a convective outlook: one categorical risk level for the chosen range, dated and stamped in UTC, with the inputs that set it written out beside it, then warnings and watches below. The level is not a mood; it is computed by a published rule over the summary counts (`frontend/src/lib/outlook.ts`), and the banner names the counts that triggered it. Everything else on screen is a calm, cool-grey working surface that lets one red ramp for the outlook and the severity signals carry the meaning.

Density is analyst-grade: compact 51px lane rows, 12-15px type, hairline rules, and data set in a monospace that reads as instrument output. The same screen has to hold up for an executive at a glance, so the top band is one sentence, one chip and one scale. Theme follows the system: the night edition (slate) is the CSS default, the day edition (white and cool grey, ink #1c2733) applies under `prefers-color-scheme: light` or `[data-theme="light"]`. The outlook ramp is the same five shares of `--live` in both editions, so it is tuned per theme: slate land to bright red at night, near-white land to deep red by day.

This world rejects the dark neon SOC wall and the KPI-card console: no glow, no gradient tiles, no big-number cards.

**Key Characteristics:**
- One outlook level (Marginal, Slight, Enhanced, Moderate, High) sets the depth of red on the banner tint, the scale, and the map key.
- The map is a choropleth in the same five shades of red; its legend states the event-count range of each shade.
- Lanes speak the outlook vocabulary: Exploited now is a Warning, Likely next is a Watch.
- Public Sans for words, IBM Plex Mono for data, both self-hosted.
- Flat panels, hairline borders, 6px corners; depth only on floating tooltips.

## Colors

A cool slate (night) or cool grey (day) ground with ink text, a five-step red outlook ramp mixed from `--live` into `--land`, and a separate theme-tuned severity set for per-CVE signals.

### Primary
- **Outlook Ramp** (`CHORO_STEPS` = 0.16, 0.32, 0.5, 0.7, 0.9 in `frontend/src/components/geoSummary.ts`): the system's signature. Five shades of one red, each a share of `--live` mixed into `--land`, Marginal lightest to High deepest. It has no tokens of its own; it is computed from `--live` and `--land`, so it follows the theme: night runs slate #4e4252 to #ea574f, day runs #edd8d8 to #ba3b34. Used only for the outlook level (banner tint and border, scale swatches) and the map choropleth with its legend.
- **On Live** (`--on-live`, #13202d night, #ffffff day): text on a solid `--live` fill, which in practice means the level chip.

### Secondary
- **Scope Blue** (`--scope`): links, focus rings, the active-nav underline, the Loud now lane tick. The interactive colour.
- **Live Red** (`--live`): exploitation now. New-KEV count when non-zero, the KEV marker in rows, the Exploited now tick and its Warning tag, the solid level chip, and the base of the outlook ramp.

### Tertiary
- **Severity set** (`--sev-crit`, `--sev-high`, `--sev-med`, `--sev-low`): per-CVE CVSS dots, scores and chips. `--sev-high` also colours the Watch tag and the Likely next tick. Each has a darker day-edition value so text clears 4.5:1 on every surface. Neighbouring severities (crit/high, high/med, med/low, the order they stack in the volume chart) also differ by at least 8 OKLab ΔE×100 under simulated protan and deutan vision and 15 for normal vision; in the day edition that means a lightness ladder (Medium a light gold between a dark rust High and a dark green Low) rather than four similar mid-tones.

### Neutral
- **Ground** (`--bg`), **Panel** (`--panel`), **Panel Recess** (`--panel-2`, hover rows and skeletons), **Hairline** (`--line`, all borders and row rules).
- **Ink** (`--text`), **Muted** (`--muted`, secondary text, Top countries bars), **Faint** (`--faint`, always dimmer than muted, still 4.5:1).
- **Geo** (`--ocean`, `--land`, `--border-geo`): the map's sea, unpainted land and country borders. `--land` is the quiet end of the outlook ramp; in the day edition it is near-white so the reds read as paint on paper.

### Named Rules
**The One Red Ramp Rule.** The outlook has one hue: `--live` mixed into `--land` at the `CHORO_STEPS` shares. Its shades appear only on the outlook banner and the map with its legend; they never mark severity, lanes, buttons or charts, and no second hue joins the scale.

**The Swatch Scale Rule.** Every step of the outlook scale always shows its 10px swatch at its own share with muted text; the current step is marked by `--text` colour, weight 700 and a 2px `--text` outline (offset 1px), never by dimming or hiding the other steps' swatches.

**The Same Paint Rule.** The map paints each country with `mixColor(land, live, CHORO_STEPS[b])`, and the legend and scale swatches use exactly the same mix (`color-mix(in srgb, var(--live) var(--p), var(--land))`, `--p` set from `CHORO_STEPS`); the banner's `--lvl` takes the same share over `--line`. Change one, change all.

**The Neutral Bars Rule.** Magnitude bars that are not a risk judgement (Top countries) are `--muted` on a `--line` track, never alarm red.

**The Contrast Floor Rule.** Enforced by `frontend/src/test/tokens.test.ts`: `--on-live` on `--live` at least 4.5:1; text, muted, faint, severity, live and scope at least 4.5:1 on bg, panel and panel-2 in both themes; signal colours at least 3:1 as non-text; faint stays dimmer than muted. A new colour must join these tests.

## Typography

**Display Font:** Public Sans (with system-ui, sans-serif)
**Body Font:** Public Sans (with system-ui, sans-serif)
**Label/Mono Font:** IBM Plex Mono (with ui-monospace, Menlo, monospace)

**Character:** A plain, civic sans (Public Sans was built for government services) paired with a technical mono that reads as instrument output. The pairing says public bulletin, not hacker terminal. Both are self-hosted through @fontsource at weights 400/500/600/700 (sans) and 400/500 (mono); the strict CSP allows no third-party font origin.

### Hierarchy
- **Level chip** (700, 20px, line-height 1, uppercase): the outlook level inside the banner chip only.
- **Headline** (700, 24px, 1.15, balanced wrap): the banner sentence, e.g. "Moderate outlook, last 7 days".
- **Page title** (700, 26px, 1.2; 22px under 640px): the threat page CVE heading.
- **Title** (600, 15px): lane and panel headings.
- **Body** (400, 13-14px, line-height 1.45): row titles, explanations, the banner's "Set by..." line.
- **Label** (500-700, 11-12.5px): scale steps, tags, sub-lines, nav (13px).
- **Data** (Plex Mono 500, 11-12.5px, tabular numerals): CVE ids, scores, counts, country codes, dates and times, range codes.
- **Data lead** (Plex Mono 600, 18px, tabular): the four banner counts.

### Named Rules
**The Mono Is Data Rule.** IBM Plex Mono sets data only: ids, scores, counts, dates and times, codes. Every label, tag name, key and sentence is Public Sans.

**The UTC Stamp Rule.** The outlook stamp carries time and date in UTC ("Updated 02:22 UTC · Fri, 11 Dec 2026"), set in mono.

## Layout

Full-width stacked bands inside a 16px gutter (safe-area aware): top bar, outlook banner, map row, lanes. Bands stack with a 14px gap. The map row puts the map wide on the left and a side column on the right (Active warnings by default, switchable to Top countries; a selected country replaces either); under 820px the column drops below the map. Lanes are a four-column grid with 32px column and 12px row gaps, two columns under 1100px, one under 560px. Each lane shows five 51px rows and scrolls inside itself (contained overscroll, thin scrollbar), so lane heights stay equal and the page does not grow with the data.

The banner is a grid: head row (chip, headline with the "Set by" line, then scale and stamp right-aligned), and a counts row under a tinted hairline. Under 640px the scale and stamp left-align and the steps tighten.

Breakpoints in use: 1100px, 820px, 640px, 560px, 480px.

## Elevation & Depth

Flat. Depth comes from tonal layering (ground, panel, recessed panel-2) and 1px hairlines, never from shadows on resting surfaces. The outlook banner is distinguished by tint, not lift: its background is the level's red (`--lvl`) at 12% over panel and its border the same at 55% over the hairline.

### Shadow Vocabulary
- **Float** (`box-shadow: 0 6px 18px rgb(0 0 0 / 0.35)`): the map hover tooltip only, the one element that floats over content.
- **Active underline** (`box-shadow: inset 0 -2px 0 var(--scope)`): the current nav link. A rule, not elevation.

### Named Rules
**The No Glow Rule.** No glows, neon halos or coloured shadows. The only coloured ring is the 2px `--scope` focus outline.

## Shapes

Gently squared: 6px (`--radius`) on panels, the banner, the level chip, the segmented range control and the tooltip. Small inline marks go tighter: 3px on outlook steps and lane tags, 4px on chips, 2px on swatches, bars and lane ticks. Severity dots are circles; lane ticks are 8px rounded squares, so a lane marker is never mistaken for a severity dot. Borders are 1px hairlines in `--line`, or a tint mixed into `--line` when a border carries meaning.

## Components

### Outlook Banner (signature)
A single bulletin band. The section sets `--p` to the level's `CHORO_STEPS` share, and `--lvl: color-mix(in srgb, var(--live) var(--p, 0%), var(--line))`; background is `--lvl` 12% over panel, border `--lvl` 55% over line, 6px radius, 16px 18px padding.
- **Level chip:** solid `--live` fill, `--on-live` text, uppercase 700 20px, 11px 16px padding.
- **Why line:** muted 14px "Set by ..." naming the inputs from the rule.
- **Scale:** an ordered list of the five levels, 3px gaps, each muted 11.5px text after a 10px swatch (2px radius, `--border-geo` hairline) in its level's land/live mix; current step `aria-current="step"` takes `--text` colour, 700 weight and the 2px `--text` outline.
- **Stamp:** mono 12px muted, UTC time and date.
- **Counts:** four links (mono 600 18px number, muted label with a dotted underline that turns ink on hover); the new-KEV number is `--live` when non-zero. Each count opens the Threats list that shows exactly those CVEs.

### Map Legend
DOM chrome over the map (the map style draws no text). Five swatches in the ramp's land/live mix (14x9px, `--border-geo` hairline), each labelled with its event-count range in mono, then "events · N countries · range" and the DB-IP credit. Empty buckets are omitted.

### Lanes
Open columns, not panel cards: no fill or frame, a 1px `--line` hairline above each lane, 32px between columns. A head (8px tick, 15px 600 title, optional tag, mono count right), a muted sub-line over a hairline, then scrolling rows that bleed 8px past the text column so the hover fill clears the text.
- **Tags:** WARNING on Exploited now (`--live`), WATCH on Likely next (`--sev-high`). Uppercase 700 11px, 3px radius, text in the tag colour, border at 60% and fill at 10% of it. Loud now and Fresh criticals carry no tag.
- **Rows:** 51px, a severity dot, mono id and score (score coloured for crit and high), right-aligned meta that drops tags rather than overlap, and a muted one-line title. Hover is panel-2; focus is a 2px scope outline inset.

### Chips
- **Style:** transparent fill, 1px hairline, muted 11px text, 4px radius.
- **State:** numeric chips use mono and a severity-tinted border and text; KEV and PoC chips use live and sev-high; linked chips are scope-coloured and at least 24px tall.

### Navigation
Top bar: logo mark and wordmark, text nav (13px muted; hover ink; current page ink with a 2px scope underline), then the range control, a live-status dot, theme toggle and sign-in. Up to 640px wide the text nav becomes a fixed bottom tab bar (20px line icon over an 11.5px label, 2px scope rule above the current tab). The range control is a segmented group of mono buttons sharing one 6px-radius hairline frame.

### Side Column (Active Warnings / Top Countries)
A segmented switch (Warnings | Countries, Public Sans) heads the column beside the map; Warnings is the default.
- **Active warnings:** the top 3 Exploited now CVEs tagged WARNING and the top 3 Likely next tagged WATCH (same tag style as the lane headers). Each row: tag, mono CVE id, one-line product and issue (ellipsis), and a mono reason line. Warnings rank by news coverage, then CVSS, with newest KEV listing as the tiebreak (`rankWarnings`); the reason reads e.g. "KEV 3d ago · 13 stories". Watches keep the Likely next order (EPSS). A row opens the CVE drawer.
- **Top countries:** a ranked list: mono country code, name, a 4px `--muted` magnitude bar on a `--line` track, mono count.
- **Country panel:** selecting a country (map or list) replaces the column; its back button names where it returns ("Back to warnings" / "Back to countries").

## Do's and Don'ts

### Do:
- **Do** compute the outlook level with `outlookOf` and show the inputs that set it; never set a level by hand.
- **Do** show all five outlook steps with their swatches, and mark the current step with `--text` colour, the 2px `--text` outline and 700 weight.
- **Do** paint the map, its legend and the outlook scale from `--live` mixed into `--land` at the `CHORO_STEPS` shares, and state each shade's count range in the legend.
- **Do** set ids, scores, counts, dates, times and codes in IBM Plex Mono with tabular numerals; set every label in Public Sans.
- **Do** stamp the outlook in UTC with time and date.
- **Do** pair every colour signal with a text or shape cue (level name on the chip, tag words, score numbers); severity is never colour alone.
- **Do** add any new text colour to `tokens.test.ts` so the 4.5:1 floor stays enforced in both themes.

### Don't:
- **Don't** use the outlook ramp for severity, lanes, buttons or charts, or add a second hue to it; it belongs to the outlook and the map.
- **Don't** dim or hide the swatches of inactive outlook steps to mark the current one.
- **Don't** put WARNING or WATCH tags on any lane other than Exploited now and Likely next.
- **Don't** colour non-judgement magnitude bars (Top countries) in red or severity colours; use `--muted`.
- **Don't** add glows, neon, gradient tiles or KPI-card stacks.
- **Don't** load fonts or assets from a third-party origin.
- **Don't** use opacity to dim text; use `--muted` or `--faint`.

---
name: CVEnom
description: A self-hosted vulnerability radar issued as a daily threat outlook.
colors:
  outlook-marginal: "#c1e6b8"
  outlook-slight: "#f2e47a"
  outlook-enhanced: "#eeb45a"
  outlook-moderate: "#ea7a72"
  outlook-high: "#d98bd9"
  ink-on-scale: "#13202d"
  scope: "#79b4e8"
  scope-light: "#1d5c96"
  live: "#ff5a4f"
  live-light: "#b3261e"
  sev-crit: "#ff6b5e"
  sev-crit-light: "#b3261e"
  sev-high: "#f5a04a"
  sev-high-light: "#9a4700"
  sev-med: "#e2c044"
  sev-med-light: "#735600"
  sev-low: "#4ccf8f"
  sev-low-light: "#0a7146"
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
  lane-gap: "12px"
components:
  outlook-chip:
    backgroundColor: "{colors.outlook-moderate}"
    textColor: "{colors.ink-on-scale}"
    typography: "{typography.level-chip}"
    rounded: "{rounded.base}"
    padding: "11px 16px"
  outlook-scale-step:
    backgroundColor: "{colors.outlook-marginal}"
    textColor: "{colors.ink-on-scale}"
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

The radar is issued the way a weather service issues a convective outlook: one categorical risk level for the chosen range, dated and stamped in UTC, with the inputs that set it written out beside it, then warnings and watches below. The level is not a mood; it is computed by a published rule over the summary counts (`frontend/src/lib/outlook.ts`), and the banner names the counts that triggered it. Everything else on screen is a calm, cool-grey working surface that lets the five outlook tints and the severity signals carry the meaning.

Density is analyst-grade: compact 51px lane rows, 12-15px type, hairline rules, and data set in a monospace that reads as instrument output. The same screen has to hold up for an executive at a glance, so the top band is one sentence, one chip and one scale. Theme follows the system: the night edition (slate) is the CSS default, the day edition (white and cool grey, ink #1c2733) applies under `prefers-color-scheme: light` or `[data-theme="light"]`. The outlook scale is identical in both editions.

This world rejects the dark neon SOC wall and the KPI-card console: no glow, no gradient tiles, no big-number cards.

**Key Characteristics:**
- One categorical outlook level (Marginal, Slight, Enhanced, Moderate, High) drives the banner tint, its chip, the scale, and the map key.
- The map is a choropleth in the same five tints; its legend states the event-count range of each tint.
- Lanes speak the outlook vocabulary: Exploited now is a Warning, Likely next is a Watch.
- Public Sans for words, IBM Plex Mono for data, both self-hosted.
- Flat panels, hairline borders, 6px corners; depth only on floating tooltips.

## Colors

A cool slate (night) or cool grey (day) ground with ink text, a five-step categorical outlook scale that never changes between themes, and a separate theme-tuned severity set for per-CVE signals.

### Primary
- **Outlook Scale** (`--o1`..`--o5`: Marginal Sage, Slight Butter, Enhanced Amber, Moderate Coral, High Orchid): the system's signature. Used only for the outlook level (banner tint, level chip, scale steps) and the map choropleth with its legend. Pastel by design so the same five values work as fills on both slate and white grounds.
- **Ink on Scale** (`--ink-on-scale`): the only text colour allowed on an outlook tint, in both themes.

### Secondary
- **Scope Blue** (`--scope`): links, focus rings, the active-nav underline, the Loud now lane tick. The interactive colour.
- **Live Red** (`--live`): exploitation now. New-KEV count when non-zero, the KEV marker in rows, the Exploited now tick and its Warning tag.

### Tertiary
- **Severity set** (`--sev-crit`, `--sev-high`, `--sev-med`, `--sev-low`): per-CVE CVSS dots, scores and chips. `--sev-high` also colours the Watch tag and the Likely next tick. Each has a darker day-edition value so text clears 4.5:1 on every surface.

### Neutral
- **Ground** (`--bg`), **Panel** (`--panel`), **Panel Recess** (`--panel-2`, hover rows and skeletons), **Hairline** (`--line`, all borders and row rules).
- **Ink** (`--text`), **Muted** (`--muted`, secondary text, Top countries bars), **Faint** (`--faint`, always dimmer than muted, still 4.5:1).
- **Geo** (`--ocean`, `--land`, `--border-geo`): the map's sea, unpainted land and country borders. In the day edition land is near-white so tints read as paint on paper.

### Named Rules
**The Outlook Owns Its Tints Rule.** `--o1`..`--o5` appear only on the outlook banner and the map with its legend. They never mark severity, lanes, buttons or charts.

**The Full Tint Rule.** Every step of the outlook scale always shows its full tint with `--ink-on-scale` text; the current step is marked by a 2px `--text` outline (offset 1px) and weight 700, never by dimming the other steps.

**The Same Paint Rule.** The map paints each country `--oN` mixed into `--land` at CHORO_MIX (0.85), and the legend swatch uses exactly the same mix (`color-mix(in srgb, var(--sw) 85%, var(--land))`). Change one, change both.

**The Neutral Bars Rule.** Magnitude bars that are not a risk judgement (Top countries) are `--muted` on a `--line` track, never alarm red.

**The Contrast Floor Rule.** Enforced by `frontend/src/test/tokens.test.ts`: ink on every outlook tint at least 4.5:1; text, muted, faint, severity, live and scope at least 4.5:1 on bg, panel and panel-2 in both themes; signal colours at least 3:1 as non-text; faint stays dimmer than muted. A new colour must join these tests.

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

Full-width stacked bands inside a 16px gutter (safe-area aware): top bar, outlook banner, map row, lanes. Bands stack with a 14px gap. The map row puts the map wide on the left and a Top countries / country panel column on the right; under 820px the column drops below the map. Lanes are a four-column grid with 12px gaps, two columns under 1100px, one under 560px. Each lane shows five 51px rows and scrolls inside itself (contained overscroll, thin scrollbar), so lane heights stay equal and the page does not grow with the data.

The banner is a grid: head row (chip, headline with the "Set by" line, then scale and stamp right-aligned), and a counts row under a tinted hairline. Under 640px the scale and stamp left-align and the steps tighten.

Breakpoints in use: 1100px, 820px, 640px, 560px, 480px.

## Elevation & Depth

Flat. Depth comes from tonal layering (ground, panel, recessed panel-2) and 1px hairlines, never from shadows on resting surfaces. The outlook banner is distinguished by tint, not lift: its background is the level tint at 12% over panel and its border the tint at 55% over the hairline.

### Shadow Vocabulary
- **Float** (`box-shadow: 0 6px 18px rgb(0 0 0 / 0.35)`): the map hover tooltip only, the one element that floats over content.
- **Active underline** (`box-shadow: inset 0 -2px 0 var(--scope)`): the current nav link. A rule, not elevation.

### Named Rules
**The No Glow Rule.** No glows, neon halos or coloured shadows. The only coloured ring is the 2px `--scope` focus outline.

## Shapes

Gently squared: 6px (`--radius`) on panels, the banner, the level chip, the segmented range control and the tooltip. Small inline marks go tighter: 3px on outlook steps and lane tags, 4px on chips, 2px on swatches, bars and lane ticks. Severity dots are circles; lane ticks are 8px rounded squares, so a lane marker is never mistaken for a severity dot. Borders are 1px hairlines in `--line`, or a tint mixed into `--line` when a border carries meaning.

## Components

### Outlook Banner (signature)
A single bulletin band. The section sets `--lvl` to the current outlook token; background is `--lvl` 12% over panel, border `--lvl` 55% over line, 6px radius, 16px 18px padding.
- **Level chip:** full `--lvl` fill, `--ink-on-scale` text, uppercase 700 20px, 11px 16px padding.
- **Why line:** muted 14px "Set by ..." naming the inputs from the rule.
- **Scale:** an ordered list of the five levels, each a full-tint step with ink text, 3px gaps; current step `aria-current="step"`, 2px `--text` outline and 700 weight.
- **Stamp:** mono 12px muted, UTC time and date.
- **Counts:** four links (mono 600 18px number, muted label with a dotted underline that turns ink on hover); the new-KEV number is `--live` when non-zero. Each count opens the Threats list that shows exactly those CVEs.

### Map Legend
DOM chrome over the map (the map style draws no text). Five swatches in the CHORO_MIX paint, each labelled with its event-count range in mono, then "events · N countries · range" and the DB-IP credit. Empty buckets are omitted.

### Lanes
Panel cards with a head (8px tick, 15px 600 title, optional tag, mono count right), a muted sub-line, then scrolling rows.
- **Tags:** WARNING on Exploited now (`--live`), WATCH on Likely next (`--sev-high`). Uppercase 700 11px, 3px radius, text in the tag colour, border at 60% and fill at 10% of it. Loud now and Fresh criticals carry no tag.
- **Rows:** 51px, a severity dot, mono id and score (score coloured for crit and high), right-aligned meta that drops tags rather than overlap, and a muted one-line title. Hover is panel-2; focus is a 2px scope outline inset.

### Chips
- **Style:** transparent fill, 1px hairline, muted 11px text, 4px radius.
- **State:** numeric chips use mono and a severity-tinted border and text; KEV and PoC chips use live and sev-high; linked chips are scope-coloured and at least 24px tall.

### Navigation
Top bar: logo mark and wordmark, text nav (13px muted; hover ink; current page ink with a 2px scope underline), then the range control, a live-status dot, theme toggle and sign-in. The range control is a segmented group of mono buttons sharing one 6px-radius hairline frame.

### Top Countries
A ranked list beside the map: mono country code, name, a 4px `--muted` magnitude bar on a `--line` track, mono count. Selecting a country opens the country panel in the same column.

## Do's and Don'ts

### Do:
- **Do** compute the outlook level with `outlookOf` and show the inputs that set it; never set a level by hand.
- **Do** show all five outlook steps at full tint with `--ink-on-scale` text, and mark the current step with the 2px `--text` outline and 700 weight.
- **Do** paint the map and its legend from `--o1`..`--o5` mixed into `--land` at CHORO_MIX (0.85), and state each tint's count range in the legend.
- **Do** set ids, scores, counts, dates, times and codes in IBM Plex Mono with tabular numerals; set every label in Public Sans.
- **Do** stamp the outlook in UTC with time and date.
- **Do** pair every colour signal with a text or shape cue (level name on the chip, tag words, score numbers); severity is never colour alone.
- **Do** add any new text colour to `tokens.test.ts` so the 4.5:1 floor stays enforced in both themes.

### Don't:
- **Don't** use the outlook tints for severity, lanes, buttons or charts; they belong to the outlook and the map.
- **Don't** dim or desaturate inactive outlook steps to mark the current one.
- **Don't** put WARNING or WATCH tags on any lane other than Exploited now and Likely next.
- **Don't** colour non-judgement magnitude bars (Top countries) in red or severity colours; use `--muted`.
- **Don't** add glows, neon, gradient tiles or KPI-card stacks.
- **Don't** load fonts or assets from a third-party origin.
- **Don't** use opacity to dim text; use `--muted` or `--faint`.

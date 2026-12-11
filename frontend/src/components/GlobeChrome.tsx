/**
 * Map chrome rendered as DOM (the map style has no glyphs, so no text is drawn in WebGL):
 * choropleth legend, DB-IP attribution and the static fallback panel. Lives in the main bundle (no atlas, no MapLibre) so the fallback still works
 * if the lazy globe chunk itself fails to load.
 */
import type { CSSProperties } from "react";
import { ExternalLink } from "../lib/text";
import { bucketRanges, CHORO_TOKENS, type GeoKind, KIND_TOKEN, rankCountries } from "./geoSummary";

/**
 * Colour swatch for a hotspot kind. The colour comes from KIND_TOKEN, the same mapping the map
 * paint uses, set as a CSS custom property through the CSSOM (CSP-safe, no style attribute).
 */
export function KindSwatch({ kind, title }: { kind: GeoKind; title?: string }) {
  const style = { "--swatch": `var(${KIND_TOKEN[kind]})` } as CSSProperties;
  return <i className="swatch" data-kind={kind} style={style} title={title} aria-hidden="true" />;
}

/** Why the static panel is showing. */
export type FallbackReason = "webgl" | "module" | "render";

const FALLBACK_NOTE: Record<FallbackReason, string> = {
  webgl: "Map unavailable: couldn't start WebGL 2 in this browser, so the most active countries are listed instead.",
  module: "Map unavailable: couldn't load the map module, so the most active countries are listed instead.",
  render: "Map unavailable: the map couldn't render its data, so the most active countries are listed instead.",
};

/** Required by DB-IP Lite's CC-BY 4.0 licence (Plan 2): shown wherever geo data renders. */
export function GeoAttribution() {
  return (
    <ExternalLink href="https://db-ip.com" className="geo-attrib">
      IP geolocation by DB-IP.com
    </ExternalLink>
  );
}

/** The outlook swatches, each labelled with the event counts it covers, plus country count, range and the DB-IP credit. */
export function MapLegend({ countries, max, rangeLabel }: { countries: number; max: number; rangeLabel: string }) {
  const ranges = bucketRanges(max);
  return (
    <div className="map-legend">
      {max > 0 ? (
        <ul className="steps" aria-label="Events per country">
          {ranges.map((r, b) =>
            r ? (
              <li key={CHORO_TOKENS[b]}>
                <i style={{ "--sw": `var(${CHORO_TOKENS[b]})` } as CSSProperties} aria-hidden="true" />
                {r[0] === r[1] ? r[0] : `${r[0]}–${r[1]}`}
              </li>
            ) : null,
          )}
        </ul>
      ) : null}
      <span>
        events · {countries} {countries === 1 ? "country" : "countries"} · {rangeLabel}
      </span>
      <GeoAttribution />
    </div>
  );
}

/** Static list used when WebGL (or the map chunk) is unavailable: the most active countries, ranked by events. */
export function GlobeFallback({
  totals,
  state,
  reason,
  rangeLabel,
}: {
  totals: ReadonlyMap<string, number>;
  state: "ready" | "loading" | "error";
  reason: FallbackReason;
  rangeLabel: string;
}) {
  const ranked = rankCountries(totals, 12);
  return (
    <div className="globe-fallback">
      <p className="gf-note">{FALLBACK_NOTE[reason]}</p>
      {state === "loading" && <p className="gf-note">Loading geolocated activity…</p>}
      {state === "error" && <p className="gf-note">Geolocated activity is unavailable right now.</p>}
      {state === "ready" && ranked.length === 0 && (
        <p className="gf-note">No geolocated threat activity in the last {rangeLabel}.</p>
      )}
      {ranked.length > 0 && (
        <ol className="gf-list" aria-label="Most active countries">
          {ranked.map((r) => (
            <li key={r.iso2}>
              <span className="gf-name">{r.name}</span>
              <span className="gf-mag mono">{r.events}</span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

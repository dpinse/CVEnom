import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, RateLimited } from "../lib/api";
import { useActors, useIndicators } from "../lib/queries";
import { relTime } from "../lib/relTime";
import { useSelection } from "../lib/selection";
import { decodeEntities, ExternalLink, Text } from "../lib/text";
import { useAuth } from "../lib/useAuth";
import type { ActorItem, Indicator, IndicatorListOut, IndicatorType } from "../lib/types";
import { countryName, isIso2 } from "../components/geoSummary";
import {
  cleanQ,
  OutOfRange,
  PAGE_SIZE,
  Pager,
  parsePage,
  SkipToPagination,
  useDebouncedQ,
  usePager,
  useUpdateParams,
} from "./threatsShared";

/** URL params the Indicators and Actors tabs own (cleared on a tab switch with the others). */
export const INTEL_FILTER_KEYS = ["q", "type", "source", "all", "page"] as const;

const MAX_IOC_Q = 2048; // a pasted URL can be long; the API caps q at 2048
const TYPES: { key: IndicatorType; label: string }[] = [
  { key: "ip", label: "IP" },
  { key: "cidr", label: "IP range" },
  { key: "domain", label: "Domain" },
  { key: "url", label: "URL" },
  { key: "md5", label: "MD5" },
  { key: "sha1", label: "SHA-1" },
  { key: "sha256", label: "SHA-256" },
];
const SOURCE_LABEL: Record<string, string> = {
  feodo: "Feodo Tracker",
  threatfox: "ThreatFox",
  urlhaus: "URLhaus",
  malwarebazaar: "MalwareBazaar",
  tor: "Tor exits",
  spamhaus_drop: "DROP list",
};
const KIND_LABEL: Record<IndicatorListOut["query_kind"], string> = {
  ip: "an IP address",
  cidr: "an IP range",
  domain: "a domain",
  url: "a URL",
  hash: "a file hash",
  text: "a malware or threat name",
  none: "",
};

function errorTextOf(error: unknown): string | null {
  if (!error) return null;
  if (error instanceof ApiError && error.status === 422) return "Some filters aren't valid";
  if (error instanceof RateLimited) return `Rate limited. Try again in ${error.retryAfter} s.`;
  return "Couldn't load results. Try again shortly.";
}

/** Pure: Indicators filters from URL params, dropping invalid values. */
export function parseIndicatorFilters(sp: URLSearchParams) {
  const q = sp.get("q")?.trim().slice(0, MAX_IOC_Q).trim() || undefined;
  const t = sp.get("type");
  const type = TYPES.some((x) => x.key === t) ? (t as IndicatorType) : undefined;
  const source = sp.get("source")?.trim().slice(0, 32) || undefined;
  return { q, type, source, page: parsePage(sp.get("page")) };
}

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="chip linked"
      aria-label={copied ? "Copied" : `Copy ${value}`}
      onClick={() => {
        void navigator.clipboard?.writeText(value).then(() => setCopied(true));
      }}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}

function IndicatorRow({ it, now }: { it: Indicator; now: Date }) {
  const value = decodeEntities(it.value);
  const what = [it.malware, it.threat].filter((x): x is string => !!x);
  return (
    <tr className="srow" data-testid="ioc-row">
      <td className="c-ioc">
        <span className="mono ioc-val">
          <Text value={it.value} />
        </span>{" "}
        <CopyButton value={value} />
      </td>
      <td>{TYPES.find((t) => t.key === it.type)?.label ?? it.type}</td>
      <td>
        {it.reference ? (
          <ExternalLink href={decodeEntities(it.reference)} className="dlink">
            {SOURCE_LABEL[it.source] ?? it.source}
          </ExternalLink>
        ) : (
          (SOURCE_LABEL[it.source] ?? it.source)
        )}
      </td>
      <td>
        {what.map((w, i) => (
          <span key={i} className="tag">
            <Text value={w} />
          </span>
        ))}
        {(it.tags ?? []).slice(0, 4).map((t, i) => (
          <span key={`t${i}`} className="tag">
            <Text value={t} />
          </span>
        ))}
      </td>
      <td className="num" title={it.first_seen}>
        {relTime(it.first_seen, now)}
      </td>
      <td className="num" title={it.last_seen}>
        {relTime(it.last_seen, now)}
      </td>
    </tr>
  );
}

function IndicatorsTab() {
  const [sp, setSp] = useSearchParams();
  const filters = useMemo(() => parseIndicatorFilters(sp), [sp]);
  const update = useUpdateParams();
  const q = useDebouncedQ(filters.q ?? "", (v) => update({ q: v }));
  const { countRef, setPage } = usePager(update);
  const { data, error, isFetching, isPlaceholderData } = useIndicators({ ...filters, page_size: PAGE_SIZE });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const now = useMemo(() => new Date(), [data]);
  const total = data?.total ?? 0;
  const items = data?.items ?? [];
  const outOfRange = data !== undefined && items.length === 0 && total > 0 && filters.page > 1;
  const errorText = errorTextOf(error);
  const sources = Object.keys(data?.sources ?? {}).sort();
  const clear = () => {
    q.reset();
    setSp((prev) => {
      const next = new URLSearchParams(prev);
      for (const k of INTEL_FILTER_KEYS) next.delete(k);
      return next;
    });
  };
  return (
    <>
      <form className="tfilters" role="search" onSubmit={(e) => e.preventDefault()}>
        <div className="frow">
          <label className="f-q">
            <span className="sr-only">Search indicators</span>
            <input
              type="search"
              placeholder="IP, range, domain, URL, hash or malware name"
              maxLength={MAX_IOC_Q}
              value={q.qText}
              onChange={(e) => q.onChange(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="f-inline">
            <span className="sr-only">Indicator type</span>
            <select value={filters.type ?? ""} onChange={(e) => update({ type: e.target.value }, true)}>
              <option value="">Any type</option>
              {TYPES.map((t) => (
                <option key={t.key} value={t.key}>
                  {t.label}
                </option>
              ))}
            </select>
          </label>
          <label className="f-inline">
            <span className="sr-only">Indicator source</span>
            <select value={filters.source ?? ""} onChange={(e) => update({ source: e.target.value }, true)}>
              <option value="">Any source</option>
              {[...new Set([...sources, ...(filters.source ? [filters.source] : [])])].map((s) => (
                <option key={s} value={s}>
                  {SOURCE_LABEL[s] ?? s}
                  {data?.sources[s] !== undefined ? ` (${data.sources[s]})` : ""}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="sclear" onClick={clear}>
            Clear filters
          </button>
          <SkipToPagination />
        </div>
      </form>
      {data && data.query_kind !== "none" && (
        <p className="shint" data-testid="ioc-kind">
          Interpreted as {KIND_LABEL[data.query_kind]}
        </p>
      )}
      {errorText && (
        <p className="serror" role="alert">
          {errorText}
        </p>
      )}
      {data &&
        items.length === 0 &&
        !errorText &&
        (outOfRange ? (
          <OutOfRange />
        ) : (
          <p className="sempty">No indicators match. Not listed in any feed CVEnom reads.</p>
        ))}
      {items.length > 0 && (
        <div className="tbl-wrap" aria-busy={isPlaceholderData}>
          <table className="ttable">
            <thead>
              <tr>
                <th scope="col">Indicator</th>
                <th scope="col">Type</th>
                <th scope="col">Source</th>
                <th scope="col">Malware and tags</th>
                <th scope="col">First seen</th>
                <th scope="col">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {items.map((it, i) => (
                <IndicatorRow key={`${it.source}:${it.type}:${it.value}#${i}`} it={it} now={now} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="shint">
        Data: abuse.ch (ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker), Tor Project, and the Spamhaus DROP lists ©
        The Spamhaus Project.
      </p>
      <p className="scount" aria-live="polite" tabIndex={-1} ref={countRef}>
        {data ? `${total} ${total === 1 ? "indicator" : "indicators"}` : isFetching ? "Loading…" : ""}
      </p>
      <Pager page={filters.page} total={total} setPage={setPage} />
    </>
  );
}

/** The Indicators tab: raw indicators are members-only, so guests get a one-line notice and no request. */
export function ThreatsIndicators() {
  const { user, ready } = useAuth();
  if (!ready) return null;
  if (!user)
    return (
      <p className="sempty" data-testid="indicators-signin">
        Sign in to search indicators (IPs, domains, URLs and file hashes).
      </p>
    );
  return <IndicatorsTab />;
}

function ActorRow({ a, now, onOpen }: { a: ActorItem; now: Date; onOpen: (id: string) => void }) {
  const all = (a.aliases ?? []).filter((x) => x !== a.name);
  const aliases = all.slice(0, 4);
  const more = all.length - aliases.length;
  return (
    <li className="hrow" data-testid="actor-row">
      <button type="button" className="hrow-open" onClick={() => onOpen(a.id)}>
        <Text className="hrow-title" value={a.name} />
        <span className="hrow-src">
          {a.country && isIso2(a.country) ? `${countryName(a.country)} · ` : ""}
          {a.story_count} {a.story_count === 1 ? "story" : "stories"} in 90 days
          {a.last_seen ? ` · last ${relTime(a.last_seen, now)}` : ""}
        </span>
      </button>
      {aliases.length > 0 && (
        <span className="chips">
          {aliases.map((x, i) => (
            <span key={`${x}#${i}`} className="chip quiet">
              <Text value={x} />
            </span>
          ))}
          {more > 0 && <span className="chip quiet">+{more}</span>}
        </span>
      )}
    </li>
  );
}

/** The Actors tab: actors named in recent stories by default, or the whole MISP catalog. */
export function ThreatsActors() {
  const [sp, setSp] = useSearchParams();
  const { select } = useSelection();
  const query = cleanQ(sp.get("q"));
  const all = sp.get("all") === "1";
  const page = parsePage(sp.get("page"));
  const update = useUpdateParams();
  const q = useDebouncedQ(query ?? "", (v) => update({ q: v }));
  const { countRef, setPage } = usePager(update);
  const { data, error, isFetching, isPlaceholderData } = useActors({
    q: query,
    active: all ? false : undefined,
    page,
    page_size: PAGE_SIZE,
  });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const now = useMemo(() => new Date(), [data]);
  const total = data?.total ?? 0;
  const items = data?.items ?? [];
  const outOfRange = data !== undefined && items.length === 0 && total > 0 && page > 1;
  const errorText = errorTextOf(error);
  const clear = () => {
    q.reset();
    setSp((prev) => {
      const next = new URLSearchParams(prev);
      for (const k of INTEL_FILTER_KEYS) next.delete(k);
      return next;
    });
  };
  return (
    <>
      <form className="tfilters" role="search" onSubmit={(e) => e.preventDefault()}>
        <div className="frow">
          <label className="f-q">
            <span className="sr-only">Search actors</span>
            <input
              type="search"
              placeholder="Search actors and aliases"
              value={q.qText}
              onChange={(e) => q.onChange(e.target.value)}
              autoComplete="off"
            />
          </label>
          <button
            type="button"
            className="chip-btn"
            aria-pressed={!all}
            onClick={() => update({ all: all ? undefined : "1" }, true)}
          >
            Active in the last 90 days
          </button>
          <button type="button" className="sclear" onClick={clear}>
            Clear filters
          </button>
          <SkipToPagination />
        </div>
      </form>
      {errorText && (
        <p className="serror" role="alert">
          {errorText}
        </p>
      )}
      {data &&
        items.length === 0 &&
        !errorText &&
        (outOfRange ? (
          <OutOfRange />
        ) : (
          <p className="sempty">
            {all
              ? "No actors match"
              : "No actors named in the last 90 days match. Turn off the filter to search them all."}
          </p>
        ))}
      {items.length > 0 && (
        <ul className="hlist" aria-busy={isPlaceholderData}>
          {items.map((a) => (
            <ActorRow key={a.id} a={a} now={now} onOpen={(id) => select({ kind: "actor", id })} />
          ))}
        </ul>
      )}
      <p className="shint">Actor catalog: MISP galaxy (CC0)</p>
      <p className="scount" aria-live="polite" tabIndex={-1} ref={countRef}>
        {data ? `${total} ${total === 1 ? "actor" : "actors"}` : isFetching ? "Loading…" : ""}
      </p>
      <Pager page={page} total={total} setPage={setPage} />
    </>
  );
}

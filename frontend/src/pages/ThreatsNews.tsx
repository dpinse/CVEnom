import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, RateLimited } from "../lib/api";
import { useStorySearch } from "../lib/queries";
import { relTime } from "../lib/relTime";
import { useSelection } from "../lib/selection";
import { Text } from "../lib/text";
import { useAuth } from "../lib/useAuth";
import { MultiPicker } from "../components/Picker";
import { BreachCredit } from "../components/BreachCredit";
import { isRansomwareSource, RansomwareCredit } from "../components/RansomwareCredit";
import type { StoryItem, StoryQuery } from "../lib/types";
import {
  cleanQ,
  MAX_Q,
  OutOfRange,
  PAGE_SIZE,
  Pager,
  parsePage,
  useDebouncedQ,
  usePager,
  useUpdateParams,
  AddedSelect,
  parseAdded,
  SkipToPagination,
  parseSources,
} from "./threatsShared";

export const STORY_FILTER_KEYS = ["q", "source", "added", "page"] as const;

/** Pure: reads the Stories filters from URL params, silently dropping every invalid value. */
export function parseStoryFilters(sp: URLSearchParams): StoryQuery & { page: number } {
  const out: StoryQuery & { page: number } = { page: parsePage(sp.get("page")) };
  const q = cleanQ(sp.get("q"));
  if (q) out.q = q;
  // Exact source names from the picker, comma separated (the API's `sources`).
  const sources = parseSources(sp.get("source"));
  if (sources.length) out.sources = sources.join(",");
  const added = parseAdded(sp.get("added"));
  if (added !== "any") out.added = added;
  return out;
}

function Row({
  story,
  now,
  onOpen,
  onCve,
}: {
  story: StoryItem;
  now: Date;
  onOpen: (url: string) => void;
  onCve: (id: string) => void;
}) {
  const ids = story.cve_ids ?? [];
  return (
    <li className="hrow" data-testid="news-story">
      <button type="button" className="hrow-open" onClick={() => onOpen(story.url)}>
        <Text className="hrow-title" value={story.title} />
        <span className="hrow-src">
          <Text className="hrow-from" value={story.source} /> · {relTime(story.published, now)}
        </span>
      </button>
      {isRansomwareSource(story.source) && <RansomwareCredit className="hrow-credit" />}
      {ids.length > 0 && (
        <span className="chips">
          {ids.map((id) => (
            <button key={id} type="button" className="chip linked" onClick={() => onCve(id)}>
              {id}
            </button>
          ))}
        </span>
      )}
    </li>
  );
}

export type StoryKind = "news" | "ransomware" | "advisory" | "breach";

/**
 * The Ransomware tab: ransomware.live is members-only, so guests get a one-line notice instead of an empty list.
 * No credit on the notice: it shows none of ransomware.live's records (members see the credit with them).
 */
export function ThreatsRansomware() {
  const { user, ready } = useAuth();
  if (!ready) return null;
  if (!user)
    return (
      <p className="sempty" data-testid="ransomware-signin">
        Sign in to see ransomware activity.
      </p>
    );
  return <ThreatsNews kind="ransomware" />;
}

export default function ThreatsNews({ kind = "news" }: { kind?: StoryKind } = {}) {
  const ransom = kind === "ransomware";
  const breach = kind === "breach";
  const noun = { news: "stories", ransomware: "ransomware activity", advisory: "advisories", breach: "breaches" }[kind];
  const [sp, setSp] = useSearchParams();
  const { select } = useSelection();
  const filters = useMemo(() => parseStoryFilters(sp), [sp]);
  const { page } = filters;
  const update = useUpdateParams();
  const q = useDebouncedQ(filters.q ?? "", (v) => update({ q: v }));
  const { countRef, setPage } = usePager(update);

  const { data, error, isFetching, isPlaceholderData } = useStorySearch({
    ...filters,
    ...(ransom || breach ? { sources: undefined } : {}),
    kind,
    page_size: PAGE_SIZE,
  });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const now = useMemo(() => new Date(), [data]);

  const total = data?.total ?? 0;
  const items = data?.items ?? [];
  const outOfRange = data !== undefined && items.length === 0 && total > 0 && page > 1;

  let errorText: string | null = null;
  if (error) {
    if (error instanceof ApiError && error.status === 422) errorText = "Some filters aren't valid";
    else if (error instanceof RateLimited) errorText = `Rate limited. Try again in ${error.retryAfter} s.`;
    else errorText = "Couldn't load results. Try again shortly.";
  }

  const picked = parseSources(sp.get("source"));
  const counts = data?.sources ?? {};
  // A picked source with no stories yet still shows, so it can be unticked.
  const sourceOptions = [...new Set([...Object.keys(counts), ...picked])]
    .sort((a, b) => a.localeCompare(b))
    .map((s) => ({ value: s, label: s, meta: counts[s] !== undefined ? String(counts[s]) : undefined }));

  const clear = () => {
    q.reset();
    setSp((prev) => {
      const next = new URLSearchParams(prev);
      for (const k of STORY_FILTER_KEYS) next.delete(k);
      return next;
    });
  };

  return (
    <>
      <form className="tfilters" role="search" onSubmit={(e) => e.preventDefault()}>
        <div className="frow">
          <label className="f-q">
            <span className="sr-only">{`Search ${noun}`}</span>
            <input
              type="search"
              placeholder={ransom ? "Search victims and groups" : `Search ${noun}`}
              maxLength={MAX_Q}
              value={q.qText}
              onChange={(e) => q.onChange(e.target.value)}
              autoComplete="off"
            />
          </label>
          <AddedSelect
            value={filters.added ?? "any"}
            onChange={(v) => update({ added: v === "any" ? undefined : v }, true)}
          />
          {!ransom && !breach && (
            <MultiPicker
              label="Story source"
              values={picked}
              options={sourceOptions}
              anyLabel="Any source"
              noun="sources"
              onChange={(v) => update({ source: v.join(",") || undefined }, true)}
            />
          )}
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
            {ransom ? "No ransomware activity matches these filters" : `No ${noun} match these filters`}
          </p>
        ))}
      {items.length > 0 && (
        <ul className="hlist" aria-busy={isPlaceholderData}>
          {items.map((s, i) => (
            <Row
              key={`${s.url}#${i}`}
              story={s}
              now={now}
              onOpen={(url) => select({ kind: "story", url })}
              onCve={(id) => select({ kind: "cve", id })}
            />
          ))}
        </ul>
      )}
      {ransom && (
        <p className="shint">
          <RansomwareCredit />
        </p>
      )}
      {breach && (
        <p className="shint">
          <BreachCredit />
        </p>
      )}
      <p className="scount" aria-live="polite" tabIndex={-1} ref={countRef}>
        {data
          ? outOfRange
            ? `${total} ${breach ? "breaches" : "stories"} in total`
            : `${total} ${breach ? (total === 1 ? "breach" : "breaches") : total === 1 ? "story" : "stories"}`
          : isFetching
            ? "Loading…"
            : ""}
      </p>
      <Pager page={page} total={total} setPage={setPage} />
    </>
  );
}

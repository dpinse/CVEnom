import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { commonError } from "../components/formParts";
import { FollowedCves } from "../components/FollowedCves";
import { SoftwareList } from "../components/SoftwareList";
import { ApiError, api } from "../lib/api";
import { qk, useVendorAlerts, useVendors, useWatchlist } from "../lib/queries";
import { Text, decodeEntities } from "../lib/text";
import type { VendorAlerts, VendorOption, WatchItem } from "../lib/types";
import { useDebouncedQ } from "./threatsShared";

const MAX_NAME = 128;
const EXAMPLES = 8;
const COUNTS: { key: "exploited" | "exploits" | "new" | "due"; label: string; filter: Record<string, string> }[] = [
  { key: "exploited", label: "Exploited, 30 days", filter: { status: "exploited", added: "month" } },
  { key: "exploits", label: "Public exploits, 30 days", filter: { poc: "1", added: "month" } },
  { key: "new", label: "New CVEs, 30 days", filter: { added: "month" } },
  { key: "due", label: "Deadlines, 7 days", filter: { due: "7d" } },
];

/** The Threats list behind a count: same vendor, product and window. */
function countHref(w: WatchItem, filter: Record<string, string>): string {
  const sp = new URLSearchParams({ vendor: w.vendor, ...(w.product && { product: w.product }), ...filter });
  return `/threats?${sp}`;
}

const nameOf = (w: Pick<WatchItem, "label" | "product">) =>
  decodeEntities(w.label) + (w.product ? `, ${w.product}` : "");

function followError(e: unknown): string {
  const code = e instanceof ApiError ? e.code : "";
  if (code === "no_match") return "No recorded CVE matches that product. Check the spelling, or leave it empty.";
  if (code === "already_following") return "You already follow that.";
  if (code === "watchlist_full") return "Your watchlist is full. Unfollow something first.";
  return commonError(e);
}

/** Opt-in email, to the account's own address. */
function AlertToggle() {
  const qc = useQueryClient();
  const { data } = useVendorAlerts();
  const save = useMutation({
    mutationFn: (enabled: boolean) => api<VendorAlerts>("/watchlist/alerts", { method: "PUT", body: { enabled } }),
    onSuccess: (d) => qc.setQueryData(qk.vendorAlerts(), d),
  });
  // Still offered while on, so it can be turned off after the server lost its mail settings.
  if (!data || (!data.available && !data.enabled)) return null;
  return (
    <div className="watch-alerts">
      <label className="check">
        <input
          type="checkbox"
          checked={save.isPending ? save.variables : data.enabled}
          disabled={save.isPending}
          onChange={(e) => save.mutate(e.target.checked)}
        />
        Email me as soon as a CVE in one of these, or in software I list below, is known to be exploited
      </label>
      {data.enabled && !data.available && <p className="tsub">This server can&apos;t send email right now.</p>}
      <div className="form-errors" aria-live="assertive">
        {save.isError && commonError(save.error)}
      </div>
    </div>
  );
}

export default function Watchlist() {
  const qc = useQueryClient();
  const [q, setQ] = useState("");
  const [product, setProduct] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const headRef = useRef<HTMLHeadingElement>(null);
  const search = useDebouncedQ(q, setQ);
  const list = useWatchlist();
  const vendors = useVendors(q);

  /** Everything a followed vendor changes: the list itself, the brief and the "My vendors and software" filter. */
  const refresh = (change: (rows: WatchItem[]) => WatchItem[]) => {
    // Shown at once; the reload behind it only confirms.
    qc.setQueryData<WatchItem[]>(qk.watchlist(), (rows) => rows && change(rows));
    for (const root of ["watchlist", "brief", "cves"]) void qc.invalidateQueries({ queryKey: [root] });
  };

  const follow = useMutation({
    mutationFn: (v: VendorOption) =>
      api<WatchItem>("/watchlist", { method: "POST", body: { vendor: v.vendor, product: product.trim() } }),
    onSuccess: (w) => {
      setError("");
      setStatus(`Following ${nameOf(w)}`);
      setProduct("");
      search.onChange(""); // back to the examples, not an emptied search
      refresh((rows) => [...rows, w].sort((a, b) => a.label.localeCompare(b.label)));
    },
    onError: (e) => {
      setStatus("");
      setError(followError(e));
    },
  });
  const unfollow = useMutation({
    mutationFn: async (w: WatchItem) => {
      try {
        await api(`/watchlist/${w.id}`, { method: "DELETE" });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e; // 404: already gone
      }
      return w;
    },
    onSuccess: (w) => {
      setError("");
      setStatus(`Unfollowed ${nameOf(w)}`);
      refresh((rows) => rows.filter((x) => x.id !== w.id));
      headRef.current?.focus(); // the pressed button is gone
    },
    onError: (e) => setError(commonError(e)),
  });

  const followed = new Set(list.data?.map((w) => `${w.vendor}:${w.product}`));
  const wanted = product.trim().toLowerCase();
  const options = (vendors.data ?? []).filter((v) => !followed.has(`${v.vendor}:${wanted}`));
  // Unasked, a few are enough: all of them would push the list off a phone screen.
  // The same while a search loads, when these are still the previous results.
  const few = q === "" || vendors.isPlaceholderData;
  const shown = list.isPending ? [] : few ? options.slice(0, EXAMPLES) : options;
  return (
    <section className="page gutter">
      <h1>Watchlist</h1>
      <p className="tsub">
        Follow the vendors you use. Their changes come first in your <Link to="/brief">daily brief</Link>. Only you can
        see this list.
      </p>
      <form className="watch-add" role="search" onSubmit={(e) => e.preventDefault()}>
        <label>
          Find a vendor
          <input
            type="search"
            value={search.qText}
            onChange={(e) => search.onChange(e.target.value)}
            maxLength={MAX_NAME}
            autoComplete="off"
          />
        </label>
        <label>
          Only this product (optional)
          <input
            type="text"
            value={product}
            onChange={(e) => setProduct(e.target.value)}
            maxLength={MAX_NAME}
            autoComplete="off"
          />
        </label>
      </form>
      <div className="form-errors" aria-live="assertive">
        {error && <p>{error}</p>}
      </div>
      <p className="sr-only" role="status">
        {status}
      </p>
      {vendors.isError && <p className="sempty">Could not load vendors.</p>}
      {q !== "" && vendors.data?.length === 0 && <p className="sempty">No vendor matches “{q}”.</p>}
      <ul className="watch-results" aria-label="Vendors">
        {shown.map((v) => (
          <li key={v.vendor}>
            <button type="button" className="btn" disabled={follow.isPending} onClick={() => follow.mutate(v)}>
              <span>
                Follow <Text value={v.label} />
              </span>
              <span className="n">{v.cves} CVEs</span>
            </button>
          </li>
        ))}
      </ul>
      <h2 ref={headRef} tabIndex={-1}>
        Following
      </h2>
      <AlertToggle />
      {list.isPending && <p role="status">Loading your watchlist…</p>}
      {list.isError && <p className="sempty">Could not load your watchlist.</p>}
      {list.data?.length === 0 && <p className="sempty">You are not following any vendors yet.</p>}
      {!!list.data?.length && (
        <div className="stable-wrap">
          <table className="stable watch">
            <thead>
              <tr>
                <th scope="col">Vendor</th>
                {COUNTS.map((c) => (
                  <th key={c.key} scope="col">
                    {c.label}
                  </th>
                ))}
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((w) => (
                <tr key={w.id}>
                  <th scope="row">
                    <Text value={w.label} />
                    {w.product && <span className="watch-prod"> {w.product}</span>}
                  </th>
                  {COUNTS.map((c) => (
                    <td key={c.key} data-label={c.label}>
                      <Link to={countHref(w, c.filter)} aria-label={`${nameOf(w)}: ${w[c.key]} ${c.label}`}>
                        {w[c.key]}
                      </Link>
                    </td>
                  ))}
                  <td>
                    <button
                      type="button"
                      className="btn"
                      disabled={unfollow.isPending}
                      aria-label={`Unfollow ${nameOf(w)}`}
                      onClick={() => unfollow.mutate(w)}
                    >
                      Unfollow
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <FollowedCves />
      <SoftwareList />
    </section>
  );
}

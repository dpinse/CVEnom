import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, api } from "../lib/api";
import { useSoftware } from "../lib/queries";
import { parseSoftware, type ParsedSoftware } from "../lib/software";
import type { SoftwareItem } from "../lib/types";
import { commonError } from "./formParts";

const BATCH = 200; // the API's limit per request
const MAX_FILE = 20_000_000;

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** The products and versions the user runs, and the CVEs that affect exactly those. */
export function SoftwareList() {
  const qc = useQueryClient();
  const list = useSoftware();
  const [raw, setRaw] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [clearing, setClearing] = useState(false);
  const headRef = useRef<HTMLHeadingElement>(null);

  const refresh = () =>
    Promise.all(["software", "brief", "cves"].map((root) => qc.invalidateQueries({ queryKey: [root] })));

  const add = useMutation({
    mutationFn: async ({ items, ignored }: ParsedSoftware) => {
      let added = 0;
      for (let i = 0; i < items.length; i += BATCH) {
        const body = { items: items.slice(i, i + BATCH) };
        added += (await api<{ added: number }>("/software", { method: "POST", body })).added;
      }
      return { added, known: items.length - added, ignored };
    },
    onSuccess: ({ added, known, ignored }) => {
      setRaw("");
      setError("");
      setStatus(
        [
          `Added ${plural(added, "product")}.`,
          known > 0 && `${known} already listed.`,
          ignored > 0 && `${ignored} skipped: no vendor and product, or a package type CVEnom has no advisories for.`,
        ]
          .filter(Boolean)
          .join(" "),
      );
    },
    onError: (e) => {
      setStatus("");
      setError(
        e instanceof ApiError && e.code === "software_full"
          ? "That is more than the 1,000 products a list can hold."
          : commonError(e),
      );
    },
    // also after a failure: earlier batches of a long file are already in
    onSettled: refresh,
  });
  const submit = (text: string) => {
    const parsed = parseSoftware(text);
    if (parsed.items.length === 0) {
      setStatus("");
      setError("No products found. Use one line per product: vendor, product, version.");
    } else add.mutate(parsed);
  };
  const readFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > MAX_FILE) setError("That file is over 20 MB.");
    else submit(await file.text());
  };

  const remove = useMutation({
    mutationFn: async (path: string) => {
      try {
        await api(path, { method: "DELETE" });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e; // 404: already gone
      }
    },
    onSuccess: async () => {
      setError("");
      setStatus("Removed");
      setClearing(false);
      await refresh();
      headRef.current?.focus(); // the pressed button is gone
    },
    onError: (e) => setError(commonError(e)),
  });

  const name = (s: SoftwareItem) => `${s.label} ${s.version}`.trim();
  return (
    <section className="software">
      <h2 ref={headRef} tabIndex={-1}>
        Software you run
      </h2>
      <p className="tsub">
        List products with their versions to see only the CVEs that affect them. They are included in your daily brief
        and alerts.
      </p>
      <form
        className="watch-add"
        onSubmit={(e) => {
          e.preventDefault();
          submit(raw);
        }}
      >
        <label className="software-lines">
          One per line: vendor, product, version
          <textarea
            rows={3}
            value={raw}
            placeholder="Fortinet, FortiOS, 7.4.4"
            onChange={(e) => setRaw(e.target.value)}
            spellCheck={false}
          />
        </label>
        <div className="software-actions">
          <button type="submit" className="btn" disabled={add.isPending || !raw.trim()}>
            Add products
          </button>
          <label>
            Or a CSV or CycloneDX JSON file
            <input
              type="file"
              accept=".csv,.txt,.json"
              disabled={add.isPending}
              onChange={(e) => {
                void readFile(e.target.files?.[0]);
                e.target.value = ""; // the same file can be chosen again
              }}
            />
          </label>
        </div>
      </form>
      <div className="form-errors" aria-live="assertive">
        {error && <p>{error}</p>}
      </div>
      <p className="tsub" role="status">
        {add.isPending ? "Adding…" : status}
      </p>
      {list.isError && <p className="sempty">Could not load your software.</p>}
      {list.data?.length === 0 && <p className="sempty">No software listed yet.</p>}
      {!!list.data?.length && (
        <>
          <div className="stable-wrap">
            <table className="stable watch">
              <thead>
                <tr>
                  <th scope="col">Product</th>
                  <th scope="col">CVEs affecting it</th>
                  <th scope="col">Exploited</th>
                  <th scope="col">Version not confirmed</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.data.map((s) => (
                  <tr key={s.id}>
                    <th scope="row">
                      {s.label} <span className="watch-prod">{s.version || "any version"}</span>
                      {!s.known && (
                        <span className="software-unknown">No recorded CVE names this. Check the spelling.</span>
                      )}
                    </th>
                    <td data-label="CVEs affecting it">
                      <Link to={`/threats?software=${s.id}`} aria-label={`${name(s)}: ${s.affected} CVEs affecting it`}>
                        {s.affected}
                      </Link>
                    </td>
                    <td data-label="Exploited">
                      <Link
                        to={`/threats?software=${s.id}&status=exploited`}
                        aria-label={`${name(s)}: ${s.exploited} exploited`}
                      >
                        {s.exploited}
                      </Link>
                    </td>
                    <td data-label="Version not confirmed">{s.unconfirmed}</td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        disabled={remove.isPending}
                        aria-label={`Remove ${name(s)}`}
                        onClick={() => remove.mutate(`/software/${s.id}`)}
                      >
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <button
            type="button"
            className="btn software-clear"
            disabled={remove.isPending}
            onClick={() => (clearing ? remove.mutate("/software") : setClearing(true))}
            onBlur={() => setClearing(false)}
          >
            {clearing ? `Press again to remove all ${list.data.length}` : "Remove all"}
          </button>
        </>
      )}
    </section>
  );
}

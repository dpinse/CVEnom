import { ssvcRows } from "../../lib/threatModel";
import type { Ssvc } from "../../lib/types";

export function SsvcAssessment({ ssvc }: { ssvc: Ssvc }) {
  return (
    <section className="blk" aria-labelledby="t-ssvc">
      <h2 id="t-ssvc">CISA assessment</h2>
      <div className="cvss-v" data-testid="ssvc">
        {ssvcRows(ssvc).map(([label, value]) => (
          <div key={label}>
            <span>{label}</span>
            <b className={value === "Active" ? "c-crit" : undefined}>{value}</b>
          </div>
        ))}
      </div>
      <p className="muted small">CISA&apos;s SSVC decision points, from NVD.</p>
    </section>
  );
}

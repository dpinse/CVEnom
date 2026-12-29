import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useNavigate } from "react-router-dom";
import { ApiError, api } from "../lib/api";
import { getAuth } from "../lib/auth";
import { qk } from "../lib/queries";
import { relTime } from "../lib/relTime";
import { deviceName } from "../lib/device";
import { Text, decodeEntities } from "../lib/text";
import type { SessionInfo } from "../lib/types";
import { useNow } from "../lib/useNow";
import { commonError } from "../components/formParts";

export default function Sessions() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const now = useNow();
  const [confirming, setConfirming] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const revokeRefs = useRef(new Map<string, HTMLButtonElement>());
  const list = useQuery({
    queryKey: qk.sessions(),
    queryFn: () => api<SessionInfo[]>("/auth/sessions"),
  });

  // Focus follows the confirm flow: into "Confirm revoke" when it opens, back to the row's Revoke on cancel.
  useEffect(() => {
    if (confirming !== null) confirmRef.current?.focus();
  }, [confirming]);
  const cancelConfirm = (id: string) => {
    flushSync(() => setConfirming(null));
    revokeRefs.current.get(id)?.focus();
  };

  const revoke = useMutation({
    mutationFn: async (s: SessionInfo) => {
      try {
        await api(`/auth/sessions/${encodeURIComponent(s.id)}`, {
          method: "DELETE",
        });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e; // 404: already gone
      }
      return s;
    },
    onSuccess: async (s) => {
      setConfirming(null);
      setError(null);
      if (s.current) {
        await getAuth().logout();
        navigate("/login", { replace: true });
        return;
      }
      await qc.invalidateQueries({ queryKey: qk.sessions() });
    },
    onError: (e) => {
      setConfirming(null);
      setError(commonError(e));
    },
  });

  return (
    <section>
      <h2>Sessions</h2>
      <p className="form-hint">Devices signed in to your account. Revoke any you do not recognize.</p>
      <div className="form-errors" aria-live="assertive">
        {error && <p>{error}</p>}
      </div>
      {list.isPending && <p role="status">Loading sessions…</p>}
      {list.isError && <p className="form-errors">Could not load sessions.</p>}
      {list.data && (
        <ul className="sessions">
          {list.data.map((s) => (
            <li key={s.id}>
              <div>
                <Text value={deviceName(s.user_agent)} className="device" />
                {s.current && <span className="badge">This device</span>}
                <p>
                  {s.ip ? <Text value={s.ip} className="mono" /> : "Unknown IP"} · Last used{" "}
                  {relTime(s.last_used_at, now) || "unknown"} · Signed in {relTime(s.created_at, now) || "unknown"}
                </p>
              </div>
              {confirming === s.id ? (
                <span className="confirm">
                  <span>{s.current ? "Sign out of this device?" : "Revoke this session?"}</span>{" "}
                  <button
                    ref={confirmRef}
                    type="button"
                    className="btn danger"
                    disabled={revoke.isPending}
                    onClick={() => revoke.mutate(s)}
                  >
                    Confirm revoke
                  </button>{" "}
                  <button type="button" className="btn" onClick={() => cancelConfirm(s.id)}>
                    Cancel
                  </button>
                </span>
              ) : (
                <button
                  type="button"
                  className="btn"
                  ref={(el) => {
                    if (el) revokeRefs.current.set(s.id, el);
                    else revokeRefs.current.delete(s.id);
                  }}
                  aria-label={`Revoke session: ${decodeEntities(deviceName(s.user_agent))}, last used ${relTime(s.last_used_at, now) || "unknown"}`}
                  onClick={() => setConfirming(s.id)}
                >
                  Revoke
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

import { useRef, useState, type FormEvent } from "react";
import { flushSync } from "react-dom";
import { useNavigate } from "react-router-dom";
import { ApiError, api } from "../lib/api";
import { getAuth } from "../lib/auth";
import { ErrorSummary, Field, commonError } from "./formParts";

function deleteError(e: unknown): string {
  if (e instanceof ApiError && e.code === "invalid_credentials") return "Password is incorrect";
  if (e instanceof ApiError && e.code === "last_admin")
    return "You are the only active admin. Make someone else an admin first.";
  return commonError(e);
}

/** Two steps: the button only opens the form, and the form needs the current password. */
export function DeleteAccount() {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [tick, setTick] = useState(0);
  const busy = useRef(false);
  const openRef = useRef<HTMLButtonElement>(null);
  const formRef = useRef<HTMLFormElement>(null);

  const start = () => {
    flushSync(() => setOpen(true));
    formRef.current?.querySelector("input")?.focus();
  };
  const cancel = () => {
    flushSync(() => {
      setOpen(false);
      setPassword("");
      setErrors([]);
    });
    openRef.current?.focus();
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy.current) return;
    busy.current = true;
    setPending(true);
    setErrors([]);
    try {
      await api("/auth/account/delete", { method: "POST", body: { password } });
      await getAuth().logout(); // the session is gone already: clears this tab and tells the others
      navigate("/login", { replace: true, state: { notice: "account-deleted" } });
    } catch (err) {
      setErrors([deleteError(err)]);
      setPassword("");
      setTick((t) => t + 1);
    } finally {
      busy.current = false;
      setPending(false);
    }
  };

  return (
    <section className="danger-box" aria-labelledby="delete-account">
      <h2 id="delete-account">Delete account</h2>
      <p>
        <strong>Warning: this cannot be undone.</strong> Your account, watchlist, software list, followed CVEs and
        sessions are deleted right away, on every device. To come back you would need a new invitation.
      </p>
      <p>Alert rules belong to the site and stay. If one sends to your address, ask an admin to remove it.</p>
      {open ? (
        <form ref={formRef} className="authform" onSubmit={(e) => void onSubmit(e)}>
          <ErrorSummary errors={errors} tick={tick} />
          <Field
            label="Enter your password to confirm"
            type="password"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            maxLength={1024}
          />
          <div className="confirm">
            <button type="submit" className="btn danger" disabled={pending}>
              {pending ? "Deleting…" : "Permanently delete my account"}
            </button>
            <button type="button" className="btn" disabled={pending} onClick={cancel}>
              Cancel
            </button>
          </div>
        </form>
      ) : (
        <button ref={openRef} type="button" className="btn danger" onClick={start}>
          Delete account
        </button>
      )}
    </section>
  );
}

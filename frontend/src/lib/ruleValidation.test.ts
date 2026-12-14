import { describe, expect, it } from "vitest";
import { newDraft, recipientProblem, toRecipientIn } from "./ruleValidation";

describe("hook recipients", () => {
  it("sends an ntfy token only when given and checks its length", () => {
    const d = { ...newDraft("ntfy"), url: " https://ntfy.sh/t " };
    expect(toRecipientIn(d)).toEqual({ channel: "ntfy", url: "https://ntfy.sh/t" });
    expect(recipientProblem({ ...d, secret: "short" })).toMatch(/ntfy access token/);
    expect(toRecipientIn({ ...d, secret: "tk_" + "a".repeat(29) })).toMatchObject({ secret: "tk_" + "a".repeat(29) });
  });

  it("never sends a secret for Teams, even one left over from another channel", () => {
    const d = { ...newDraft("teams"), url: "https://x.logic.azure.com/workflows/1", secret: "left" };
    expect(recipientProblem(d)).toBeNull();
    expect(toRecipientIn(d)).toEqual({ channel: "teams", url: "https://x.logic.azure.com/workflows/1" });
  });

  it("still requires https", () => {
    expect(recipientProblem({ ...newDraft("ntfy"), url: "http://ntfy.local/t" })).toMatch(/https/);
  });
});

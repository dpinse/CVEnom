import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { afterEach, expect, test } from "vitest";
import { authStore } from "../lib/api";
import { at, fill, renderRoute } from "../test/authpages";
import { member, server, setupMsw, signIn } from "../test/shell";
import { DeleteAccount } from "./DeleteAccount";

setupMsw();
afterEach(cleanup);

const bodies: unknown[] = [];
function open(status = 204, error = "") {
  bodies.length = 0;
  server.use(
    http.post("http://localhost/api/auth/account/delete", async ({ request }) => {
      bodies.push(await request.json());
      return status === 204 ? new HttpResponse(null, { status }) : HttpResponse.json({ error }, { status });
    }),
    http.post("http://localhost/api/auth/logout", () => HttpResponse.json({ error: "invalid_token" }, { status: 401 })),
    http.post("http://localhost/api/auth/refresh", () =>
      HttpResponse.json({ error: "invalid_token" }, { status: 401 }),
    ),
  );
  signIn(member);
  renderRoute("/account/settings", <DeleteAccount />, "/account/settings");
  fireEvent.click(screen.getByRole("button", { name: "Delete account" }));
}
const confirm = () => {
  fill(/password to confirm/, "hunter2 hunter2");
  fireEvent.click(screen.getByRole("button", { name: "Permanently delete my account" }));
};

test("the first click deletes nothing; Cancel closes the form and returns focus", () => {
  open();
  expect(screen.getByLabelText(/password to confirm/)).toHaveFocus();
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByRole("button", { name: "Delete account" })).toHaveFocus();
  expect(bodies).toEqual([]);
});

test("the password deletes the account, signs out and lands on login with a notice", async () => {
  open();
  confirm();
  await waitFor(() => expect(at()).toBe("/login"));
  expect(bodies).toEqual([{ password: "hunter2 hunter2" }]);
  expect(screen.getByTestId("state")).toHaveTextContent("account-deleted");
  expect(authStore.getUser()).toBeNull();
});

test.each([
  [403, "invalid_credentials", "Password is incorrect"],
  [409, "last_admin", /only active admin/],
])("%s %s keeps the user signed in and says why", async (status, error, text) => {
  open(status, error);
  confirm();
  expect(await screen.findByText(text)).toBeInTheDocument();
  expect(authStore.getUser()).toEqual(member);
});

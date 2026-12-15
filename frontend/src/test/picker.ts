import { fireEvent, screen } from "@testing-library/react";

/** The trigger of a Base UI picker, by its accessible name. */
export const picker = (name: string) => screen.getByRole("combobox", { name });

/** Opens a picker and chooses an option with the keyboard (jsdom has no real pointer sequence). */
export async function pick(name: string, option: string | RegExp) {
  fireEvent.click(picker(name));
  const o = await screen.findByRole("option", { name: option });
  o.focus();
  fireEvent.keyDown(o, { key: "Enter" });
}

/** Opens a picker and returns its option labels, then closes it. */
export async function pickerOptions(name: string): Promise<string[]> {
  fireEvent.click(picker(name));
  const opts = (await screen.findAllByRole("option")).map((o) => o.textContent ?? "");
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
  return opts;
}

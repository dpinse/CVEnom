import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { expect, test } from "vitest";
import { pick } from "../test/picker";
import { MultiPicker, SelectField } from "./Picker";

const OPTS = [
  { value: "a", label: "Alpha", meta: "3" },
  { value: "b", label: "Beta" },
  { value: "c", label: "Gamma" },
];

test("SelectField shows the chosen label and reports a new pick", async () => {
  const picks: string[] = [];
  render(<SelectField label="Sort" value="a" options={OPTS} onChange={(v) => picks.push(v)} />);
  const trigger = screen.getByRole("combobox", { name: "Sort" });
  expect(trigger).toHaveTextContent("Alpha");
  await pick("Sort", "Beta");
  expect(picks).toEqual(["b"]);
});

test("MultiPicker ticks several, summarises them, and an empty pick reads as any", async () => {
  function Host() {
    const [v, setV] = useState<string[]>([]);
    return (
      <MultiPicker label="Source" values={v} options={OPTS} onChange={setV} anyLabel="Any source" noun="sources" />
    );
  }
  render(<Host />);
  const trigger = screen.getByRole("combobox", { name: "Source" });
  expect(trigger).toHaveTextContent("Any source");
  const tick = (name: RegExp) => {
    const o = screen.getByRole("option", { name });
    o.focus();
    fireEvent.keyDown(o, { key: "Enter" });
  };
  await pick("Source", /Alpha/);
  await waitFor(() => expect(trigger).toHaveTextContent("Alpha"));
  // multi-select stays open, so the next tick needs no reopen
  tick(/Gamma/);
  await waitFor(() => expect(trigger).toHaveTextContent("2 sources"));
  expect(screen.getByRole("option", { name: /Alpha/ })).toHaveAttribute("aria-selected", "true");
  expect(screen.getByRole("option", { name: /Alpha/ })).toHaveTextContent("3");
  tick(/Alpha/);
  tick(/Gamma/);
  await waitFor(() => expect(trigger).toHaveTextContent("Any source"));
});

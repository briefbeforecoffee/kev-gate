import { test } from "node:test";
import assert from "node:assert/strict";
import { addedWithin, clampDays } from "../core.mjs";

test("the window includes its first day and nothing older", () => {
  const now = new Date("2026-12-24T12:00:00Z");
  const items = ["2026-12-18", "2026-12-17", "2026-12-16"].map((added) => ({ added }));
  assert.deepEqual(addedWithin(items, 7, now), items.slice(0, 2));
});

test("days are kept between 1 and 30, with a fallback when not a number", () => {
  for (const [days, expected] of [[1, 1], [30, 30], [31, 30], [-5, 1], [undefined, 7], ["abc", 7], [0, 7]])
    assert.equal(clampDays(days, 7), expected, `days: ${days}`);
});

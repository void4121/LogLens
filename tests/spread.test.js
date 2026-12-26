"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { countedSigns, spreadRows, timeAxis, timeTicks } = require("../static/spread.js");

const HOUR = 36e5, MINUTE = 6e4;
const sign = (id, level, value) => ({ id, title: id, level, kind: "user", value, count: 2, events: 2 });
const mark = (account, first, more = {}) => ({ account, first, last: first, count: 1, ip: "", signs: [], indicators: [], passive: false, few: false, ...more });
const answer = (marks, signs = []) => ({ marks, signs });
const ioc = [{ kind: "ip", value: "203.0.113.9" }];

test("dismissed and low findings don't count, unless kept or grown since", () => {
  const signs = [sign("bad", "high", "a"), sign("weak", "low", "a")];
  assert.deepEqual(countedSigns(signs, []), [true, false]);
  assert.deepEqual(countedSigns(signs, [{ id: "bad|user:a", state: "dismissed", events: 2 }, { id: "weak|user:a", state: "kept", events: 2 }]), [false, true]);
  assert.deepEqual(countedSigns(signs, [{ id: "bad|*", state: "dismissed", events: 1 }]), [true, false]);
});

test("accounts are in the order they were reached, with what connects them", () => {
  const { rows } = spreadRows(answer([
    mark("b", 30, { indicators: [0] }), mark("a", 10, { indicators: [0] }), mark("c", 20, { signs: [0], ip: "198.51.100.7", few: true }),
  ], [sign("bad", "high", "c")]), [], ioc);
  assert.deepEqual(rows.map(row => [row.account, row.via?.account, row.via?.value]), [["a", undefined, undefined], ["c", undefined, undefined], ["b", "a", "203.0.113.9"]]);
});

test("a failed sign-in or an office address connects nobody", () => {
  const signs = [sign("bad", "high", "a")], office = { signs: [0], ip: "198.51.100.10" };
  const { rows } = spreadRows(answer([
    mark("a", 1, { indicators: [0] }), mark("tried", 2, { indicators: [0], passive: true }), mark("x", 3, office), mark("y", 4, office),
  ], signs), [], ioc);
  assert.deepEqual(rows.map(row => [row.account, row.reached, row.via]), [["a", true, null], ["x", true, null], ["y", true, null], ["tried", false, null]]);
});

test("accounts that were only tried give way when there are too many", () => {
  const tried = Array.from({ length: 80 }, (_, i) => mark("t" + i, i, { indicators: [0], passive: true }));
  const { rows, hidden } = spreadRows(answer([...tried, mark("used", 500, { indicators: [0] })]), [], ioc);
  assert.equal(rows[0].account, "used");
  assert.equal(hidden, 81 - rows.length);
});

test("the axis cuts out long quiet stretches and keeps the order", () => {
  const times = [0, 5 * MINUTE, 20 * MINUTE, 72 * HOUR, 72 * HOUR + 10 * MINUTE], marks = times.map(time => mark("a", time));
  const axis = timeAxis(marks, 900), places = times.map(axis.at);
  assert.equal(axis.parts.length, 2);
  assert.equal(axis.breaks[0].text, "3 days");
  assert.deepEqual(places, [...places].sort((a, b) => a - b));
  assert.ok(places[2] - places[0] > 200 && places.at(-1) <= 900);
  assert.equal(timeAxis([mark("a", 5)], 900).parts.length, 1);
});

test("ticks are round times of the shown clock", () => {
  const part = { first: 7 * MINUTE, last: 125 * MINUTE, width: 300 };
  assert.deepEqual(timeTicks(part), [30, 60, 90, 120].map(minutes => minutes * MINUTE));
  assert.deepEqual(timeTicks({ first: 5, last: 5, width: 50 }), [5]);
});

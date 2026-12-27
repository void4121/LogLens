"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { countedSigns, spreadRows, spreadStory, stepOf, wayIn, placeBoxes } = require("../static/spread.js");

const MINUTE = 6e4;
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

test("the story says what an account shares with an earlier one", () => {
  const signs = [sign("bad", "high", "x")];
  const { rows } = spreadRows(answer([
    mark("nora@example.org", 0, { indicators: [0] }), mark("felix@example.org", 13 * MINUTE, { indicators: [0] }),
    mark("theo@example.org", 20 * MINUTE, { signs: [0] }), mark("mei@example.org", 0, { indicators: [0], passive: true }),
  ], signs), [], ioc);
  const story = spreadStory(rows, ioc), names = list => list.map(({ row }) => row.account.split("@")[0]);
  assert.deepEqual([names(story.chain), names(story.apart), names(story.tried)], [["nora", "felix"], ["theo"], ["mei"]]);
  assert.equal(story.chain[1].how, "13 min after nora, with the same address: 203.0.113.9");
});

test("when nothing links the accounts, they are all in the main list", () => {
  const { rows } = spreadRows(answer([mark("a", 1, { signs: [0] }), mark("b", 2, { signs: [0] })], [sign("bad", "high", "a")]), [], ioc);
  const story = spreadStory(rows, ioc);
  assert.deepEqual([story.chain.length, story.apart.length, story.chain[1].how], [2, 0, "Shares no address or IOC with the accounts above"]);
});

test("steps are in plain words, or in the words of the finding", () => {
  const step = (event, signs = []) => stepOf({ event, signs, found: [] }).title;
  assert.equal(step("MailItemsAccessed"), "Mail was read");
  assert.equal(step("Sign-in error 50126: Invalid username or password"), "Failed sign-in");
  assert.equal(step("VPN login failed"), "Failed sign-in");
  assert.equal(step("New-InboxRule", [sign("weak", "low", "a"), sign("An inbox rule hides mail", "high", "a")]), "An inbox rule hides mail");
  assert.equal(step("Something else"), "Something else");
});

test("a step doesn't repeat its address, its title or the site of its link", () => {
  const step = stepOf({ event: "New-InboxRule", ip: "203.0.113.9", signs: [sign("Rule made", "high", "a")], found: ["203.0.113.9", "login.example.net", "https://login.example.net/a", "a".repeat(64)] });
  assert.equal(step.from, "from 203.0.113.9 (IOC)");
  assert.deepEqual(step.tags.map(tag => tag.text), ["Finding", "IOC: https://login.example.net/a", "IOC: aaaaaaaaaaaa…"]);
});

test("only a start from outside is a way in", () => {
  assert.equal(wayIn({ start: { kind: "message", text: "t", event: {} }, gaps: ["g"] }).known, true);
  for (const kind of ["signin", "program", "later", "unknown"]) assert.equal(wayIn({ start: { kind, text: "t", event: {} } }).known, false);
  assert.deepEqual([wayIn(null).known, wayIn(null).event, wayIn({ start: null }).gaps], [false, null, []]);
});

test("an account is right of the one it is linked to, and links never go in a circle", () => {
  const iocs = [{ kind: "ip", value: "203.0.113.9" }, { kind: "ip", value: "203.0.113.8" }];
  const { rows } = spreadRows(answer([
    mark("a", 1, { signs: [0] }), mark("b", 2, { indicators: [0] }), mark("a", 3, { indicators: [0, 1] }), mark("b", 4, { indicators: [1] }), mark("c", 5, { indicators: [0] }), mark("d", 6, { signs: [0] }),
  ], [sign("bad", "high", "a")]), [], iocs);
  assert.deepEqual(rows.map(row => [row.account, row.via?.account]), [["a", undefined], ["b", "a"], ["c", "b"], ["d", undefined]]);
  const { boxes, lines, columns } = placeBoxes(rows.map(row => ({ row })));
  assert.deepEqual(boxes.map(box => [box.column, box.line]), [[1, 0], [2, 0], [3, 0], [1, 1]]);
  assert.deepEqual([lines, columns], [2, 4]);
});

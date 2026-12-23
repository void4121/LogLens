// Run with: node --test tests/duplicates.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { timelineDuplicates, mergeTimeline, iocDuplicates, mergeIoc, lineDuplicates, fullerLine, removeLine, LINE_BREAK, LIST_BREAK } = require("../static/duplicates.js");
const { mergeLookups, mergeVersions } = require("../static/merge.js");

const minute = 60000, start = Date.parse("2026-11-05T09:00:00Z");
let nextId = 0;
const entry = (title, at = 0, more = {}) => ({ id: `t${nextId++}`, ts: at === null ? null : start + at * minute, title, ip: "", detail: "", note: "", source: "manual", ev: null, ...more });
const ioc = (kind, value, note = "") => ({ kind, value, note, source_entities: [] });
const why = pairs => pairs.map(pair => pair.why);
const lines = (field, ...texts) => why(lineDuplicates(field, texts));

test("indicators match through capitals, spaces and hxxp or [.]", () => {
  assert.deepEqual(why(iocDuplicates([ioc("domain", "evil[.]example.com"), ioc("domain", " Evil.example.com")])), ["same"]);
  assert.deepEqual(why(iocDuplicates([ioc("url", "hxxps://login[.]example.net/a"), ioc("url", "https://login.example.net/a/")])), ["link"]);
  assert.deepEqual(why(iocDuplicates([ioc("other", "host-1"), ioc("user", "HOST-1")])), ["kinds"]);
  assert.deepEqual(why(iocDuplicates([ioc("user", "maria.lopez"), ioc("user", "Maria.Lopez@example.org")])), ["account"]);
});

test("different indicators are left alone", () => {
  assert.deepEqual(iocDuplicates([ioc("ip", "203.0.113.7"), ioc("ip", "203.0.113.77"), ioc("domain", "example.net"), ioc("url", "https://example.net/"),
    ioc("user", "alex@example.org"), ioc("user", "alex@example.com"), ioc("url", ""), ioc("url", " ")]), []);
});

test("merging indicators keeps the usable value, both notes, sources and lookups", () => {
  const a = { ...ioc("other", "evil[.]example.com", "From the email"), source_entities: ["e1"], lookups: [{ provider: "One", kind: "domain", indicator: "evil.example.com", at: 1 }] };
  const b = { ...ioc("domain", "evil.example.com", "Blocked at the proxy"), id: "ioc:domain|x", source_entities: ["e2"], lookups: [{ provider: "Two", kind: "domain", indicator: "evil.example.com", at: 2 }] };
  const merged = mergeIoc(a, b, mergeLookups);
  assert.equal(merged.value, "evil.example.com");
  assert.equal(merged.kind, "domain");
  assert.equal(merged.id, "ioc:domain|x");
  assert.equal(merged.note, "Blocked at the proxy\nFrom the email");
  assert.deepEqual(merged.source_entities.sort(), ["e1", "e2"]);
  assert.equal(merged.lookups.length, 2);
});

test("timeline entries match when time, people and wording are close", () => {
  assert.deepEqual(why(timelineDuplicates([entry("User clicked the link in the email"), entry("The user opened link in email.", 2)])), ["near"]);
  assert.deepEqual(why(timelineDuplicates([entry("Suspicious sign-in detected"), entry("suspicious signin  detected")])), ["near"]);
  assert.deepEqual(why(timelineDuplicates([entry("Password reset"), entry("password  reset")])), ["same"]);
  assert.deepEqual(why(timelineDuplicates([entry("Password reset", null), entry("Password reset", 3)])), ["same"]);
  assert.deepEqual(why(timelineDuplicates([entry("Note: Sessions revoked"), entry("Sessions revoked", 1)])), ["near"]);
});

test("timeline entries about another time, person, address or outcome do not match", () => {
  const none = (a, b) => assert.deepEqual(timelineDuplicates([a, b]), []);
  none(entry("Password reset"), entry("Password reset", 6));
  none(entry("Suspicious sign-in", 0, { ip: "203.0.113.7" }), entry("Suspicious sign-in", 0, { ip: "203.0.113.8" }));
  none(entry("Suspicious sign-in", 0, { detail: "alex@example.org" }), entry("Suspicious sign-in", 0, { detail: "sam@example.org" }));
  none(entry("Alex opened the shared document"), entry("Sam opened the shared document"));
  none(entry("Sender was blocked at the gateway"), entry("Sender was not blocked at the gateway"));
  none(entry("Account locked by the help desk"), entry("Account unlocked by the help desk"));
  none(entry(""), entry(""));
});

test("repeated log events match only when they are the same record", () => {
  const log = (ev, at, more) => entry("UserLoggedIn - alex@example.org", at, { ev, ...more });
  assert.deepEqual(timelineDuplicates([log(1, 0), log(2, 0.1), log(3, 0.2)]), []);
  assert.deepEqual(why(timelineDuplicates([log(1, 0), log(2, 0)])), ["same"]);
  assert.deepEqual(why(timelineDuplicates([log(1, 0), log(1, 60, { repo: "default" })])), ["event"]);
  assert.deepEqual(timelineDuplicates([log(1, 0, { repo: "a" }), log(1, 60, { repo: "b" })]), []);
});

test("merging timeline entries keeps the log link and loses no text", () => {
  const manual = entry("Attacker signed in", 0, { note: "First access", detail: "Seen by the help desk" });
  const pinned = entry("UserLoggedIn", 1, { ev: 7, repo: "r1", ip: "203.0.113.7", source: "Sign-in / a.csv" });
  const merged = mergeTimeline(manual, pinned);
  assert.equal(merged.id, pinned.id);
  assert.equal(merged.ev, 7);
  assert.equal(merged.ts, pinned.ts);
  assert.equal(merged.ip, "203.0.113.7");
  assert.equal(merged.detail, "Attacker signed in\nSeen by the help desk");
  assert.equal(merged.note, "First access");
  const same = mergeTimeline(entry("Reset", 0, { detail: "By phone" }), entry("reset", 0, { detail: "by phone" }));
  assert.equal(same.detail, "By phone");
});

test("lines of a list or text box", () => {
  assert.deepEqual(lines("comp_user", "maria.lopez@example.org", "Maria Lopez", "alex@example.org"), ["account"]);
  assert.deepEqual(lines("comp_user", "Maria Lopez <maria.lopez@example.org>", "maria.lopez@example.org"), ["account"]);
  assert.deepEqual(lines("findings", "The user opened the link and entered a password.", "- User opened the link and entered their password"), ["near"]);
  assert.deepEqual(lines("findings", "Signed in from 203.0.113.9 at 09:25", "Signed in from 203.0.113.10 at 09:25"), []);
  assert.deepEqual(lines("findings", "", "", "One finding"), []);
  assert.equal(fullerLine("evil[.]example.com", "evil.example.com"), "b");
  assert.equal(fullerLine("Sessions revoked", "Sessions revoked by IT"), "b");
  assert.equal(fullerLine("same", "same"), "a");
});

test("removing a line leaves the rest as typed", () => {
  assert.equal(removeLine("a\r\nb\n\nc", 1, LINE_BREAK), "a\n\nc");
  assert.equal(removeLine("a, b; c", 0, LIST_BREAK), "b; c");
  assert.equal(removeLine("a, b; c", 2, LIST_BREAK), "a, b");
  assert.equal(removeLine("a", 0, LINE_BREAK), "");
});

test("a pair that was kept is not asked about again", () => {
  const list = [entry("Password reset"), entry("Password reset"), entry("Password reset")];
  const first = timelineDuplicates(list);
  assert.deepEqual(first.map(({ a, b }) => [a, b]), [[0, 1], [0, 2]]);
  assert.deepEqual(timelineDuplicates(list, [first[0].key]).map(({ a, b }) => [a, b]), [[0, 2]]);
  assert.deepEqual(timelineDuplicates(list, first.map(pair => pair.key)), []);
  const [same] = lineDuplicates("findings", ["Twice", "Twice"]);
  assert.deepEqual(lineDuplicates("findings", ["Twice", "Twice"], [same.key]), []);
  assert.equal(lineDuplicates("summary", ["Twice", "Twice"], [same.key]).length, 1);
});

test("pairs kept by two people combine", () => {
  const { value, conflicts } = mergeVersions({}, { kept_duplicates: ["a|b"] }, { kept_duplicates: ["c|d"] });
  assert.deepEqual(value.kept_duplicates.sort(), ["a|b", "c|d"]);
  assert.equal(conflicts.length, 0);
});

test("a failed or attempted action is not a duplicate of the action", () => {
  const done = "Password reset for Maria Lopez";
  for (const other of [`${done} failed`, `${done} attempted`, `${done} denied`]) assert.deepEqual(lineDuplicates("findings", [done, other], []), [], other);
  assert.equal(lineDuplicates("findings", [done, "Password reset for Maria Lopes"], []).length, 1);
});

test("many kept pairs and long texts stay fast", () => {
  const events = Array.from({ length: 801 }, (_, i) => ({ id: `e${i}`, ts: 1e12, title: "User opened the shared link today" }));
  const kept = events.slice(1).map(({ id }) => ["tl:e0", `tl:${id}`].sort().join("|"));
  const letters = (i, seed) => String.fromCharCode(97 + i % 26, 97 + (i * 7 + seed) % 26, 97 + (i * seed) % 26);
  const lines = Array.from({ length: 55 }, (_, seed) => Array.from({ length: 700 }, (_, i) => "word" + letters(i, seed)).join(" "));
  const start = performance.now();
  assert.deepEqual(timelineDuplicates(events, kept), []);
  lineDuplicates("findings", lines, []);
  assert.ok(performance.now() - start < 5000);
});

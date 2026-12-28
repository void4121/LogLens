// Run with: node --test tests/ai-import.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { hasContent, importPrompt, knownRecord, readAnswer, readTime, planImport, applyPlan } = require("../static/ai-import.js");

const fields = [
  { key: "district", label: "Customer / organization", type: "text" },
  { key: "date", label: "Date", type: "date" },
  { key: "severity", label: "Severity", type: "select", options: ["", "Low", "High"] },
  { key: "notes", label: "Description (not exported)", type: "area" },
  { key: "comp_user", label: "Affected users / accounts", type: "list" },
  { key: "phish_title", label: "Reported email subjects", type: "list" },
  { key: "findings", label: "Findings", type: "area" },
];
const writeUp = [["detection", "Detection"], ["containment", "Containment"]];
const plan = (answer, kase = {}, options = {}) => planImport(answer, kase, { fields, writeUp, ...options });
let next = 0;
const apply = (kase, items) => { applyPlan(kase, items, { newId: () => `id-${next++}`, now: 5, by: "Pat" }); return kase; };
const brief = items => items.map(({ title, state }) => [title, state]);

test("the prompt lists the fields and leaves internal notes out", () => {
  const kase = { title: "Case", fields: { district: "Example Company", notes: "internal remark" }, notes_log: [{ text: "private journal" }], checklist: [{ text: "Reset the password", done: false }] };
  const known = knownRecord(kase, fields, writeUp), prompt = importPrompt({ fields, writeUp, known, notes: "chat text" });
  for (const part of ["severity: Severity (one of: Low, High)", "date: Date (YYYY-MM-DD)", "Example Company", "Reset the password", "chat text"]) assert.ok(prompt.includes(part), part);
  assert.ok(!/internal remark|private journal/.test(prompt));
  assert.ok(!importPrompt({ fields, writeUp, known: null, notes: "" }).includes("Example Company"));
});

test("answers are read from a code block, prose or damaged JSON", () => {
  const good = { tasks: [{ task: "A" }] };
  for (const pasted of [
    "Here you go:\n```json\n{\"tasks\":[{\"task\":\"A\"}]}\n```\nAnything {else}?",
    "Sure. {\"Tasks\": [{\"task\": \"A\",},],}",
    "{“tasks”: [{“task”: “A”}]}",
    "{\"tasks\":\u00a0[{\"task\":\"A【1†source】\"}]}",
  ]) assert.deepEqual(readAnswer(pasted), { answer: good }, pasted);
  assert.deepEqual(readAnswer('{"write_up":{"detection":["comp\\_user C:\\Users\none"]}}').answer.write_up.detection, ["comp_user C:\\Users\none"]);
});

test("an answer that can't be used says why", () => {
  assert.match(readAnswer(" ").error, /first/);
  assert.match(readAnswer("I can't help with that.").error, /no JSON/);
  assert.match(readAnswer('{"tasks":[{"task":"A"},{"task":').error, /cut off/);
  assert.match(readAnswer('{"other":1}').error, /can't be read/);
  assert.match(readAnswer(importPrompt({ fields, writeUp, known: null, notes: "" })).error, /prompt, not the answer/);
});

test("times keep their zone, and unknown zones are never guessed", () => {
  const nine = Date.UTC(2026, 10, 5, 9, 10);
  assert.equal(readTime("2026-11-05T09:10:00Z", "", null).ts, nine);
  assert.equal(readTime("2026-11-05 04:10", "-05:00", null).ts, nine);
  assert.equal(readTime("2026-11-05 4:10", "Eastern", null).ts, nine);
  assert.equal(readTime("2026-11-05 04:10 EST", "", null).ts, nine);
  assert.deepEqual(readTime("2026-11-05 04:10", "", null), { ts: null, written: "2026-11-05 04:10", problem: "no-zone" });
  for (const zone of ["local", "Local time", "unknown", "not stated", "(not specified)", "N/A"]) {
    assert.equal(readTime("2026-11-05 04:10", zone, null).problem, "no-zone", zone);
    assert.equal(readTime("2026-11-05 04:10", zone, "UTC").ts, Date.parse("2026-11-05T04:10:00Z"), zone);
  }
  assert.equal(readTime("2026-11-05 04:10", "CST", "UTC").problem, "unknown-zone");
  // A zone that was stated but isn't known must not turn into the one the analyst picked for times without a zone.
  for (const zone of ["CST", "JST", "+99:00", "-14:30"]) assert.deepEqual(readTime("2026-11-05 04:10", zone, "America/New_York"), { ts: null, written: `2026-11-05 04:10 ${zone}`, problem: "unknown-zone" });
  assert.equal(readTime("9999-12-31 23:59", "UTC", null).problem, "unreadable");
  assert.equal(readTime("0001-01-01 00:00", "Eastern", null).problem, "unreadable");
  assert.equal(readTime("2026-11-05 04:10", "", "America/New_York").ts, nine);
  assert.equal(readTime("2026-11-05", "", "UTC").problem, "no-clock");
  assert.equal(readTime("2026-02-30 04:10", "UTC", null).problem, "unreadable");
  assert.equal(readTime("last Tuesday", "", "UTC").problem, "unreadable");
});

test("empty fields are filled, and existing text is replaced only when ticked", () => {
  const kase = { fields: { district: "Example Company", findings: "The link was opened.", comp_user: "a@example.org, b@example.org" } };
  const items = plan({ case_details: { district: "Example Corp", date: "2026-11-05", severity: "high", comp_user: ["A@example.org", "c@example.org"], phish_title: ["Invoice, overdue"], findings: "The link was opened.\nThe inbox rule forwarded mail.", unknown: "x" } }, kase);
  assert.deepEqual(brief(items), [["Example Corp", "check"], ["2026-11-05", "new"], ["High", "new"], ["A@example.org", "same"], ["c@example.org", "new"], ["Invoice, overdue", "new"], ["The link was opened.", "same"], ["The inbox rule forwarded mail.", "new"]]);
  apply(kase, items.filter(item => item.state === "new"));
  assert.deepEqual(kase.fields, { district: "Example Company", date: "2026-11-05", severity: "High", comp_user: "a@example.org, b@example.org, c@example.org", phish_title: "Invoice, overdue", findings: "The link was opened.\nThe inbox rule forwarded mail." });
  assert.deepEqual(plan({ case_details: { severity: "Terrible", date: "soon" } }), []);
  assert.deepEqual(plan({ case_details: { date: "2026-02-31" } }), []);
});

test("write-up lines go to the mode the case uses", () => {
  const answer = { write_up: { containment: ["- Sessions were revoked."] } };
  assert.deepEqual(apply({ response_mode: "assisted" }, plan(answer)).response_attributes, { containment: ["Sessions were revoked."] });
  const manual = { response_mode: "manual", fields: { containment: "The account was disabled." } };
  assert.equal(apply(manual, plan(answer, manual)).fields.containment, "The account was disabled.\nSessions were revoked.");
});

test("indicators are cleaned, typed and compared with the notes", () => {
  const items = plan({ indicators: [
    { type: "ip", value: "203.0.113[.]9" }, { type: "url", value: "[https://login.example.net/a](https://login.example.net/a)" }, { type: "user", value: "maria.lopez" },
    { type: "other", value: "invoice.zip" }, { type: "domain", value: "example.net" }, { type: "ip", value: "198.51.100.7" }, { type: "ip", value: "203.0.113.9" },
  ] }, { iocs: [{ kind: "domain", value: "EXAMPLE.net" }] }, { evidence: "203.0.113.9 hxxps://login[.]example[.]net/a maria.lopez invoice.zip example.net" });
  assert.deepEqual(items.map(({ title, kind, state }) => [title, kind, state]), [["203.0.113.9", "ip", "new"], ["https://login.example.net/a", "url", "new"], ["maria.lopez", "user", "new"], ["invoice.zip", "other", "new"], ["example.net", "domain", "same"], ["198.51.100.7", "ip", "check"], ["203.0.113.9", "ip", "same"]]);
});

test("timeline events without a certain time say so, and alike ones are flagged", () => {
  const ts = Date.UTC(2026, 10, 5, 9, 10), kase = { timeline: [{ id: "old", ts, title: "User opened the link", ip: "", detail: "" }] };
  const items = plan({ timeline: [
    { time: "2026-11-05 09:11", time_zone: "UTC", event: "User opened the shared link" },
    { time: "2026-11-05 10:00", event: "Password reset", details: "By the help desk." },
    "not an object", { time: "2026-11-05" },
  ] }, kase);
  assert.deepEqual(brief(items), [["User opened the shared link", "check"], ["Password reset", "new"]]);
  apply(kase, items.slice(1));
  assert.equal(kase.timeline[1].ts, null);
  assert.equal(kase.timeline[1].detail, "By the help desk.\nTime as written: 2026-11-05 10:00 (time zone not stated).");
  assert.equal(kase.timeline[1].source, "AI import");
});

test("a finished playbook task is ticked instead of added again", () => {
  const kase = { checklist: [{ text: "Reset the password.", done: false, note: "Ask Sam" }, { text: "Blocked the sender.", done: true }] };
  const items = plan({ tasks: [{ task: "Reset the password", done: true, note: "Done by Sam" }, { task: "Blocked the sender", done: true }, { task: "Call the customer", done: "no", due: "Friday" }] }, kase);
  assert.deepEqual(items.map(({ state }) => state), ["new", "same", "new"]);
  apply(kase, items.filter(item => item.state === "new"));
  assert.deepEqual(kase.checklist, [{ text: "Reset the password.", done: true, note: "Ask Sam Done by Sam" }, { text: "Blocked the sender.", done: true }, { text: "Call the customer", done: false, level: 0, bold: false, due: "", note: "Due: Friday", origin: { from: "ai", at: 5 } }]);
});

test("importing the same answer twice adds nothing", () => {
  const answer = { case_details: { district: "Example Company", comp_user: ["a@example.org"], findings: ["The link was opened."] }, write_up: { detection: ["Reported by a user."] }, timeline: [{ time: "2026-11-05 10:00", event: "Password reset" }],
    indicators: [{ type: "ip", value: "203.0.113.9" }], tasks: [{ task: "Call the customer" }], open_questions: ["Who else opened it?"] };
  const kase = { response_mode: "assisted" }, items = plan(answer, kase);
  assert.equal(items.length, 8);
  apply(kase, items);
  assert.equal(kase.notes_log[0].text, "Open questions from AI import (not verified)\n- Who else opened it?");
  assert.deepEqual([...new Set(plan(answer, kase).map(({ state }) => state))], ["same"]);
});

test("parts of the wrong type are ignored", () => {
  assert.deepEqual(plan({ case_details: [1], write_up: "x", timeline: {}, indicators: "a", tasks: [null, { task: { a: 1 } }], open_questions: 0 }).map(({ title }) => title).filter(title => title !== "0"), []);
});

test("answers that would freeze the page are refused with a reason", () => {
  assert.match(readAnswer(`{"tasks":[]}${" x".repeat(150000)}`).error, /too long/);
  assert.match(readAnswer(JSON.stringify({ open_questions: Array(501).fill("a") })).error, /501 items/);
  assert.match(readAnswer(JSON.stringify({ write_up: { detection: ["a".repeat(5001)] } })).error, /longer than 5,000/);
  assert.match(readAnswer(JSON.stringify({ write_up: { detection: "a line\n".repeat(1600) } })).error, /1,600 items/);
  assert.ok(readAnswer(JSON.stringify({ open_questions: Array(500).fill("a") })).answer);
  assert.ok(readAnswer(JSON.stringify({ indicators: Array(260).fill({ value: "203.0.113.9", seen: ["a", "b"] }) })).answer);
});

test("hidden characters are removed", () => {
  const [item] = plan({ indicators: [{ type: "other", value: "invoice\u202efdp\u200b.e\u2060x\ufeffe\uffff\u0000\ud800", note: "caf\u00e9 \u{1f512}" }] });
  assert.equal(item.title, "invoicefdp.exe");
  assert.equal(item.change.ioc.note, "caf\u00e9 \u{1f512}");
});

test("the prompt works with notes, places to look, both or neither", () => {
  const make = (notes, sources) => importPrompt({ fields, writeUp, known: null, notes, sources });
  const has = prompt => [/- the notes at the end[\s\S]*=====\nchat text\n=====/.test(prompt), /- the places listed[\s\S]*=====\nTicket 4821\n=====/.test(prompt)];
  assert.deepEqual([make("chat text"), make("", "Ticket 4821"), make("chat text", "Ticket 4821"), make("", " ")].map(has), [[true, false], [false, true], [true, true], [false, false]]);
  for (const prompt of [make("chat text"), make("", "")]) {
    assert.ok(prompt.endsWith("\nEND OF LOGLENS PROMPT"));
    assert.match(prompt, /Always answer with the JSON\. Don't ask for more material/);
  }
});

test("without notes the prompt carries what the case can support", () => {
  const kase = { title: "Case", fields: { notes: "internal remark" }, timeline: [{ id: "a", ts: Date.UTC(2026, 10, 5, 9), title: "Sign-in", ip: "203.0.113.9", detail: "x".repeat(900), note: "First seen", source: "manual" }],
    iocs: [{ kind: "ip", value: "203.0.113.9", lookups: [{ provider: "AbuseIPDB", verdict: "Malicious" }] }], checklist: [{ text: "Reset the password", done: true, note: "private remark" }] };
  const known = knownRecord(kase, fields, writeUp, { a: "Time zone unknown" }), prompt = importPrompt({ fields, writeUp, known });
  assert.deepEqual(known.timeline, [{ time: "2026-11-05T09:00:00.000Z", time_note: "Time zone unknown", event: "Sign-in", ip: "203.0.113.9", details: "x".repeat(400) + "…", why: "First seen" }]);
  assert.deepEqual(known.indicators, [{ type: "ip", value: "203.0.113.9", lookups: ["AbuseIPDB: Malicious"] }]);
  assert.ok(prompt.includes("- the case record in this prompt") && !/internal remark|private remark/.test(prompt));
});

test("a case counts as empty until something is recorded in it", () => {
  const created = { fields: { date: "2026-11-05", owner: "Pat", severity: "High", notes: "x" }, checklist: [{ text: "A", done: false }] };
  assert.equal(hasContent(created, fields), false);
  for (const more of [{ iocs: [{}] }, { checklist: [{ text: "A", done: true }] }, { fields: { findings: "x" } }, { response_attributes: { detection: ["x"] } }]) assert.equal(hasContent({ ...created, ...more }, fields), true);
});

test("an answer that only says there were no notes is explained", () => {
  for (const pasted of [
    '{"open_questions":["The additional chat, notebook pages and ticketing notes have not yet been provided. No new case information can be extracted without those notes."]}',
    '{"case_details":{},"tasks":[],"open_questions":["I can\'t access the notes."]}',
  ]) assert.match(readAnswer(pasted).error, /had no notes/, pasted);
  assert.deepEqual(readAnswer("{}"), { answer: {} });
  assert.ok(readAnswer('{"tasks":[{"task":"More notes needed: ask Sam"}]}').answer);
  assert.ok(readAnswer('{"open_questions":["Who else opened the link?"]}').answer);
  assert.ok(readAnswer('{"open_questions":["The notes were not provided.","Who else opened the link?"]}').answer);
  assert.ok(readAnswer('{"tasks":[{"task":"A"}],"open_questions":["The ticket notes were not provided."]}').answer);
});

test("the prompt for only the write-up asks for nothing else", () => {
  for (const scope of ["writeup", "rewrite"]) {
    const prompt = importPrompt({ fields, writeUp, known: { title: "Case" }, scope });
    assert.ok(prompt.includes('"write_up"') && prompt.includes('"open_questions"'));
    for (const part of ["case_details", '"timeline": [', '"indicators"', '"tasks"', "For timeline"]) assert.ok(!prompt.includes(part), part);
    assert.equal(prompt.includes("your lines replace its current text"), scope === "rewrite");
  }
});

test("only the write-up is planned when that was asked for", () => {
  const answer = { case_details: { severity: "High" }, write_up: { detection: ["A user reported it."] }, indicators: [{ value: "203.0.113.9" }] };
  assert.deepEqual(plan(answer, {}, { scope: "writeup" }).map(({ part }) => part), ["writeup"]);
});

test("writing it again replaces only sections with a ticked line", () => {
  const answer = { write_up: { detection: ["New one.", "Kept.", "new one."], containment: ["Changed."] } };
  for (const mode of ["assisted", "manual"]) {
    const kase = mode === "manual"
      ? { response_mode: mode, fields: { detection: "Old.\nKept.", containment: "Stays." } }
      : { response_mode: mode, response_attributes: { detection: ["Old.", "Kept."], containment: ["Stays."] } };
    const items = plan(answer, kase, { scope: "rewrite" });
    assert.deepEqual(brief(items), [["New one.", "new"], ["Kept.", "new"], ["Changed.", "new"]]);
    assert.deepEqual(items[0].change.replaces, ["Old.", "Kept."]);
    apply(kase, items.slice(0, 2));
    assert.deepEqual(mode === "manual" ? kase.fields : kase.response_attributes,
      mode === "manual" ? { detection: "New one.\nKept.", containment: "Stays." } : { detection: ["New one.", "Kept."], containment: ["Stays."] });
    assert.ok(plan({ write_up: { detection: ["New one.", "Kept."] } }, kase, { scope: "rewrite" }).every(({ state }) => state === "same"));
  }
});

test("internal notes are in the prompt only when they are included", () => {
  const kase = { fields: { notes: "secret-description" }, notes_log: [{ ts: 5, text: "secret-journal" }], checklist: [{ text: "Task", note: "secret-task" }], evidence: [{ name: "a.eml", note: "secret-evidence" }] };
  const all = [...fields, { key: "notes", label: "Description", type: "area" }], record = internal => JSON.stringify(knownRecord(kase, all, writeUp, {}, internal));
  assert.ok(!record(false).includes("secret"));
  for (const word of ["description", "journal", "task", "evidence"]) assert.ok(record(true).includes(`secret-${word}`), word);
  assert.equal(hasContent(kase, all), false);
  assert.equal(hasContent(kase, all, true), true);
});

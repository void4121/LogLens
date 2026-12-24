// Run with: node --test tests/log-suggestions.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const { caseIndicators, suggestLogs } = require("../static/log-suggestions.js");

const IP = "203.0.113.9", ALEX = "alex@example.org", SAM = "sam@example.org";
const at = day => Date.parse(day + "T12:00:00Z");
const span = (events, first, last = first) => ({ events, first: first && at(first), last: last && at(last) });
const none = span(0, null);
const group = (type, first, last, { event = "", file = type + ".csv", others = 0 } = {}) => ({ type, event, file, span: span(9, first, last), others });
const coverage = parts => ({ groups: [], accounts: [], mentions: [], used_by: [], shared: [], unchecked: [], ...parts });
const kase = (parts = {}, guide = {}) => ({ category: "account", fields: { rep_date: "2026-12-10" }, iocs: [], timeline: [], ...parts, log_guide: { tools: ["google-admin"], ...guide } });
const suggest = (c, found = {}, options = {}) => suggestLogs(c, coverage(found), { today: "2026-12-23", ...options });
const card = (result, log, kind = "user") => result.cards.find(c => c.log.id == log && c.kind == kind);
const user = value => ({ kind: "user", value }), ip = { kind: "ip", value: IP };

test("indicators are read once, however they are written, and names of people are left out", () => {
  const c = kase({ iocs: [{ kind: "ip", value: "203.0.113[.]9" }, ip, { kind: "other", value: "x" }], fields: { comp_user: `Alex Reid, ${ALEX}\nTBD` } });
  assert.deepEqual(caseIndicators(c), [ip, user(ALEX)]);
});

test("a log the case doesn't have is suggested with people and dates, until it is asked for", () => {
  const c = kase({ iocs: [user(ALEX)] });
  const drive = card(suggest(c), "drive");
  assert.equal(drive.state, "missing");
  assert.deepEqual([drive.targets, drive.from, drive.to], [ALEX, "2026-11-10", "2026-12-17"]);
  for (const targets of [ALEX, "Everyone", `${SAM}, ${ALEX}`]) {
    c.log_guide.requests = [{ tool: "google-admin", log: "drive", targets, from: "2026-12-01", to: "" }];
    assert.equal(card(suggest(c), "drive"), undefined, targets);
  }
  c.log_guide.requests = [{ tool: "google-admin", log: "drive", targets: "x" + ALEX }];
  assert.ok(card(suggest(c), "drive"));
});

test("an account that used a suspicious address is found, and comes first", () => {
  const c = kase({ iocs: [ip, user(ALEX)] });
  const found = {
    groups: [group("login", "2026-11-01", "2026-12-20", { others: 5 }), group("drive", "2026-11-01", "2026-12-20")],
    accounts: [{ account: ALEX, group: 0, all: span(50, "2026-11-01", "2026-12-20"), suspect: span(2, "2026-12-08") },
      { account: ALEX, group: 1, all: span(50, "2026-11-01", "2026-12-20"), suspect: none },
      { account: SAM, group: 0, all: span(3, "2026-12-09"), suspect: span(3, "2026-12-09") }],
    mentions: [{ ...ip, group: 0, span: span(5, "2026-12-08", "2026-12-09"), accounts: [ALEX, SAM] }],
    used_by: [{ ip: IP, account: ALEX, span: span(2, "2026-12-08") }, { ip: IP, account: SAM, span: span(3, "2026-12-09") }],
  };
  const result = suggest(c, found);
  assert.equal(result.cards[0].targets, SAM);
  assert.match(card(result, "user").entries[0].text, /used 203\.0\.113\.9 on Dec 9.*only has 3 events, all from an address/);
  assert.equal(card(result, "drive").targets, SAM, "Alex's Drive log is already here");
  assert.equal(card(result, "user", "ip"), undefined, "the address was already seen with two accounts");
  const only = suggest(c, found, { only: ip });
  assert.deepEqual([...new Set(only.cards.flatMap(c => c.entries.map(e => e.value)))].sort(), [ALEX, IP, SAM].sort());
  assert.ok(suggest(c, found, { only: user(ALEX) }).cards.every(c => c.targets == ALEX));
});

test("an address seen with one account is worth searching for every account", () => {
  const c = kase({ iocs: [ip] });
  const found = others => ({ groups: [group("login", "2026-11-01", "2026-12-20", { others })], mentions: [{ ...ip, group: 0, span: span(1, "2026-12-08"), accounts: [ALEX] }] });
  assert.match(card(suggest(c, found(0)), "user", "ip").targets, /search every account/);
  assert.equal(card(suggest(c, found(8)), "user", "ip"), undefined, "the log already covers other accounts");
});

test("earlier activity than a log reaches asks for the missing dates only", () => {
  const c = kase({ iocs: [user(ALEX)], timeline: [{ ts: at("2026-12-01"), title: `Phishing sent to ${ALEX}` }] });
  const found = { groups: [group("drive", "2026-12-05", "2026-12-20")], accounts: [{ account: ALEX, group: 0, all: span(9, "2026-12-05", "2026-12-20"), suspect: none }] };
  const drive = card(suggest(c, found), "drive");
  assert.deepEqual([drive.state, drive.from, drive.to], ["dates", "2026-11-24", "2026-12-05"]);
  c.log_guide.requests = [{ tool: "google-admin", log: "drive", targets: ALEX, from: "2026-12-05", to: "2026-12-20" }];
  assert.ok(card(suggest(c, found), "drive"), "an earlier request with too few dates doesn't count");
  c.log_guide.requests[0].from = "2026-11-24";
  assert.equal(card(suggest(c, found), "drive"), undefined);
});

test("incident type, private addresses and Not needed limit what is suggested", () => {
  const c = kase({ category: "bec", iocs: [user(ALEX), { kind: "ip", value: "10.0.0.5" }, { kind: "domain", value: "example.net" }] }, { tools: ["crowdstrike", "okta"] });
  const result = suggest(c);
  assert.ok(result.cards.length && result.cards.every(c => c.tool.id == "okta" && c.kind == "user"));
  assert.equal(result.cards[0].state, "unreadable");
  c.log_guide.not_needed = result.cards.flatMap(c => c.entries.map(e => e.key));
  assert.deepEqual([suggest(c).cards.length, suggest(c).hidden], [0, result.cards.length]);
  c.iocs.push({ kind: "hash", value: "a".repeat(64) });
  assert.ok(suggest(c).cards.every(c => c.tool.id == "crowdstrike" && c.kind == "hash"));
});

test("one Purview export holds several logs, so a kind without events is a weak lead", () => {
  const c = kase({ iocs: [user(ALEX)] }, { tools: [] });
  const found = { groups: [group("purview", "2026-11-01", "2026-12-20", { event: "MailItemsAccessed" })], accounts: [{ account: ALEX, group: 0, all: span(9, "2026-11-01", "2026-12-20"), suspect: none }] };
  const result = suggest(c, found);
  assert.deepEqual(result.tools.map(tool => tool.id), ["microsoft-purview"], "its logs are in the case, so it needs no tick");
  assert.equal(card(result, "mail"), undefined);
  assert.equal(card(result, "rules").state, "none-of-kind");
});

test("nothing to go on gives no suggestions", () => {
  assert.equal(suggest(kase()).cards.length, 0);
  assert.equal(suggest({}).cards.length, 0);
});

test("a short name and the full address are one person", () => {
  const c = kase({ category: "edr", iocs: [ip, user(ALEX)] }, { tools: ["crowdstrike", "splunk"] });
  c.category = "malware";
  const found = {
    groups: [group("crowdstrike", "2026-11-01", "2026-12-20", { event: "UserLogon" })],
    accounts: [{ account: "alex", group: 0, all: span(9, "2026-12-08"), suspect: span(2, "2026-12-08") }],
    used_by: [{ ip: IP, account: "corp\\alex", span: span(2, "2026-12-08") }, { ip: IP, account: "admin", span: span(1, "2026-12-08") }],
  };
  const values = result => [...new Set(result.cards.flatMap(c => c.entries.map(e => e.value)))].sort();
  assert.equal(card(suggest(c, found), "logons").targets, "admin", "Alex's sign-ins are here under the short name");
  assert.ok(!values(suggest(c, found)).some(value => /alex$/.test(value)));
  c.iocs.push(user("alex@example.net"));
  assert.ok(values(suggest(c, found)).includes("corp\\alex"), "with two possible people, the short name is kept");
});

test("the count for an indicator matches what its window shows", () => {
  const c = kase({ iocs: [ip, user(ALEX), { kind: "domain", value: "example.net" }] });
  const found = { groups: [group("login", "2026-12-01", "2026-12-20")], accounts: [{ account: SAM, group: 0, all: span(2, "2026-12-08"), suspect: span(2, "2026-12-08") }], used_by: [{ ip: IP, account: SAM, span: span(2, "2026-12-08") }] };
  const all = suggest(c, found);
  for (const only of c.iocs) {
    const { cards } = suggest(c, found, { only });
    assert.ok(cards.length);
    assert.equal(all.countFor(only), cards.length, only.value);
  }
});

test("choosing a node that is an indicator already asks about the same list", () => {
  const c = kase({ iocs: [ip, user(ALEX)] });
  assert.deepEqual(caseIndicators(c, [user(ALEX)]), caseIndicators(c));
  assert.deepEqual(caseIndicators(c, [user(SAM)]).at(-1), user(SAM));
  c.iocs = Array.from({ length: 600 }, (_, i) => user(`user${i}@example.org`));
  assert.deepEqual([caseIndicators(c, [ip]).length, caseIndicators(c, [ip]).at(-1)], [500, ip]);
});

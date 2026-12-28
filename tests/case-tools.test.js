// Run with: node --test tests/case-tools.test.js
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { caseLinks, setCaseLink, moveItem, playbookDraft, playbookFromDraft, draftResponse, wallClock, wallText, momentOf, rangeNear, zoomIn, zoomOut, geoProject, geoUnproject, geoMinZoom, geoConstrain, geoWorldSize, mapLines, providerNames, lookupsToSave, savedLookups, indicatorText } = require("../static/case-tools.js");

test("a write-up is drafted from case details and findings", () => {
  const draft = draftResponse({ category: "phishing", fields: {
    rep_date: "2026-11-05", rep_name: "Pat Example", rep_org: "Example Company", snow: "TICKET-1",
    comp_user: "a@example.org\nb@example.org", phish_title: "Invoice", outcome: "both accounts are secured",
    findings: "a@example.org opened the shared document. Sessions were revoked. The inbox rule was removed.\nno other mailbox received it",
  } });
  assert.deepEqual(draft, {
    detection: ["Reported by Pat Example at Example Company on 2026-11-05 (ticket TICKET-1)."],
    analysis: ["Affected accounts: a@example.org and b@example.org.", "Reported email subject: Invoice.", "No other mailbox received it."],
    attack_vector: ["a@example.org opened the shared document."],
    containment: ["Sessions were revoked."],
    eradication: ["The inbox rule was removed."],
    recovery: ["Current outcome: both accounts are secured."],
  });
});

test("intake answers go to the section they describe, and empty cases draft nothing", () => {
  const draft = draftResponse({ category: "edr", intake: [{ key: "host", label: "Affected host(s)" }, { key: "edr_action", label: "EDR action" }, { key: "file_proc", label: "File" }],
    fields: { host: "PC-1", edr_action: "Quarantined", impact: "None seen" } });
  assert.deepEqual(draft, { analysis: ["Affected host(s): PC-1.", "Impact: None seen."], containment: ["EDR action: Quarantined."] });
  assert.deepEqual(draftResponse({ fields: {} }), {});
});

test("Eastern times follow daylight saving", () => {
  const eastern = "America/New_York";
  const winter = wallClock(Date.UTC(2026, 10, 5, 15), eastern), summer = wallClock(Date.UTC(2026, 6, 5, 15), eastern);
  assert.equal(wallText(winter) + " " + winter.name, "2026-11-05T10:00:00 EST");
  assert.equal(wallText(summer) + " " + summer.name, "2026-07-05T11:00:00 EDT");
  assert.equal(momentOf("2026-11-05T10:00:00", eastern), Date.UTC(2026, 10, 5, 15));
  assert.equal(momentOf("2026-07-05T11:00:00", eastern), Date.UTC(2026, 6, 5, 15));
  // 1:30 happened twice on 2026-11-01, and 2:30 never happened on 2026-03-08.
  assert.equal(momentOf("2026-11-01T01:30:00", eastern), Date.UTC(2026, 10, 1, 5, 30));
  assert.equal(momentOf("2026-03-08T02:30:00", eastern), Date.UTC(2026, 2, 8, 7, 30));
  assert.equal(momentOf("", eastern), null);
});

test("known cities land on the right map tiles", () => {
  // Tile numbers at zoom 10 from the published OpenStreetMap tile formula.
  for (const [name, lon, lat, x, y] of [["New York", -74.006, 40.7128, 301, 385], ["London", -0.1278, 51.5074, 511, 340], ["Sydney", 151.2093, -33.8688, 942, 614]]) {
    const point = geoProject(lon, lat, 10);
    assert.deepEqual([name, Math.floor(point.x / 256), Math.floor(point.y / 256)], [name, x, y]);
    const back = geoUnproject(point.x, point.y, 10);
    assert.ok(Math.abs(back.lon - lon) < 1e-6 && Math.abs(back.lat - lat) < 1e-6);
  }
});

test("the map always fills the view and stays off Antarctica", () => {
  for (const [width, height] of [[900, 490], [1600, 700], [2500, 1200]]) {
    const zoom = geoMinZoom(width, height);
    assert.ok(geoWorldSize(zoom) > width - 1);
    const center = geoConstrain({ lon: 0, lat: -85 }, width, height, zoom), middle = geoProject(center.lon, center.lat, zoom);
    assert.ok(geoUnproject(0, middle.y + height / 2, zoom).lat > -58.01);
  }
});

test("zoomed out, the whole world fits across a wide map", () => {
  assert.ok(Math.abs(geoWorldSize(geoMinZoom(1100, 560)) - 1100) < 1);
});

test("a checked indicator copies as clean lines", () => {
  const text = indicatorText({ kind: "ip", value: "203.0.113.9" }, [
    { provider: "VirusTotal", summary: "0 detections", details: ["Country code: US", "ASN: 64500", "Network owner: Example Network"] },
    { provider: "AbuseIPDB", summary: "Abuse confidence 12%", abuse_confidence: 12, details: ["Country: United States", "Associated domain: example.net"] },
  ]);
  assert.equal(text, "IP: 203.0.113.9\nASN: 64500\nCountry: United States (US)\nNetwork owner: Example Network\nAssociated domain: example.net\nAbuse confidence: 12%\nVirusTotal: 0 detections\nSources: VirusTotal, AbuseIPDB");
});

test("the built-in map has land where known cities are and sea where oceans are", () => {
  const rings = mapLines(fs.readFileSync(`${__dirname}/../assets/world-map.svg`, "utf8"), "land");
  const onLand = (lon, lat) => rings.reduce((inside, ring) => ring.reduce((odd, [x1, y1], i) => {
    const [x2, y2] = ring[(i + 1) % ring.length];
    return (y1 > lat) !== (y2 > lat) && lon < (x2 - x1) * (lat - y1) / (y2 - y1) + x1 ? !odd : odd;
  }, inside), false);
  const cities = { Albany: [-73.76, 42.65], Chicago: [-87.7, 41.85], Denver: [-104.99, 39.74], Madrid: [-3.7, 40.42], Moscow: [37.62, 55.75], Delhi: [77.21, 28.61], Nairobi: [36.82, -1.29], Brasilia: [-47.88, -15.79], "Alice Springs": [133.88, -23.7] };
  for (const [city, at] of Object.entries(cities)) assert.equal(onLand(...at), true, city);
  for (const [sea, at] of Object.entries({ Atlantic: [-40, 30], Pacific: [-150, 0], Indian: [80, -30] })) assert.equal(onLand(...at), false, sea);
});

test("country and state lines run between the right cities", () => {
  const svg = fs.readFileSync(`${__dirname}/../assets/world-map.svg`, "utf8");
  const side = ([ax, ay], [bx, by], [px, py]) => (bx - ax) * (py - ay) - (by - ay) * (px - ax) > 0;
  const crossings = (layer, a, b) => mapLines(svg, layer).reduce((n, line) => n + line.slice(1).filter((q, i) => side(a, b, line[i]) !== side(a, b, q) && side(line[i], q, a) !== side(line[i], q, b)).length, 0);
  const at = { Albany: [-73.76, 42.65], Buffalo: [-78.88, 42.89], Boston: [-71.06, 42.36], Chicago: [-87.7, 41.85], Indianapolis: [-86.16, 39.77], Dallas: [-96.8, 32.78], Houston: [-95.37, 29.76], Denver: [-104.99, 39.74], Cheyenne: [-104.82, 41.14], "El Paso": [-106.49, 31.79], Chihuahua: [-106.09, 28.63], Toronto: [-79.38, 43.65], Ottawa: [-75.7, 45.42], Montreal: [-73.57, 45.5], Sydney: [151.21, -33.87], Melbourne: [144.96, -37.81], Paris: [2.35, 48.86], Lyon: [4.84, 45.76], Berlin: [13.4, 52.52] };
  const between = (layer, from, to) => crossings(layer, at[from], at[to]) > 0;
  for (const [from, to] of [["Albany", "Buffalo"], ["Dallas", "Houston"], ["Toronto", "Ottawa"], ["Paris", "Lyon"]]) assert.equal(between("states", from, to) || between("countries", from, to), false, `${from} to ${to}`);
  for (const [from, to] of [["Albany", "Boston"], ["Chicago", "Indianapolis"], ["Denver", "Cheyenne"], ["Ottawa", "Montreal"], ["Sydney", "Melbourne"]]) assert.equal(between("states", from, to), true, `${from} to ${to}`);
  for (const [from, to] of [["El Paso", "Chihuahua"], ["Buffalo", "Toronto"], ["Paris", "Berlin"]]) assert.equal(between("countries", from, to), true, `${from} to ${to}`);
});

test("provider names stay whole words", () => {
  assert.equal(providerNames([{ provider: "VirusTotal" }, { provider: "AbuseIPDB" }], true), "VirusTotal, AbuseIPDB, GeoLite2 City (local)");
  assert.equal(providerNames([], true), "GeoLite2 City (local)");
  assert.equal(providerNames([], false), "");
});

test("only finished lookups of the indicator are saved, with the time", () => {
  const found = { provider: "VirusTotal", kind: "ip", indicator: "192.0.2.1", verdict: "No detections", summary: "0 detections", abuse_confidence: null, details: ["Country: US"], reference: "" };
  const results = [found, { ...found, provider: "AbuseIPDB", verdict: "Error" }, { ...found, provider: "AlienVault OTX", verdict: "Rate limited" }, { ...found, indicator: "192.0.2.2" }];
  const lookups = lookupsToSave({ kind: "ip", value: " 192.0.2.1 " }, results, 1000);
  assert.deepEqual(lookups, [{ ...found, at: 1000 }]);
  assert.equal(savedLookups({ kind: "ip", value: "192.0.2.1", lookups }).length, 1);
  assert.equal(savedLookups({ kind: "ip", value: "192.0.2.9", lookups }).length, 0);
  assert.deepEqual(savedLookups({ kind: "ip", value: "192.0.2.1" }), []);
});

test("editing a playbook keeps what was not touched and leaves the original alone", () => {
  const original = { label: "Test", desc: "", intake: [["host", "Host"]], checklist: [{ text: "One", level: 0, bold: true, done: false }, { text: "Two", level: 1, bold: false, done: false }], responseAttributes: { detection: ["A"] } };
  const makeKey = label => label.toLowerCase();
  const draft = playbookDraft(original, original.responseAttributes);
  assert.deepEqual(playbookFromDraft(draft, makeKey), original);
  assert.equal(moveItem(draft.tasks, 1, 0), true);
  assert.equal(moveItem(draft.tasks, 0, -1), false);
  draft.tasks.push({ text: "  ", kind: "" }, { text: " Three ", kind: "" });
  draft.intake.push(["", "Host"], ["", ""]);
  draft.suggestions.detection.push("");
  const saved = playbookFromDraft(draft, makeKey);
  assert.deepEqual(saved.checklist.map(t => [t.text, t.level, t.bold]), [["Two", 1, false], ["One", 0, true], ["Three", 0, false]]);
  assert.deepEqual(saved.intake, [["host", "Host"], ["host_2", "Host"]]);
  assert.deepEqual(saved.responseAttributes, { detection: ["A"] });
  assert.equal(original.checklist[0].text, "One");
});

test("the time range zooms in and out in steps that suit the logs", () => {
  const minute = 60000, hour = 60 * minute, start = Date.UTC(2026, 10, 5, 9);
  const bars = Array.from({ length: 80 }, (_, i) => start + i * 4 * minute), chart = { bars, barLength: 4 * minute };
  const logs = { first: start, last: start + 320 * minute };
  const three = zoomIn({ from: null, to: null, ...chart });
  assert.deepEqual(three, { from: start + 70 * minute, to: start + 250 * minute, text: "3 hours" });
  const two = zoomIn({ ...three, ...chart });
  assert.equal(two.text, "2 hours");
  // Zooming out goes back the same way, and ends at all time instead of beyond the logs.
  assert.deepEqual(zoomOut({ ...two, ...logs }), three);
  assert.deepEqual(zoomOut({ ...three, ...logs }), { from: null, to: null, text: "all time" });
  assert.equal(zoomOut({ from: null, to: null, ...logs }), null);
  // Short logs move in seconds.
  assert.equal(zoomIn({ from: null, to: null, bars: [start, start + 19000], barLength: 1000 }).text, "15 seconds");
  assert.equal(zoomOut({ from: start + 5000, to: start + 6000, ...logs }).text, "2 seconds");
});

test("zooming in goes to where something happened, and stops when there is nothing narrower", () => {
  const hour = 3600000, start = Date.UTC(2026, 10, 5);
  const range = zoomIn({ from: null, to: null, bars: [start, start + 79 * hour], barLength: hour });
  assert.deepEqual(range, { from: start, to: start + 48 * hour, text: "2 days" });
  assert.equal(zoomIn({ from: null, to: null, bars: [], barLength: 0 }), null);
  assert.equal(zoomIn({ from: null, to: null, bars: [start], barLength: 1000 }), null);
  assert.equal(zoomIn({ from: start + 200 * hour, to: null, bars: [start], barLength: hour }), null);
});

test("zooming out keeps what was shown, near the ends of the logs and outside them", () => {
  const hour = 3600000, first = Date.UTC(2026, 10, 5), last = first + 100 * hour;
  assert.deepEqual(zoomOut({ from: first, to: first + hour, first, last }), { from: first, to: first + 2 * hour, text: "2 hours" });
  // "Last hour", for logs that ended long before.
  assert.deepEqual(zoomOut({ from: last + 900 * hour, to: last + 901 * hour, first, last }), { from: last - 2 * hour, to: last, text: "2 hours" });
  // A range with only a start runs to the end of the logs.
  assert.deepEqual(zoomOut({ from: last - hour, to: null, first, last }), { from: last - 2 * hour, to: last, text: "2 hours" });
  assert.deepEqual(zoomOut({ from: first, to: first + hour, first: null, last: null }), { from: null, to: null, text: "all time" });
});

test("one event opens with the minutes around it, and the time can be narrowed to it", () => {
  const minute = 60000, time = Date.UTC(2026, 10, 5, 9, 30, 15, 400), range = rangeNear(time);
  assert.deepEqual(range, { from: Date.UTC(2026, 10, 5, 9, 25, 15), to: Date.UTC(2026, 10, 5, 9, 35, 15) });
  const chart = { bars: [time], barLength: 1000 }, five = zoomIn({ ...range, ...chart });
  assert.equal(five.text, "5 minutes");
  assert.ok(five.from <= time && time <= five.to);
  // The nearest event like it is 40 minutes away, or weeks away.
  assert.equal((r => r.to - r.from)(rangeNear(time, 40 * minute)), 120 * minute);
  assert.equal((r => r.to - r.from)(rangeNear(time, 40 * 1440 * minute)), 1440 * minute);
  let last = range;
  for (let next = five; next; next = zoomIn({ ...next, ...chart })) { assert.ok(next.from <= time && time <= next.to); last = next }
  assert.equal(last.text, "2 seconds");
});

test("an unlinked case stays out until it is linked again", () => {
  const ids = list => list.map(({ id }) => id), links = [{ id: "a", note: "Same sender" }];
  const found = { related: [{ id: "a", shared: ["x"] }, { id: "b", shared: ["x"] }, { id: "c", shared: ["x"] }], linked_by: [{ id: "b" }], unlinked_by: [{ id: "c" }] };
  assert.deepEqual(ids(caseLinks(links, found).related), ["a", "b"], "c was unlinked in that case");
  assert.deepEqual(ids(caseLinks(links, found).elsewhere), ["c"]);
  setCaseLink(links, "a", true);
  setCaseLink(links, "b", true);
  const apart = caseLinks(links, found);
  assert.deepEqual([ids(apart.linked), ids(apart.unlinked), ids(apart.related), ids(apart.linkedBy)], [[], ["a", "b"], [], []]);
  setCaseLink(links, "a", false);
  setCaseLink(links, "c", false);
  const again = caseLinks(links, found);
  assert.deepEqual([ids(again.linked), ids(again.related), ids(again.elsewhere)], [["a", "c"], ["a", "c"], []]);
  assert.equal(links[0].note, "Same sender");
});

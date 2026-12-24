import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const GATE = fileURLToPath(new URL("../gate.mjs", import.meta.url));
const daysAgo = (n) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
const version = (n) => daysAgo(n).replaceAll("-", ".");
const item = (over) => ({ cve: "CVE-2026-1111", vendor: "OpenBSD", product: "OpenSSH", name: "Test flaw", added: daysAgo(1), ransomware: "Unknown", ...over });
const feed = (over) => ({ catalogVersion: version(0), days: 30, items: [item()], ...over });

let server, url, dir, body;
before(async () => {
  server = createServer((req, res) => res.end(typeof body === "string" ? body : JSON.stringify(body)));
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  url = `http://127.0.0.1:${server.address().port}/`;
  dir = mkdtempSync(join(tmpdir(), "kev-gate-"));
});
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }); });

// Only the variables given here reach the gate, so a CI runner's GITHUB_* files are never touched.
function gate(env = {}, served = feed()) {
  body = served;
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [GATE], { env: { BBC_KEV_URL: url, WATCH: "openssh", ...env } });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("error", fail);
    child.on("close", (code) => done({ code, out }));
  });
}

async function unreachable() {
  const s = createServer();
  await new Promise((done) => s.listen(0, "127.0.0.1", done));
  const { port } = s.address();
  await new Promise((done) => s.close(done));
  return `http://127.0.0.1:${port}/`;
}

const file = (name, text) => { const path = join(dir, name); writeFileSync(path, text); return path; };

test("a matching flaw fails the gate", async () => {
  const r = await gate();
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /1 match\(es\)/);
});

test("no matching flaw passes", async () => {
  const r = await gate({ WATCH: "nginx" });
  assert.equal(r.code, 0, r.out);
});

test("a CVE ignored with a # reason passes", async () => {
  const r = await gate({ IGNORE: "cve-2026-1111 # not reachable, we disable it, see notes\n# CVE-2026-2222" });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /0 match\(es\)/);
});

test("empty settings mean the defaults", async () => {
  const r = await gate({ DAYS: "", FAIL_ON: "", ON_ERROR: "", IGNORE: "", WATCH_FILE: "" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /last 7 days/);
});

const invalid = {
  "unknown fail-on": { FAIL_ON: "New" },
  "zero days": { DAYS: "0" },
  "negative days": { DAYS: "-5" },
  "non-numeric days": { DAYS: "week" },
  "no watchlist": { WATCH: "" },
  "only too-short watch terms": { WATCH: "ab" },
  "a missing watch file": { WATCH_FILE: "/nonexistent/kev-watch" },
  "a newline in a setting": { FAIL_ON: "x\n::warning::injected" },
};

for (const [name, env] of Object.entries(invalid)) {
  test(`${name} exits 2, even with on-error warn`, async () => {
    for (const extra of [{}, { ON_ERROR: "warn" }]) {
      const r = await gate({ ...extra, ...env });
      assert.equal(r.code, 2, r.out);
      assert.equal(r.out.match(/^::error::/gm)?.length, 1, r.out);
      assert.doesNotMatch(r.out, /^\s+at /m);
      assert.doesNotMatch(r.out, /^::warning::injected/m);
    }
  });
}

test("more than 30 days warns and checks 30", async () => {
  const r = await gate({ DAYS: "90" }, feed({ items: [item({ added: daysAgo(29) })] }));
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /^::warning::DAYS is 90/m);
});

test("an unknown on-error warns and still fails on a broken feed", async () => {
  const r = await gate({ ON_ERROR: "Warn\n::warning::injected" }, feed({ items: [] }));
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /^::warning::ON_ERROR must be/m);
  assert.doesNotMatch(r.out, /^::warning::injected/m);
});

test("an ignore entry that is not a CVE id warns and ignores nothing", async () => {
  const r = await gate({ IGNORE: "CVE-2026-1111 not reachable" });
  assert.equal(r.code, 1, r.out);
  assert.match(r.out, /^::warning::These IGNORE entries/m);
});

test("a catalogue older than the window warns that nothing new could be found", async () => {
  const old = feed({ catalogVersion: version(10), items: [item({ added: daysAgo(10) })] });
  const stuck = await gate({}, old);
  assert.equal(stuck.code, 0, stuck.out);
  assert.match(stuck.out, /^::warning::The catalogue .* older than your 7-day window/m);
  assert.doesNotMatch((await gate({ DAYS: "14" }, old)).out, /::warning::/);
});

test("a configuration error is reported even when the feed is unreachable", async () => {
  const r = await gate({ BBC_KEV_URL: await unreachable(), WATCH: "ab", ON_ERROR: "warn" });
  assert.equal(r.code, 2, r.out);
});

const broken = {
  "a stale feed": feed({ catalogVersion: version(31) }),
  "an empty feed": feed({ items: [] }),
  "an unavailable feed": feed({ catalogVersion: "unavailable" }),
  "a null response": "null",
  "a missing catalogVersion": feed({ catalogVersion: undefined }),
  "an impossible catalogVersion date": feed({ catalogVersion: "2999.02.30" }),
  "a newline-bearing catalogVersion": feed({ catalogVersion: `${version(0)}\n::warning::injected` }),
  "a response that is not JSON": "x\n::warning::injected",
  "an item without a CVE id": feed({ items: [item(), item({ cve: undefined })] }),
  "an item with a bad date": feed({ items: [item({ added: "yesterday" })] }),
  "an item with an empty vendor": feed({ items: [item({ vendor: "" })] }),
  "an item without a ransomware flag": feed({ items: [item({ ransomware: undefined })] }),
};

for (const [name, served] of Object.entries(broken)) {
  test(`${name} exits 2 without injecting output`, async () => {
    const r = await gate({ WATCH: "nginx" }, served);
    assert.equal(r.code, 2, r.out);
    assert.match(r.out, /^::error::.*could not read the feed/);
    assert.doesNotMatch(r.out, /^\s*::warning/m);
  });
}

test("a feed exactly 30 days old is still accepted", async () => {
  const r = await gate({ WATCH: "nginx" }, feed({ catalogVersion: version(30) }));
  assert.equal(r.code, 0, r.out);
});

test("an unreachable feed fails by default and only warns with on-error warn", async () => {
  const BBC_KEV_URL = await unreachable();
  assert.equal((await gate({ BBC_KEV_URL })).code, 2);
  const r = await gate({ BBC_KEV_URL, ON_ERROR: "warn" });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /^::warning::/);
});

test("lists take comments per line, then commas", async () => {
  const WATCH_FILE = file("watch", "# our stack, apache\r\nnginx, openssh # web, postgres\r\n  # redis\r\nC# compiler # the language\n");
  const r = await gate({ WATCH: "fortinet # edge, cisco", WATCH_FILE, IGNORE: "CVE-2026-1111, CVE-2026-2222 # both accepted, for now" });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /Watching: fortinet, nginx, openssh, C# compiler$/m);
});

test("fail-on ransomware fails only for ransomware-linked flaws", async () => {
  const known = await gate({ FAIL_ON: "ransomware" }, feed({ items: [item({ ransomware: "Known" })] }));
  assert.equal(known.code, 1, known.out);
  const unknown = await gate({ FAIL_ON: "ransomware" });
  assert.equal(unknown.code, 0, unknown.out);
  assert.match(unknown.out, /1 match\(es\)/);
});

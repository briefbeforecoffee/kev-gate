#!/usr/bin/env node
// CI gate: fail the build when a newly exploited flaw matches your stack.
// Env: WATCH and WATCH_FILE (vendor/product terms), DAYS (1-30, default 7),
//      FAIL_ON (new|ransomware|never, default new), IGNORE (CVE ids to accept), ON_ERROR (fail|warn, default fail)
// Lists: one entry per line with an optional "# reason"; comma lists also work.
// Exit: 0 pass, 1 a matching flaw failed the gate, 2 could not check (bad configuration or unusable feed).
import { readFileSync, appendFileSync } from "node:fs";
import { recent, match, sinceDate, addedWithin, isRansomware, line, MAX_DAYS, MIN_TERM_LENGTH } from "./core.mjs";

const md = (s) => String(s ?? "").replace(/[^A-Za-z0-9 .,()\-_/:]/g, ""); // feed text is untrusted: keep step summaries plain
// A # at line start or after a space begins a comment, so "C#" survives.
const list = (s) => String(s || "").split(/[\r\n]+/).flatMap((l) => l.replace(/(^|\s)#.*/, "").split(",")).map((x) => x.trim()).filter(Boolean);
// A setting that could let a flaw through exits 2, whatever ON_ERROR says; one with a safe fallback only warns.
const warn = (msg) => console.log("::warning::" + msg);
const die = (msg) => { console.error("::error::" + msg); process.exit(2); };
let terms = list(process.env.WATCH);
if (process.env.WATCH_FILE) {
  try { terms = terms.concat(list(readFileSync(process.env.WATCH_FILE, "utf8"))); }
  catch (e) { die(`Cannot read WATCH_FILE ${JSON.stringify(process.env.WATCH_FILE)} (${e.code})`); }
}
const daysIn = process.env.DAYS || "7";
let days = Number(daysIn);
if (!(days >= 1)) die(`DAYS must be a number from 1 to ${MAX_DAYS}, not ${JSON.stringify(daysIn)}`);
if (days > MAX_DAYS) { warn(`DAYS is ${days}, but the feed holds ${MAX_DAYS} days. Checking the last ${MAX_DAYS}.`); days = MAX_DAYS; }
const failOn = process.env.FAIL_ON || "new";
if (!["new", "ransomware", "never"].includes(failOn)) die(`FAIL_ON must be new, ransomware or never, not ${JSON.stringify(failOn)}`);
const onError = process.env.ON_ERROR || "fail";
if (!["fail", "warn"].includes(onError)) warn(`ON_ERROR must be fail or warn, not ${JSON.stringify(onError)}. Using fail.`);
const ignored = list(process.env.IGNORE);
const notCve = ignored.filter((x) => !/^CVE-\d{4}-\d{4,}$/i.test(x));
if (notCve.length) warn(`These IGNORE entries are not CVE ids and have no effect: ${JSON.stringify(notCve)}. Put one CVE per line, with any reason after a #.`);
const ignore = new Set(ignored.map((x) => x.toUpperCase()));

if (!terms.length) die("No watchlist. Set WATCH or WATCH_FILE (vendor/product names).");
const short = terms.filter((t) => t.length < MIN_TERM_LENGTH);
if (short.length) warn(`Watch terms under ${MIN_TERM_LENGTH} characters match too much and were ignored: ${short.join(", ")}`);
terms = terms.filter((t) => t.length >= MIN_TERM_LENGTH);
if (!terms.length) die("No usable watch terms.");

let feed;
try { feed = await recent(); }
catch (e) {
  // A JSON parse error quotes the response body, so flatten it to one line.
  const msg = `Exploited-flaw gate could not read the feed: ${e.message}`.replace(/[\u0000-\u001f\u007f]+/g, " ");
  if (onError === "warn") { warn(msg); process.exit(0); }
  die(msg);
}
const { items, catalogVersion } = feed;
if (catalogVersion.replaceAll(".", "-") < sinceDate(days)) warn(`The catalogue (${catalogVersion}) is older than your ${days}-day window, so this run could not find anything new. CISA may have added nothing, or the feed may be stuck.`);
const hits = match(addedWithin(items, days), terms).filter((i) => !ignore.has(i.cve.toUpperCase()));
console.log(`Brief Before Coffee exploited-flaw gate: ${hits.length} match(es) in the last ${days} days (catalogue ${catalogVersion}). Watching: ${terms.join(", ")}`);
hits.forEach((i) => console.log("  " + line(i)));
if (hits.length) console.log("Matching is by name only. Check your version against each advisory, then fix it, or add the CVE to `ignore` on its own line with a `# reason`.\nPlain-English context: https://briefbeforecoffee.com/exploited");

const fail = failOn !== "never" && hits.some((i) => failOn === "new" || isRansomware(i));
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,
  `### Exploited-flaw gate: ${hits.length ? "⚠️ " + hits.length + " match(es)" : "✅ clean"}\n` + hits.map((i) => `- \`${md(i.cve)}\` ${md(i.vendor)} ${md(i.product)} (added ${md(i.added)})${/^https:\/\//.test(i.advisory || "") ? ` [advisory](<${encodeURI(i.advisory)}>)` : ""}`).join("\n") + "\n\nFeed by [Brief Before Coffee](https://briefbeforecoffee.com)\n");
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `count=${hits.length}\n`);
process.exit(fail ? 1 : 0);

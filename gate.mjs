#!/usr/bin/env node
// CI gate: fail the build when a newly exploited flaw matches your stack.
// Env: WATCH (comma/newline terms), WATCH_FILE (one term per line, # comments), DAYS (default 7),
//      FAIL_ON (new|ransomware|never, default new), IGNORE (CVE ids to accept, comma list)
import { readFileSync, appendFileSync } from "node:fs";
import { recent, match, sinceDate, line } from "./core.mjs";

const list = (s) => String(s || "").split(/[,\n]/).map((x) => x.trim()).filter((x) => x && !x.startsWith("#"));
let terms = list(process.env.WATCH);
if (process.env.WATCH_FILE) terms = terms.concat(list(readFileSync(process.env.WATCH_FILE, "utf8")));
const days = Math.min(Math.max(Number(process.env.DAYS) || 7, 1), 30);
const failOn = process.env.FAIL_ON || "new";
const ignore = new Set(list(process.env.IGNORE).map((x) => x.toUpperCase()));

if (!terms.length) { console.error("No watchlist. Set WATCH or WATCH_FILE (vendor/product names)."); process.exit(2); }

const { items, catalogVersion } = await recent();
const hits = match(items.filter((i) => i.added >= sinceDate(days)), terms).filter((i) => !ignore.has(i.cve.toUpperCase()));
console.log(`Brief Before Coffee exploited-flaw gate: ${hits.length} match(es) in the last ${days} days (catalogue ${catalogVersion}). Watching: ${terms.join(", ")}`);
hits.forEach((i) => console.log("  " + line(i)));
if (hits.length) console.log("Matching is by name only. Check your version against each advisory, then fix it or add the CVE to `ignore` with a reason.\nPlain-English context: https://briefbeforecoffee.com/exploited");

const fail = failOn !== "never" && hits.some((i) => failOn === "new" || i.ransomware === "Known");
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY,
  `### Exploited-flaw gate: ${hits.length ? "⚠️ " + hits.length + " match(es)" : "✅ clean"}\n` + hits.map((i) => `- \`${i.cve}\` ${i.vendor} ${i.product} (added ${i.added}) [advisory](${i.advisory})`).join("\n") + "\n\nFeed by [Brief Before Coffee](https://briefbeforecoffee.com)\n");
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `count=${hits.length}\n`);
process.exit(fail ? 1 : 0);

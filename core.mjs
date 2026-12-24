// Shared helpers: fetch the Brief Before Coffee exploited-flaw feed, match items to a watchlist.
export const FEED = process.env.BBC_KEV_URL || "https://briefbeforecoffee.com/api/v1/exploited";
export const CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const UA = "brief-before-coffee-kev-tools/1.0";

const cache = new Map(); // url -> { at, data }; 5 minutes, so an agent session does not re-download
async function getJson(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < 300000) return hit.data;
  const r = await fetch(url, { headers: { "user-agent": UA, accept: "application/json" }, signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(`${url} returned HTTP ${r.status}`);
  const data = await r.json();
  cache.set(url, { at: Date.now(), data });
  return data;
}

const is = (v, re) => typeof v === "string" && re.test(v);
const validItem = (i) => is(i?.cve, /^CVE-\d{4}-\d{4,}$/) && is(i.added, /^\d{4}-\d{2}-\d{2}$/) &&
  ["vendor", "product", "name", "ransomware"].every((k) => typeof i[k] === "string" && i[k]);

/** Last 30 days of exploited flaws from the Brief Before Coffee feed. */
export async function recent() {
  const d = await getJson(FEED);
  // A feed that could not read its source must never look like "no flaws found".
  if (!Array.isArray(d?.items) || !d.items.length || d.catalogVersion === "unavailable") throw new Error("the feed has no data right now (upstream unavailable)");
  // Never echo catalogVersion before it matches the format: untrusted text could inject workflow commands.
  const date = is(d.catalogVersion, /^\d{4}\.\d{2}\.\d{2}$/) ? d.catalogVersion.replaceAll(".", "-") : "";
  if (!date || isNaN(Date.parse(date)) || new Date(date).toISOString().slice(0, 10) !== date) throw new Error("the feed's catalogVersion is not a YYYY.MM.DD date");
  // CISA has never gone 30 days without an addition (longest gap 26), so anything older is a stuck feed.
  if (date < sinceDate(30)) throw new Error(`the feed is stale (catalogue ${d.catalogVersion} is more than 30 days old)`);
  const bad = d.items.filter((i) => !validItem(i)).length;
  if (bad) throw new Error(`the feed has ${bad} malformed item(s)`);
  return { catalogVersion: d.catalogVersion, days: d.days, items: d.items };
}

/** Whole CISA catalogue (older entries), normalised to the same shape as the feed. */
export async function fullCatalogue() {
  const d = await getJson(CISA);
  // An empty, cut-short or partly unreadable catalogue must never look like "not on the list".
  if (!Array.isArray(d?.vulnerabilities) || !d.vulnerabilities.length || d.count !== d.vulnerabilities.length || d.vulnerabilities.some((v) => !/^CVE-\d{4}-\d{4,}$/i.test(v?.cveID))) throw new Error("the CISA catalogue has no usable data right now");
  return d.vulnerabilities.map((v) => ({
    cve: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName,
    added: v.dateAdded, due: v.dueDate, ransomware: v.knownRansomwareCampaignUse,
    advisory: (String(v.notes || "").match(/https?:\/\/[^\s;]+/) || [""])[0],
  }));
}

export const addedWithin = (items, days, now) => items.filter((i) => i.added >= sinceDate(days, now));

export const MAX_DAYS = 30; // the feed holds 30 days
export const clampDays = (days, fallback) => Math.min(Math.max(Number(days) || fallback, 1), MAX_DAYS);

export const MIN_TERM_LENGTH = 3; // shorter watch terms match too much; callers report them as not checked

export function sinceDate(days, now = new Date()) {
  return new Date(now.getTime() - days * 86400000).toISOString().slice(0, 10);
}

/** Keep items matching any term (case-insensitive, in vendor, product, name) or CVE id.
 *  A term must start a word ("ios" skips "BIOS") but may end inside one ("log4j" finds "Log4j2").
 *  A capital after a lowercase letter also starts a word ("ssl" finds "OpenSSL");
 *  a term starting with punctuation (".net") matches anywhere. */
export function match(items, terms = [], cves = []) {
  const t = terms.map((s) => s.trim().toLowerCase()).filter(Boolean);
  const c = new Set(cves.map((s) => s.trim().toUpperCase()).filter(Boolean));
  if (!t.length && !c.size) return items;
  const patterns = t.map((x) => new RegExp(
    (/^[\p{L}\p{N}]/u.test(x) ? "(?<![\\p{L}\\p{N}])" : "") + x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "u")); // terms are literal text
  return items.filter((i) => {
    const text = `${i.vendor} ${i.product} ${i.name}`;
    const split = text.replace(/(\p{Ll})(?=\p{Lu})/gu, "$1 ");
    return c.has(i.cve.toUpperCase()) || patterns.some((p) => p.test(text.toLowerCase()) || p.test(split.toLowerCase()));
  });
}

export const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").slice(0, 300); // feed text is untrusted: one line, no control characters

export const isRansomware = (i) => i.ransomware === "Known";

export function line(i) {
  i = Object.fromEntries(Object.entries(i).map(([k, v]) => [k, clean(v)]));
  return `${i.cve} | ${i.vendor} ${i.product} | added ${i.added}, fix due ${i.due}` +
    `${isRansomware(i) ? " | used in ransomware" : ""}${i.advisory ? ` | fix: ${i.advisory}` : ""}`;
}

// Shared helpers: fetch the Brief Before Coffee exploited-flaw feed, match items to a watchlist.
export const FEED = process.env.BBC_KEV_URL || "https://briefbeforecoffee.com/api/v1/exploited";
export const CISA = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const UA = "brief-before-coffee-kev-tools/1.0";

async function getJson(url) {
  const r = await fetch(url, { headers: { "user-agent": UA, accept: "application/json" } });
  if (!r.ok) throw new Error(`${url} returned HTTP ${r.status}`);
  return r.json();
}

/** Last 30 days of exploited flaws from the Brief Before Coffee feed. */
export async function recent() {
  const d = await getJson(FEED);
  return { catalogVersion: d.catalogVersion, days: d.days, items: d.items || [] };
}

/** Whole CISA catalogue (older entries), normalised to the same shape as the feed. */
export async function fullCatalogue() {
  const d = await getJson(CISA);
  return d.vulnerabilities.map((v) => ({
    cve: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName,
    added: v.dateAdded, due: v.dueDate, ransomware: v.knownRansomwareCampaignUse,
    advisory: (String(v.notes || "").match(/https?:\/\/[^\s;]+/) || [""])[0],
  }));
}

export function sinceDate(days, now = new Date()) {
  return new Date(now.getTime() - days * 86400000).toISOString().slice(0, 10);
}

/** Keep items matching any term (case-insensitive substring of vendor, product, name) or CVE id. */
export function match(items, terms = [], cves = []) {
  const t = terms.map((s) => s.trim().toLowerCase()).filter(Boolean);
  const c = new Set(cves.map((s) => s.trim().toUpperCase()).filter(Boolean));
  if (!t.length && !c.size) return items;
  return items.filter((i) =>
    c.has(i.cve.toUpperCase()) ||
    t.some((x) => `${i.vendor} ${i.product} ${i.name}`.toLowerCase().includes(x)));
}

export function line(i) {
  return `${i.cve} | ${i.vendor} ${i.product} | added ${i.added}, fix due ${i.due}` +
    `${i.ransomware === "Known" ? " | used in ransomware" : ""}${i.advisory ? ` | fix: ${i.advisory}` : ""}`;
}

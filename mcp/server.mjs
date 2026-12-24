#!/usr/bin/env node
// Brief Before Coffee exploited-flaw MCP server (stdio, zero dependencies, Node 18+).
import { createInterface } from "node:readline";
import { recent, fullCatalogue, match, sinceDate, line } from "../core.mjs";

const TOOLS = [
  {
    name: "recent_exploited_flaws",
    description: "List vulnerabilities that attackers are actively exploiting (CISA Known Exploited Vulnerabilities), newest first. Optionally filter by days, vendor or product keyword.",
    inputSchema: { type: "object", properties: {
      days: { type: "number", description: "Look back this many days (1-30, default 7)" },
      keyword: { type: "string", description: "Vendor or product keyword, e.g. 'cisco' or 'fortinet'" },
      ransomware_only: { type: "boolean", description: "Only flaws known to be used in ransomware" } } },
  },
  {
    name: "check_stack",
    description: "Given the vendors/products a project uses, report any actively exploited flaws added in the last N days that match. Use before a release or when asked 'am I affected?'.",
    inputSchema: { type: "object", required: ["products"], properties: {
      products: { type: "array", items: { type: "string" }, description: "Vendor or product names, e.g. ['openssh','apache','fortinet']" },
      days: { type: "number", description: "Look back this many days (default 30)" } } },
  },
  {
    name: "lookup_cve",
    description: "Check whether a specific CVE id is on the exploited list, and get its fix deadline and vendor advisory link. Searches the full CISA catalogue, not just the last 30 days.",
    inputSchema: { type: "object", required: ["cve"], properties: { cve: { type: "string", description: "e.g. CVE-2026-12345" } } },
  },
];

const text = (s) => ({ content: [{ type: "text", text: s }] });

const strs = (v) => (Array.isArray(v) ? v : typeof v === "string" ? v.split(",") : []).filter((x) => typeof x === "string").slice(0, 50);

async function call(name, a = {}) {
  if (a === null || typeof a !== "object") a = {};
  if (name === "recent_exploited_flaws") {
    const days = Math.min(Math.max(Number(a.days) || 7, 1), 30);
    const { items, catalogVersion } = await recent();
    let r = items.filter((i) => i.added >= sinceDate(days));
    r = match(r, strs(a.keyword));
    if (a.ransomware_only) r = r.filter((i) => i.ransomware === "Known");
    r.sort((x, y) => y.added.localeCompare(x.added));
    return text(`${r.length} exploited flaw(s) in the last ${days} days (catalogue ${catalogVersion}). Source: Brief Before Coffee, https://briefbeforecoffee.com/exploited\n` + r.map(line).join("\n"));
  }
  if (name === "check_stack") {
    const days = Math.min(Math.max(Number(a.days) || 30, 1), 30);
    const { items } = await recent();
    const terms = strs(a.products).filter((t) => t.trim().length >= 3);
    if (!terms.length) return text("Give at least one vendor or product name of 3+ characters, e.g. [\"openssh\", \"fortinet\"].");
    const r = match(items.filter((i) => i.added >= sinceDate(days)), terms);
    return text(r.length
      ? `${r.length} possible match(es). Confirm your version against each vendor advisory before acting; matching is by name only.\n` + r.map(line).join("\n") + "\nPlain-English weekly round-up: https://briefbeforecoffee.com"
      : `No actively exploited flaws matching ${JSON.stringify(strs(a.products))} were added in the last ${days} days.`);
  }
  if (name === "lookup_cve") {
    const id = String(a.cve || "").trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return text("That does not look like a CVE id (expected CVE-YYYY-NNNN).");
    let all, note = "";
    try { all = await fullCatalogue(); } catch { all = (await recent()).items; note = " (CISA full catalogue unreachable; searched the last 30 days only)"; }
    const hit = match(all, [], [id]);
    return text(hit.length ? hit.map(line).join("\n") : `${id} is not on the CISA Known Exploited Vulnerabilities list${note}. That is not proof it is safe to ignore.`);
  }
  throw new Error(`Unknown tool ${name}`);
}

const send = (m) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");

createInterface({ input: process.stdin }).on("line", async (l) => {
  if (!l.trim()) return;
  let m; try { m = JSON.parse(l); } catch { return send({ id: null, error: { code: -32700, message: "Parse error" } }); }
  const { id, method, params } = m;
  if (id === undefined) return; // notification
  try {
    if (method === "initialize") return send({ id, result: { protocolVersion: params?.protocolVersion || "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "brief-before-coffee-kev", version: "1.0.0" } } });
    if (method === "ping") return send({ id, result: {} });
    if (method === "tools/list") return send({ id, result: { tools: TOOLS } });
    if (method === "tools/call") {
      try { return send({ id, result: await call(params.name, params.arguments) }); }
      catch (e) { return send({ id, result: { ...text(`Error: ${e.message}`), isError: true } }); }
    }
    send({ id, error: { code: -32601, message: `Method not found: ${method}` } });
  } catch (e) { send({ id, error: { code: -32603, message: e.message } }); }
});

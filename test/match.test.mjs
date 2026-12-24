import { test } from "node:test";
import assert from "node:assert/strict";
import { match } from "../core.mjs";

const item = (product, extra = {}) => ({ cve: "CVE-2024-0001", vendor: "Acme", product, name: "Flaw", ...extra });
const found = (term, product) => match([item(product)], [term]).length === 1;

test("a term does not match in the middle of a word", () => {
  assert.equal(found("ios", "BIOS"), false);
  assert.equal(found("ios", "FortiOS"), false);
});

test("a capital after a lowercase letter starts a word", () => {
  assert.equal(found("ssl", "OpenSSL"), true);
  assert.equal(found("php", "ThinkPHP"), true);
  assert.equal(found("openssl", "OpenSSL"), true);
});

test("a term matches at the start of the text, after a space or after punctuation", () => {
  assert.equal(match([item("Flaw", { vendor: "iOS" })], ["ios"]).length, 1);
  assert.equal(found("ios", "Apple iOS"), true);
  assert.equal(found("ios", "iPadOS/iOS"), true);
  assert.equal(found("ssl", "(SSL VPN)"), true);
});

test("a term may end in the middle of a word", () => {
  assert.equal(found("log4j", "Log4j2"), true);
});

test("a later word-start occurrence is found after a mid-word one", () => {
  assert.equal(found("ios", "BIOS for iOS"), true);
});

test("letters and digits outside ASCII count as part of a word", () => {
  assert.equal(found("ios", "éios"), false);
  assert.equal(found("ios", "𝐀ios"), false);
  assert.equal(found("ios", "4ios"), false);
  assert.equal(found("écran", "Grand Écran"), true);
});

test("a term starting with punctuation matches anywhere", () => {
  assert.equal(found(".net", "ASP.NET"), true);
});

test("terms are literal text, not regular expressions", () => {
  assert.equal(found("c++", "Visual C++"), true);
  assert.equal(found("c++", "Ccc"), false);
  assert.equal(found("node.js", "Node.js"), true);
  assert.equal(found("node.js", "Nodexjs"), false);
  assert.equal(found(".*", "Anything"), false);
  assert.equal(found("(x", "Product (x86)"), true);
  assert.doesNotThrow(() => match([item("x")], ["^$.*+?()[]{}|\\-/"]));
});

test("terms are trimmed and case-insensitive", () => {
  assert.equal(found("  OpenSSH ", "openssh"), true);
});

test("vendor, product and name are all searched", () => {
  const items = [item("p", { vendor: "Zeta" }), item("Zeta"), item("p", { name: "Zeta flaw" }), item("p")];
  assert.deepEqual(match(items, ["zeta"]), items.slice(0, 3));
});

test("any one of several terms is enough", () => {
  assert.equal(match([item("nginx")], ["openssh", "nginx"]).length, 1);
});

test("a CVE id matches regardless of case and surrounding space, with or without terms", () => {
  const items = [item("p"), item("p", { cve: "CVE-2024-0002" })];
  assert.deepEqual(match(items, [], [" cve-2024-0002 "]), [items[1]]);
  assert.deepEqual(match(items, ["nothing"], ["CVE-2024-0001"]), [items[0]]);
});

test("a partial CVE id does not match", () => {
  assert.deepEqual(match([item("p")], [], ["CVE-2024-000"]), []);
});

test("no terms or CVE ids returns every item", () => {
  const items = [item("a"), item("b")];
  assert.equal(match(items), items);
  assert.equal(match(items, ["  ", ""], [" "]), items);
});

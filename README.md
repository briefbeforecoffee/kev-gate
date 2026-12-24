# kev-gate: free exploited-flaw tools

Fail your build, or ask your coding agent, when a vulnerability attackers are **actively exploiting right now** matches your stack. Data: CISA's Known Exploited Vulnerabilities catalogue, served as a free JSON API by [Brief Before Coffee](https://briefbeforecoffee.com/api). No key, no sign-up.

## GitHub Action

`v1` follows the latest 1.x release; exact tags such as `v1.0.2` do not move.

```yaml
- uses: briefbeforecoffee/kev-gate@v1.0.2
  with:
    watch: "openssh, nginx, fortinet"   # or watch-file: .kev-watch (one name per line)
    days: 7                             # look back 1-30 days
    fail-on: new                        # new | ransomware | never
    ignore: |                           # CVEs you have assessed and accepted, one per line
      CVE-2026-0000  # why it does not affect us
    on-error: fail                      # fail (default) or warn if the feed is unreachable
```

The step fails when a matching flaw was added in the window and writes a summary on the run page. See `examples/exploited-flaw-gate.yml`.

`watch`, `watch-file` and `ignore` take one entry per line with an optional `# reason`; comma lists also work. The gate exits 0 on a pass, 1 when a matching flaw fails it, and 2 when it could not check (a setting it cannot safely interpret, or an unreachable, stale or malformed feed, which `on-error: warn` downgrades to a warning). It also warns when the catalogue is older than your `days` window, because then it cannot find anything new.

## MCP server (coding agents)

Needs Node 18+. Add to your MCP client config:

```json
{ "mcpServers": { "brief-before-coffee": { "command": "npx", "args": ["-y", "-p", "kev-gate@1.0.2", "kev-gate-mcp"] } } }
```

Tools: `recent_exploited_flaws`, `check_stack`, `lookup_cve`. Try: "Check my stack (openssh, nginx, fortinet) against the exploited-flaw list and tell me what to patch first."

## The API

`GET https://briefbeforecoffee.com/api/v1/exploited?days=7&vendor=fortinet` (rolling 30 days, refreshed hourly; `&limit=50` paginates with a `next` link; `&include=advice` adds a ready-made agent prompt per flaw) returns `{catalogVersion, days, count, items[]}` with `cve, vendor, product, name, added, due, ransomware, advisory`. v1 is stable; docs and versioning promise: https://briefbeforecoffee.com/api

## Security notes

- No dependencies, no install scripts. Pin the Action to a full commit SHA if your policy requires it.
- Feed text is treated as untrusted: it is stripped of control characters before being shown, and the Action never executes it. MCP replies also label feed rows as data rather than instructions, which reduces but does not prevent prompt injection.
- Watch terms under 3 characters are ignored (they match far too much). The MCP `check_stack` tool names them as not checked, and refuses more than 50 products instead of dropping some.

## Limits, honestly

- Matching is by vendor/product **name**, not your exact version. A hit means "look now", then fix it or add the CVE to `ignore`. For exact version matching use Dependabot, OSV-Scanner or similar. A term must start a word, and a capital after a lowercase letter counts as a start: `log4j` finds Log4j2 and `ssl` finds OpenSSL, but `ios` does not find BIOS or FortiOS, so list `fortios` if you use it. Terms like `.net` that start with punctuation match anywhere.
- The feed holds the last 30 days; `lookup_cve` checks CISA's full catalogue directly.
- General information, not security advice. MIT licence, no warranty.

Plain-English weekly round-up of what to patch first: https://briefbeforecoffee.com

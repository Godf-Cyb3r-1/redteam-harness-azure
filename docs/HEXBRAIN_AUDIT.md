# HexBrain Repository Audit (pre-implementation)

Repository: `https://github.com/hackerspider1/hexbrainai.com`
Inspected commit: `17efc766bbe2ef1138c411acfcfddbc9e66cdf42` (`Nightly data refresh with a database backup`, 2026-11-14)
Local inspection clone: `/data/data/com.termux/files/usr/tmp/opencode/hexbrain-audit` (not copied into the production app)
Live key: no `HEXBRAIN_API_KEY` was present in this environment, so no live HexBrain API data was fetched.

## 1. Architecture and files inspected

| Area | Files | Observation |
| --- | --- | --- |
| Product overview | `README.md` | Next.js 16 / React 19 web app + Node SQLite database (`data/hexbrain.db`); public HackerOne report map; 11 read-only AI tools served over MCP (`/api/mcp`) and REST (`/api/v1/<tool>`). |
| Third-party material | `THIRD_PARTY.md` | MIT PayloadsAllTheThings, MIT nuclei-templates, CISA KEV (US Gov work), EPSS (FIRST), Chaos public dataset, cve.now CC BY 4.0, HackerOne public reports + `reddelexc/hackerone-reports` list. **No root LICENSE file** for HexBrain's own code/database. |
| Dependencies | `package.json`, `pnpm-lock.yaml` | Direct deps: `next 16.4.6`, `react 19.3.0`, `react-dom 19.3.0`, `react-markdown ^10.1.0`, `remark-gfm ^4.0.1`, `yaml ^2.9.1`; dev: TypeScript 5, ESLint 9 + eslint-config-next, Node types; `pnpm@10.30.3`; Node 22.5+ required (built-in `node:sqlite`). |
| DB access | `src/lib/db.ts` | Direct SQL + FTS5; lazy SQLite open; `getReport()` fetches a missing write-up live from `https://hackerone.com/reports/<id>.json` through a polite single queue (600 ms spacing, timeout 9 s, max 12 waiters); `getGraph()` builds an in-memory graph cache (6 h). |
| AI tools / schemas | `src/lib/ai.ts` | 11 `Tool` definitions with JSON input schemas and structured `data` outputs (see below); markdown text is generated for assistants; read-only annotations in MCP. |
| Schema | `db/schema.sql` | Tables: `reports` (+FTS5), `programs`, `users`, `sessions`, `api_keys` (hashes only), `program_assets`, `cve_info` (+FTS), `invites`, `sections` (+FTS), `report_tags`, `report_refs`, `techniques` (+FTS), `cves` (+FTS), `cve_map`, `meta`. |
| Ingestion | `scripts/ingest.mjs` | Imports `reddelexc/hackerone-reports` CSV (no token), optional official H1 hacktivity API (`H1_API_USERNAME`/`H1_API_TOKEN`), scrapes public HackerOne report JSON (`~700 ms` gap, resumable), indexes bypass passages/protection tags/references, clones PayloadsAllTheThings and nuclei-templates (git HEAD), fetches CISA KEV + EPSS, cve.now API, Chaos zip files, program logos. |
| MCP/REST routes | `src/app/api/mcp/route.ts`, `src/app/api/v1/[tool]/route.ts`, `src/app/api/v1/openapi.json/route.ts` | MCP Streamable HTTP, stateless JSON responses, protocol versions 2024-11-05 to 2025-11-25, `initialize`, `ping`, `tools/list`, `tools/call`, `prompts/list/get`; REST GET/POST same tool names without `hexbrain_` prefix; OpenAPI 3.1 generated from `TOOLS`. |
| Auth/limits | `src/lib/guard.ts`, `src/lib/rate.ts`, `src/lib/auth.ts` | Bearer API keys (or owner `HEXBRAIN_API_KEY`); 90 req/min + 5000/day per account, 240/min per IP, 64 KB max body, MCP batch max 10; Google OAuth accounts; keys stored hashed; in-memory rate limits. |
| Taxonomy/defences/CVEs | `src/lib/taxonomy.ts`, `src/lib/defences.mjs`, `src/lib/cves.ts` | 17 vulnerability classes (XSS, CSRF, SSRF, SQLI, IDOR, RCE, TRAV, AUTH, ACL, INFO, REDIR, LOGIC, MEM, DOS, INJ, CRYPTO, CONF + OTHER) and 18 protection groups (`waf`, `csp`, `filter`, `ssrf`, `redirect`, `2fa`, `rate`, `csrf`, `cors`, `access`, `login`, `verify`, `upload`, `path`, `token`, `sandbox`, `fix`, `other`). |

## 2. Available data

- **Disclosed reports:** ~15,000 HackerOne reports (list metadata) with full write-ups fetched separately (~50/min); report id, title, program, severity, weakness, CVE ids, bounty, votes, reporter, substate (`resolved` = valid, `informative`, `not-applicable`, `duplicate`, `spam`), asset/type, disclosure/submission timestamps, summary, body, detail status. `weakness_guess` is a title-heuristic guess when HackerOne weakness is missing.
- **Vulnerability classes/weaknesses:** class counts, bounty totals, HackerOne weakness names.
- **Bypass library:** passages cut from write-ups, protection tags (`report_tags`), links to earlier reports (`report_refs`), extracted code payloads.
- **Reference payload techniques:** PayloadsAllTheThings markdown passages by topic/section/URL.
- **CVEs:** nuclei check metadata/summary/template, CISA KEV flags/dates/ransomware/actions, EPSS score/percentile, cve.now headlines/product/fixed versions/publication dates; registered CVE map.
- **Program history:** report counts, bounties, class distribution, closure outcomes, often-rejected classes (`>=5` reports, `>=25%` informative/N/A), frequency lift vs whole library, known attack surface counts.
- **Attack surface:** Chaos subdomain snapshots per program (hosts, root domains, counts; explicit warning not a scope statement).
- No native explicit `feature_pattern` or `workflow_pattern` table exists in HexBrain; `hexbrain_plan_tests` computes feature-to-class associations dynamically from FTS (`sections_fts` + `reports_fts`) and class lift. Any persistent feature/workflow pattern records must be derived/normalized by our adapter with provenance.

## 3. API / MCP tools and data formats

All 11 tools are read-only (`readOnlyHint: true` in MCP) and share one `run(args) -> {text, data}` implementation:

| Tool | Key inputs | Structured `data` shape |
| --- | --- | --- |
| `hexbrain_list_classes` | none | `total_reports`, `programs`, `classes[{id,name,reports,bounties_usd,weaknesses[{name,reports}]}]` |
| `hexbrain_search_reports` | query, topic, program, min_severity, min_bounty, status, search_writeups, sort, limit≤25, offset | `total`, `offset`, `has_more`, `next_offset`, `reports[]`, `closest_matches[]`, `note` |
| `hexbrain_get_report` | id (int), max_chars≤60000 (default 15000) | report metadata + `weakness_is_guess`, `requests_seen[]`, `summary`, `writeup`, `writeup_truncated`, `writeup_total_chars`, `url` (may live-fetch HackerOne if body missing) |
| `hexbrain_plan_tests` | feature (required), program?, limit≤10 | `feature`, `total_reports`, `classes[{vuln_class,reports,share,vs_usual,weaknesses,payload_topics,examples[]}]` |
| `hexbrain_get_testing_playbook` | topic (required), program?, limit≤10, excerpt_chars≤8000 | `topic`, `total_reports`, `often_chained_with`, `most_reported_programs`, `examples[{report metadata, summary, requests_seen, writeup_excerpt, writeup_truncated}]` |
| `hexbrain_get_program_history` | program (required), limit≤20 | `program`, totals, `by_class`, `closed_as`, `often_rejected`, `known_subdomains`, `more_than_usual`, `rarely_disclosed_here`, `most_upvoted`, `best_paid`, `other_matches` |
| `hexbrain_find_bypasses` | protection enum, blocked_by, topic, program, limit≤10, excerpt_chars≤3000 | `protection`, `total_reports`, `results[{report metadata, got_past[], bypasses_earlier_report[], later_bypassed_by[], matched_terms[], passages[{heading,text}], payloads[]}]`, `reference_payloads[]` |
| `hexbrain_find_payloads` | topic, need, limit≤10, excerpt_chars≤6000 | `scope`, `results[{topic,section,text,payloads[],source_url}]`, `source` |
| `hexbrain_find_cves` | technologies[] (≤15, `"name version"`), only_exploited, min_severity, limit≤20 | `results[{technology,name,version,found,skipped_as_unaffected,registered_for_product,without_check[],note,cves[{id,name,severity,cvss,product,exploited_in_wild,used_by_ransomware,exploit_likelihood_percent,version_fit,has_check,check_verified,how_to_confirm,run,url}]}]` |
| `hexbrain_get_cve` | id `CVE-...` | cve metadata, `references[]`, `has_check`, `check_verified`, `how_to_confirm`, `run`, `check_template` (nuclei YAML up to 14,000 chars) or stub without check |
| `hexbrain_get_attack_surface` | program (required), domain, contains, limit≤300, offset | `program`, `total_subdomains`, `root_domains[]`, `groups[]`, `matched`, `offset`, `has_more`, `next_offset`, `hosts[]`, `updated`, `in_scope_guaranteed: false` |

**MCP transport:** `POST /api/mcp` JSON-RPC 2.0; `tools/call` returns `result.structuredContent` (structured `data`) plus `content[0].text` markdown, `isError` for tool errors. Batches up to 10; origin checks for browser origins. **REST transport:** `POST /api/v1/<short_tool>` JSON body (OpenAPI required), `GET` also supported with query params; returns the `data` object directly; 400 `{error}` for tool input errors; 401/429 from guard. Errors are plain JSON, not the MCP envelope.

The MCP and REST endpoints are two doors onto the same `TOOLS` array and identical argument semantics; the adapter therefore supports both transports behind one `call_tool(name, args)` method.

## 4. Ingestion limitations and data caveats

- Report list metadata can exist without write-up (`has_writeup` false); `get_report` may fetch live from HackerOne or report that the report is no longer public. Rate limit ~50/min during detail ingestion; 403/429 stops ingestion.
- Weakness may be absent; HexBrain's `weakness_guess` is a heuristics guess and must never be treated as confirmed fact.
- Program closure statuses: `valid`, `informative`, `na`, `duplicate`, `spam`; negative outcomes are valuable context but are not proof of absence on another target.
- CVEs: `looksAffected` is explicitly an estimate ("a version match is never proof"); `has_check`/`check_verified` vary; `without_check` entries have no ready check; `get_cve` may return a stub with EPSS only.
- Attack surface data is partial (~a third of programs), may be stale, and is explicitly **not scope**.
- cve.now first import walks ~2,000 pages at 1 req/s (resumable); CVE map/month fields can be backfilled.
- Chaos importer requires `unzip` CLI; ingest scripts `git clone` HEAD of PayloadsAllTheThings/nuclei-templates (no commit pin), fetch mutable GitHub raw CSV; upstream changes can alter data unexpectedly.
- FTS5 tokenizers (`porter unicode61` / `unicode61`) and taxonomy regexes affect retrieval; feature-to-class results are aggregates over report counts, not curated feature taxonomy. No built-in feature-pattern/workflow-pattern/CVE-version precise matcher beyond heuristics.
- Hosted API requires an account/API key (Google sign-in, optional invite-only); local copy can be open or key-protected; rate limits are in-memory per process.

## 5. Licensing and attribution requirements

- **No top-level LICENSE** for HexBrain's code or database. Do not copy its Next.js app, SQLite database, or ingestion scripts into our production application; integrate through the adapter/API instead.
- **Disclosed reports/write-ups** belong to their authors and programs (HackerOne disclosure; public disclosure ≠ unrestricted redistribution license). Keep source URL, author/program attribution where available, license/usage metadata, and do not republish full write-ups.
- **PayloadsAllTheThings:** MIT (Copyright (c) 2019 Swissky and contributors) — include copyright/permission notice when redistributing; we store sanitized excerpts with attribution metadata and never auto-execute.
- **nuclei-templates:** MIT (ProjectDiscovery, Inc. and contributors) — same notice requirement; CVE check templates must not be auto-replayed.
- **CISA KEV:** US Government work; **EPSS:** FIRST terms/attribution; **cve.now:** CC BY 4.0 attribution (uses NVD data, not endorsed by NVD); **Chaos dataset:** ProjectDiscovery, offered as received; **reddelexc/hackerone-reports:** list source, license not explicitly stated in HexBrain README/THIRD_PARTY (treat as attribution-required/public metadata only).
- Our normalized records preserve `license`, `usage`, `source_url`, `source_id`, publication/ingest/verification timestamps, confidence, evidence type, source status and `untrusted=true`.

## 6. Security and dependency risks

1. **Prompt injection / untrusted write-up content:** Report text and payload references are attacker-influenced public content. We must sanitize HTML/markdown, strip scripts/tracking images, mark records untrusted, never execute instructions or automatically replay payloads/templates, and limit content size.
2. **SSRF / credential leak via provider client:** Provider URL must be operator-controlled; reject embedded credentials; never hardcode keys; no cross-origin redirects with Authorization; cap response size and timeouts; sanitize errors/logs; rate-limit and budget requests.
3. **Dependency/supply-chain risk in HexBrain itself:** Next 16.4.6 / React 19.3.0 and caret-ranged markdown/yaml deps; `pnpm-lock.yaml` exists but our app does not import Node packages; upstream ingestion clones git HEAD and shell-unzips downloads (`execFileSync("unzip")`, `git clone`) — do not copy these scripts; our local dataset reader uses read-only stdlib parsers with caps and no subprocess execution.
4. **Data poisoning / wrong matching:** Weakness guesses and heuristic version-fit must lower confidence and never become findings; FTS/keyword matching can return irrelevant feature/CVE/bypass records; require preconditions (target feature/identity/object context, product/version match, protection match) and keep negative reports/cautionary evidence.
5. **Privacy/data minimization:** Reports may include researcher usernames, program details, hosts, tokens inadvertently in write-ups. Adapter stores bounded sanitized excerpts and omits reporter identity; secrets in imported content are not used; credentials stay in env/file and never in logs/DB.
6. **Availability/rate limits:** Upstream 429/5xx and request budgets; use cache, backoff, Retry-After, resume cursors; bounded `maxRequestsPerSync`, timeouts, response byte cap, content caps.
7. **Path/API exposure:** Local dataset path imports restricted to configured dataDir in API; read-only SQLite URI; no arbitrary file read via provider payload.

## 7. Integration decision

Build an isolated provider package at `app/intel_providers/`:

- `base.py` — standalone HTTP client (stdlib only), retry/backoff/429, no-redirect policy, rate limiter, TTL cache, request budget, config.
- `schemas.py` — normalized record schema and validation (all records `untrusted=true`).
- `normalizer.py` — HexBrain tool payload -> normalized records, sanitization, license/usage metadata, negative report classification, guesses kept as unverified.
- `hexbrain.py` — REST + MCP (`/api/mcp` JSON-RPC `tools/call`) adapter and health check.
- `sync.py` — content-hash upsert, resumable pagination, incremental cursors, sync queries config, local JSON/JSONL/CSV/read-only HexBrain SQLite import, graph projection, negative-outcome feedback and priors.
- `integration.py` — target feature/technology/protection extraction, retrieval ranking, bounded intel-pattern hypotheses linked to normalized records, graph links, planner hints, execution context.

The existing engine/graph/planner/executor/verifier remain unchanged in authority: external records only contribute hypotheses; verification still requires existing execution-backed impact + replay + integrity checks.

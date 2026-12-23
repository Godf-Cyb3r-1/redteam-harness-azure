# BugBounty-Skills - Complete Coverage Map

Every skill folder in this repository, grouped by theme. Each row links to the folder; open its `SKILL.md` for the methodology. For routing by engagement mode, target type, or bug class, start at [SKILL.md](SKILL.md).

**Total folders indexed: 119**

## Authentication & Access Control

| Folder | Focus |
| :--- | :--- |
| [2fa-multi-factor-bypass](./2fa-multi-factor-bypass) | Bypassing MFA/2FA via logic flaws, response manipulation, and code reuse |
| [401-403-bypass](./401-403-bypass) | Reaching 401/403-protected admin and API paths through auth bypass tricks |
| [401-403-bypass-techniques](./401-403-bypass-techniques) | Playbook of path, method, header, and protocol tricks against access-denied responses |
| [auth-sec](./auth-sec) | Entry-point router for authentication, sessions, JWT, OAuth, CORS, CSRF, and SSO |
| [hunt-idor](./hunt-idor) | Hunting IDOR/BOLA across web apps and APIs, built from public reports |
| [idor-broken-object-authorization](./idor-broken-object-authorization) | IDOR/BOLA testing for object identifiers, tenant boundaries, and missing object checks |
| [idor-methodology](./idor-methodology) | End-to-end IDOR methodology for ID-like parameters, roles, and object references |
| [idor-vulnerability-hunting](./idor-vulnerability-hunting) | Detecting and exploiting IDOR via parameter tampering, UUID/hash abuse, and chaining |
| [password-reset-poisoning](./password-reset-poisoning) | Poisoning password-reset flows via Host header, referrer, and token leakage |
| [saml-sso-attacks](./saml-sso-attacks) | SAML/SSO attacks: assertion tampering, XSW, signature stripping, XML parsing flaws |

## API & GraphQL

| Folder | Focus |
| :--- | :--- |
| [api-auth-and-jwt-abuse](./api-auth-and-jwt-abuse) | API authentication and JWT abuse: bearer tokens, claim trust, header spoofing |
| [api-authentication-bypass](./api-authentication-bypass) | API auth bypass: JWT manipulation, OAuth2 flaws, key leakage, token forgery |
| [api-authorization-and-bola](./api-authorization-and-bola) | Testing APIs for BOLA, nested resources, hidden writable fields, weak function-level authz |
| [api-enumeration-fuzzing-discovery](./api-enumeration-fuzzing-discovery) | Discovering shadow/undocumented APIs and fuzzing parameters to map attack surface |
| [api-fuzz](./api-fuzz) | Targeted REST/GraphQL API fuzzing, docs mining, and parameter/tool chaining |
| [api-mass-assignment-exploitation](./api-mass-assignment-exploitation) | Exploiting mass assignment to inject privileged fields like is_admin and verified |
| [api-noauth-hunt](./api-noauth-hunt) | Hunting API endpoints that expose data or privileged actions with no authentication |
| [api-rate-limit-bypass-techniques](./api-rate-limit-bypass-techniques) | Defeating API rate limiting via IP spoofing, parameter tricks, and edge-case logic |
| [api-recon-and-docs](./api-recon-and-docs) | API recon and documentation review: endpoints, schemas, versions, OpenAPI specs |
| [api-security-testing](./api-security-testing) | End-to-end REST/GraphQL/gRPC security assessment against the OWASP API Top 10 |
| [graphql-audit](./graphql-audit) | GraphQL hunting: introspection, field suggestion, batching, aliasing IDOR, injection |
| [graphql-batching-attacks](./graphql-batching-attacks) | Abusing query batching and aliasing for brute force, credential stuffing, and DoS |
| [graphql-idor](./graphql-idor) | IDOR/BOLA in GraphQL via node IDs, variables, and aliases |
| [graphql-injection-introspection](./graphql-injection-introspection) | GraphQL introspection dumping, query batching, and nested relationship abuse |
| [graphql-introspection-abuse](./graphql-introspection-abuse) | Mapping a GraphQL schema through introspection to find hidden queries and mutations |
| [graphql-methodology](./graphql-methodology) | GraphQL endpoint methodology: introspection, query/mutation abuse, and DoS |

## Web & HTTP Attacks

| Folder | Focus |
| :--- | :--- |
| [crlf-injection](./crlf-injection) | CRLF injection into headers, redirects, cookies, and logs for splitting and injection |
| [ghost-bits-cast-attack](./ghost-bits-cast-attack) | Hiding payloads and covert channels in invisible or confusable Unicode that filters ignore |
| [http-host-header-attacks-deep-dive](./http-host-header-attacks-deep-dive) | Host header, password reset, cache, and routing attacks deep dive |
| [http-parameter-pollution](./http-parameter-pollution) | HPP where parsers, proxies, and WAFs disagree on duplicate keys to enable bypass |
| [http-request-smuggling](./http-request-smuggling) | CL.TE, TE.CL, and HTTP/2 request smuggling techniques |
| [waf-bypass-techniques](./waf-bypass-techniques) | Parser-differential and encoding tricks to evade WAFs and input filters |
| [hunt-host-header](./hunt-host-header) | Hunting Host header injection: reset poisoning, cache poison, routing SSRF, OAuth |
| [hunt-http-smuggling](./hunt-http-smuggling) | Hunting request smuggling (CL/TE, H2) with detection and cache-poisoning chains |
| [hunt-information-disclosure](./hunt-information-disclosure) | Hunting error leakage, DVCS exposure, source maps, config files, and diff oracles |
| [open-redirect](./open-redirect) | Open redirect testing where URL params, form actions, or JS sinks control navigation |
| [web-cache-poisoning](./web-cache-poisoning) | Poisoning shared caches via unkeyed inputs and header/parameter injection |
| [web-cache-deception](./web-cache-deception) | Deceiving caches into storing private responses via extension and path tricks |
| [websocket-security](./websocket-security) | WebSocket security: CSWSH, origin bypass, message injection, and auth flaws |

## Client-Side & Browser

| Folder | Focus |
| :--- | :--- |
| [cross-site-scripting-xss-complete-deep-dive](./cross-site-scripting-xss-complete-deep-dive) | Deep-dive XSS exploitation and filter evasion across every lab variant |
| [csp-bypass-advanced](./csp-bypass-advanced) | Advanced CSP bypasses: policy weaknesses, trusted endpoints, nonce leakage, exfil |
| [csrf-methodology](./csrf-methodology) | CSRF testing for token handling, cookie behaviour, and state-changing endpoints |
| [dalfox-xss](./dalfox-xss) | Automated XSS hunting with DalFox including DOM, blind, and WAF-evasion modes |
| [hunt-clickjacking](./hunt-clickjacking) | Hunting UI redressing via missing frame protections, proving real browser framing |
| [hunt-cors](./hunt-cors) | Hunting CORS misconfig: origin reflection, null origin, regex bypass, credentialed reads |
| [hunt-csrf](./hunt-csrf) | Modern CSRF hunting with SameSite bypasses, GraphQL-via-GET, and chain-to-ATO |
| [hunt-html-injection](./hunt-html-injection) | Hunting raw HTML injection for phishing and UI manipulation; escalate to XSS |
| [client-side-path-traversal](./client-side-path-traversal) | Client-side path traversal to trigger CSRF/XSS via path normalization |
| [postmessage-exploitation](./postmessage-exploitation) | Exploiting postMessage handlers: missing origin check, XSS, and data theft |
| [prototype-pollution](./prototype-pollution) | Prototype pollution via query/JSON parsing leading to XSS or gadget chains |
| [browser-extension-security](./browser-extension-security) | Auditing browser extensions: host permissions, messaging, content scripts |

## Injection & Server-Side

| Folder | Focus |
| :--- | :--- |
| [exploiting-deserialization](./exploiting-deserialization) | Insecure deserialization in Java, .NET, PHP, Python, Ruby with gadget chains |
| [exploiting-ssrf](./exploiting-ssrf) | SSRF to cloud metadata, internal services, filter bypass, and blind confirmation |
| [lfi-rfi-methodology](./lfi-rfi-methodology) | Local/remote file inclusion and traversal leading to disclosure and RCE |
| [offensive-ssti](./offensive-ssti) | Server-side template injection across Jinja2, Twig, Freemarker, and more, to RCE |
| [sqlmap-advanced](./sqlmap-advanced) | Advanced sqlmap usage for hard-to-reach SQL injection points and OS shell |
| [sql-injection-complete-deep-dive](./sql-injection-complete-deep-dive) | Deep-dive SQL injection with exact payloads for every lab variant |
| [sql-injection-methodology](./sql-injection-methodology) | SQL injection methodology: detection, enumeration, and extraction paths |
| [sqli-manual-and-automated](./sqli-manual-and-automated) | Manual and automated SQLi: union, error, blind, OOB, WAF bypass, second-order |
| [sqli-sql-injection](./sqli-sql-injection) | SQL injection playbook for queries, auth logic, sorting, filtering, blind/OOB |
| [ssrf-aws-metadata-abuse](./ssrf-aws-metadata-abuse) | Exploiting SSRF against AWS IMDS to steal IAM role credentials |
| [ssrf-complete-deep-dive](./ssrf-complete-deep-dive) | Deep-dive SSRF payloads and bypasses for every lab variant |
| [ssrf-hunting](./ssrf-hunting) | Hunting SSRF across URL-fetch features with metadata bypass and blind techniques |
| [nosql-injection](./nosql-injection) | NoSQL injection (MongoDB and others) via operator and query manipulation |

## Business Logic & Chaining

| Folder | Focus |
| :--- | :--- |
| [business-logic-attack](./business-logic-attack) | Exploiting workflow, state-machine, and pricing logic flaws in web apps |
| [business-logic-bypass](./business-logic-bypass) | Bypassing core business rules: pricing, inventory limits, and multi-step processes |
| [business-logic-vulnerabilities-complete-deep-dive](./business-logic-vulnerabilities-complete-deep-dive) | Deep-dive business logic vulnerabilities with exact lab payloads |
| [offensive-business-logic](./offensive-business-logic) | Business logic testing for web/mobile/API: races, coupons, refunds, quotas, fraud |
| [race-condition](./race-condition) | Race and TOCTOU testing with Turbo Intruder and HTTP/2 single-packet attacks |
| [race-conditions-deep-dive](./race-conditions-deep-dive) | Deep-dive race condition payloads and techniques across lab variants |
| [cross-attack-chains](./cross-attack-chains) | Combining multiple verified findings into a higher-impact authorized attack path |
| [cross-domain-attack-chain](./cross-domain-attack-chain) | Chaining Web and AI/LLM bugs (XSS/SSRF + RAG/agent) into cross-domain impact |

## Cloud, Infrastructure & Network

| Folder | Focus |
| :--- | :--- |
| [hunt-cloud-misconfig](./hunt-cloud-misconfig) | Hunting cloud misconfig across S3/GCS/Blob, serverless, IMDS-via-SSRF, leaked keys |
| [memcache-pentesting](./memcache-pentesting) | Memcached exposure testing on 11211: data leak, cache abuse, DDoS reflection |
| [mysql-pentesting](./mysql-pentesting) | MySQL service testing on 3306: weak auth, privileges, file read/write, escalation |
| [sqlserver-attack](./sqlserver-attack) | SQL Server attacks: weak creds, xp_cmdshell, OLE automation, linked servers |
| [ssh-pentesting](./ssh-pentesting) | SSH service testing on 22: weak auth, user enumeration, key and config weaknesses |
| [subdomain-takeover](./subdomain-takeover) | Taking over subdomains via dangling DNS records to hijack trusted origins |
| [ci-cd-supply-chain](./ci-cd-supply-chain) | CI/CD and supply-chain attacks: pipeline abuse, dependency confusion, poisoning |

## Code Review & Exploit Development

| Folder | Focus |
| :--- | :--- |
| [auditing-code-for-vulnerabilities](./auditing-code-for-vulnerabilities) | Threat-model-driven source audit, taint tracing, invariant and variant analysis |
| [secure-code-review](./secure-code-review) | Security-focused code review mapping trust boundaries, input and auth paths |
| [semgrep](./semgrep) | Running Semgrep scans with ruleset selection, taint analysis, and SARIF output |
| [java-audit-pipeline](./java-audit-pipeline) | Java source audit pipeline for object-input layer and deserialization bugs |
| [php-file-audit](./php-file-audit) | Auditing PHP source per file for input-handling, include, and archive bugs |
| [php-exploit-chain](./php-exploit-chain) | Building PHP exploit chains from inclusion, RCE, and deserialization primitives |
| [php-bypass](./php-bypass) | Bypassing PHP disable_functions and open_basedir from a webshell |
| [offensive-fuzzing](./offensive-fuzzing) | Practical fuzzing: targets, harnesses, corpora, coverage, crash triage |
| [exploiting-memory-corruption](./exploiting-memory-corruption) | Turning overflows, UAF, and type confusion into RCE; defeating ASLR/NX/PIE |
| [zero-day-research-skill](./zero-day-research-skill) | Systematic zero-day research in source and binaries to find unseen bugs |

## Mobile

| Folder | Focus |
| :--- | :--- |
| [bypassing-mobile-pinning](./bypassing-mobile-pinning) | Defeating Android/iOS certificate pinning with objection, Frida, and patching |
| [bypassing-root-jailbreak-detection](./bypassing-root-jailbreak-detection) | Defeating root, jailbreak, emulator, and Frida detection |
| [ios-pentesting](./ios-pentesting) | iOS app testing: IPA analysis, Frida/Objection, keychain, URL schemes, storage |
| [offensive-mobile](./offensive-mobile) | Android + iOS pentest methodology: static/dynamic analysis, IPC, WebView, storage |

## Web3 & Smart Contracts

| Folder | Focus |
| :--- | :--- |
| [exploiting-web3-smart-contracts](./exploiting-web3-smart-contracts) | Auditing/exploiting smart contracts: reentrancy, overflow, access control, DeFi |
| [web3-ai-tools](./web3-ai-tools) | AI-powered tools to automate Web3 recon, audits, and vulnerability discovery |
| [web3-bug-classes](./web3-bug-classes) | Reference for the 10 DeFi bug classes: accounting, oracle, reentrancy, proxies |
| [web3-case-study-role-misconfig](./web3-case-study-role-misconfig) | Case study applying the bug classes to a yield aggregator role misconfig |
| [web3-grep-arsenal](./web3-grep-arsenal) | Master grep arsenal for Solidity auditing and vulnerability-class hunting |
| [web3-hunt-foundation](./web3-hunt-foundation) | Hunter mindset, recon setup, and target scoring for a new Web3 hunt |
| [web3-hunt-zksync-era](./web3-hunt-zksync-era) | Defense study: exhaustive ZKsync Era audit with tested vectors and abandon criteria |
| [web3-methodology-research](./web3-methodology-research) | Advanced audit methodology synthesis: fuzzing, Slither detectors, attack patterns |
| [web3-poc-foundry](./web3-poc-foundry) | Foundry PoC writing guide, cheatcodes, and DeFiHackLabs reproduction patterns |
| [web3-solidity-audit-mcp](./web3-solidity-audit-mcp) | MCP server wiring Slither/Aderyn/SWC detectors into an auditing workflow |
| [web3-start-here](./web3-start-here) | Master index for the Web3 knowledge base; read the chain in order |

## AI & LLM Security

| Folder | Focus |
| :--- | :--- |
| [ai-jailbreak-system-prompts](./ai-jailbreak-system-prompts) | Bypassing LLM safety filters and extracting system prompts via linguistic constructs |
| [hunt-llm-ai](./hunt-llm-ai) | Hunting LLM/AI bugs: prompt injection, exfil, ASCII smuggling, agentic ASI01-ASI10 |
| [llm-redteam](./llm-redteam) | LLM red-teaming: prompt injection, jailbreak, prompt leak, guardrail bypass, tools |
| [mcp-security](./mcp-security) | MCP server/client security: tool poisoning, shadow tools, token passthrough |
| [mcp-server-audit](./mcp-server-audit) | Auditing MCP servers for tool poisoning, path traversal, SSRF, and confused deputy |

## Methodology, Recon & Reporting

| Folder | Focus |
| :--- | :--- |
| [bb-local-toolkit](./bb-local-toolkit) | Full bug bounty workflow with local tool, wordlist, and clone discovery |
| [bb-methodology](./bb-methodology) | Master orchestrator: 5-phase non-linear workflow plus critical-thinking framework |
| [bugcrowd-reporting](./bugcrowd-reporting) | Bugcrowd-specific reporting: VRT strategy, severity overrides, OOS rebuttals |
| [burp-suite-advanced-methodology](./burp-suite-advanced-methodology) | Advanced Burp Suite workflows: macros, Collaborator, Turbo Intruder |
| [ctf-osint](./ctf-osint) | OSINT investigation techniques for CTF and reconnaissance |
| [ffuf-fuzz](./ffuf-fuzz) | Fast web fuzzing with ffuf for directories, parameters, and virtual hosts |
| [google-dorks-catalog](./google-dorks-catalog) | High-precision dorks for exposed configs, secrets, and credentials |
| [graph-the-network](./graph-the-network) | Building entity-relationship link-analysis graphs of people, companies, domains |
| [offensive-advanced-redteam](./offensive-advanced-redteam) | Full red team engagement lifecycle: C2, OPSEC, evasion, and reporting |
| [security-arsenal](./security-arsenal) | Payloads, bypass tables, wordlists, gf patterns, and always-rejected bug list |

## New in this upgrade

This upgrade adds a master router ([SKILL.md](SKILL.md)), this complete coverage map, and a refreshed [README.md](README.md). It also adds twelve new deep-dive skill folders, each with its own `SKILL.md`, now indexed in the categories above:

- [web-cache-poisoning](./web-cache-poisoning)
- [web-cache-deception](./web-cache-deception)
- [client-side-path-traversal](./client-side-path-traversal)
- [postmessage-exploitation](./postmessage-exploitation)
- [websocket-security](./websocket-security)
- [prototype-pollution](./prototype-pollution)
- [subdomain-takeover](./subdomain-takeover)
- [password-reset-poisoning](./password-reset-poisoning)
- [saml-sso-attacks](./saml-sso-attacks)
- [browser-extension-security](./browser-extension-security)
- [nosql-injection](./nosql-injection)
- [ci-cd-supply-chain](./ci-cd-supply-chain)

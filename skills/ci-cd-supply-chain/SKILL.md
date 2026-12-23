---
name: ci-cd-supply-chain
description: "Use when the scope includes source repos, GitHub/GitLab Actions, Jenkins, or package publishing. Covers dependency confusion and typosquatting, malicious pull-request and pull_request_target workflow injection, untrusted artifact and cache poisoning, self-hosted runner exposure, and leaked CI secrets or OIDC trust. Routes to subdomain-takeover for dangling build hosts and to saml-sso-attacks when CI federates identity. Also use for 'supply chain', 'dependency confusion', 'workflow injection', or 'CI secrets'."
sources: community, public_research
---

# CI/CD Supply Chain Security

CI/CD supply chain bugs let an attacker influence what gets built, tested, or deployed, or reach secrets and runners that hold production credentials. Common vectors include dependency confusion (publishing a public package that shadows a private name), workflow injection in pull requests, and poisoning of build artifacts or caches. Programs pay when the chain reaches code execution in CI, secret exfiltration, or release of tampered artifacts, because that can compromise every downstream consumer.

## When to use
- The scope includes a source repository, CI configuration, or package registry.
- GitHub Actions workflows triggered by `pull_request_target`, `issue_comment`, or `workflow_run`.
- Package manifests referencing private scopes (`@company/...`) or internal registries.
- Build pipelines that echo untrusted values (PR titles, branches, issue bodies) into `run:` steps.
- Self-hosted runners, cache steps, or artifact uploads/downloads across trust boundaries.

## Detection
Enumerate CI configuration and package metadata, then look for untrusted input reaching privileged steps.

```bash
# GitHub Actions: find workflows and dangerous triggers.
grep -rEn "pull_request_target|issue_comment|workflow_run|workflow_dispatch|^on:" .github/workflows/
# Untrusted expressions in privileged contexts.
grep -rEn '\$\{\{\s*github\.(event|head_ref|base_ref)|github\.event\.pull_request\.(title|head\.ref|body)' .github/workflows/

# Package metadata: private scopes and registries.
grep -rEn '"@[a-z0-9-]+/|registry|\.npmrc|\.pypirc|settings\.xml' package.json pyproject.toml . 2>/dev/null

# Does the public registry already own an internal package name (confusion risk)?
npm view @company/internal-pkg version 2>/dev/null || echo "not public: confusion candidate if unregistered"
```

| Signal | Interpretation |
| --- | --- |
| `pull_request_target` + checkout of PR head + `run:` with `${{ github.event.* }}` | Workflow injection candidate |
| `run: echo "${{ github.event.pull_request.title }}"` | Script injection via PR metadata |
| Private package name resolves on the public registry | Dependency confusion candidate |
| Cache `restore-keys` overly broad across branches | Cache poisoning candidate |
| Secret referenced in a job reachable by untrusted triggers | Credential exposure path |

## Confirmation
Prove the vector exists without disrupting production builds.

1. For dependency confusion, confirm the internal package name is absent from the public registry and that the build resolves from a higher-priority public registry. Do not actually publish a package; demonstrate the resolution order.
2. For workflow injection, show that untrusted metadata flows into a shell context. A safe proof uses a marker echo, not a payload that exfiltrates secrets.
```yaml
# Vulnerable pattern (do NOT weaponize against real secrets):
- run: echo "Building ${{ github.event.pull_request.title }}"   # title can contain $(...)
```
3. For `pull_request_target`, confirm the workflow checks out and runs PR-controlled code with secrets available.
4. For cache poisoning, show that a cache key is restorable by a less-trusted actor.
5. For leaked secrets, identify the secret in logs or artifacts using test values only.
6. Document each step with the file path and the exact untrusted-to-privileged data flow.

**False-positive discipline:**
- Marker uniqueness: run a marker-only echo to prove injection is possible; never execute a real exfiltration payload.
- Diff the workflow config before and after any test change; revert immediately.
- Confirm the trigger actually runs for an untrusted actor (fork PRs behave differently than same-repo branches).
- For dependency confusion, verify the resolution order empirically (registry precedence), not by assumption.
- Avoid interacting with real production secrets or artifacts; use a sandbox repo where permitted.

## Bypass Techniques
- `pull_request_target` with `actions/checkout` using `${{ github.event.pull_request.head.sha }}` executes fork code with secrets.
- Expression injection via `github.event.pull_request.title/body/head.ref` in `run:` blocks; bypass naive quote filters with `$(...)` or backticks.
- Dependency confusion: publish a higher version to the public registry for a private-scoped name if not scoped; or abuse typosquatting of a near-identical name.
- Cache poisoning across branches: use broad `restore-keys` to restore an attacker-poisoned cache in a privileged job.
- Artifact poisoning: upload an artifact in an untrusted job and consume it in a privileged job without verification.
- OIDC trust misconfiguration: assume a cloud role from a workflow whose subject claim is too broad (`repo:*`).

## Impact & Escalation
- Code execution in CI: read all job secrets, tamper with build outputs, and push forged releases.
- Secret exfiltration: cloud keys, signing keys, and registry tokens usable outside CI.
- Tampered artifacts ship to production or to customers: broad downstream compromise.
- Runner compromise: persistence and lateral movement into internal networks.
- OIDC trust abuse: assume high-privilege cloud roles without static keys.

## Reporting Notes
- Provide the workflow/manifest file and the exact untrusted-to-privileged data flow with a marker proof.
- For dependency confusion, show the registry resolution order and that the private name is unclaimed publicly; do not publish.
- State the secrets or capabilities reachable if the vector is exploited, without exposing real values.
- CVSS guidance: CI code execution with production secrets is Critical; unauthenticated artifact tampering is High.
- Remediation: avoid `pull_request_target` with untrusted checkout, never interpolate untrusted expressions into `run:`, scope package registries, verify artifacts and caches, and restrict OIDC subject claims.
- Note that all testing used markers and sandbox resources, with changes reverted.

## References
- [GitHub Docs — Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions)
- [OWASP — CI/CD Security Cheat Sheet (CI/CD-SEC)](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
- [Google — Towards a Dependency Confusion Attack](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610)
- [HackerOne Hacktivity — supply chain reports](https://hackerone.com/hacktivity?querystring=supply%20chain)

---
name: client-side-path-traversal
description: "Use when a client-side router, fetch/XHR wrapper, or proxy resolves a path fragment that the server normalizes differently, letting an attacker traverse out of the intended route. Covers SPA fragment traversal (/#/..%2f, /#/../admin), route-segment bypasses (..;/, %2e%2e%2f, %00), base-path confusion in client URL builders, and delimiter differentials that reach admin APIs or inject script. Routes to web-cache-deception when the traversal target is cacheable and to postmessage-exploitation when the sink is a message handler. Also use for 'unvalidated redirect path', 'client router traversal', or 'path resolved differently in browser and server'."
sources: community, public_research
---

# Client-Side Path Traversal

Client-side path traversal (CSPT) abuses a gap between how the browser-side code and the server-side code resolve a path, redirect, or route. A safe-looking attacker value such as `..%2f..%2fadmin` is normalized away by one component but consumed as traversal by another, reaching endpoints the UI never exposes, injecting into an API URL, or planting an XSS payload into a route. Programs pay because it often turns an authenticated user's browser into the pivot for internal requests and can chain to DOM XSS or data disclosure.

## When to use
- SPAs (Angular, React Router, Vue Router, Ember) that derive API calls or redirects from URL fragments/params.
- Endpoints that accept a path-ish parameter (`redirect`, `returnUrl`, `next`, `target`, `resource`, `file`, `path`, `url`, `callback`).
- Proxy-forwarded paths where a `/..;/` segment survives one layer and is resolved by the next.
- Base URLs built with string concatenation (`base + userPath`) rather than a URL API.
- Any case where the front end hides admin routes but the backend serves them.

## Detection
Identify server/client normalization divergence using a traversal probe and compare responses.

```bash
# Does the edge resolve "..;/" while the backend does not (or vice-versa)?
for P in "/admin/..;/public" "/public/..%2fadmin" "/%2e%2e/admin" \
         "/admin/..%5cpublic" "/./admin" "/admin/.%2e/"; do
  echo "== $P =="
  curl -s -o /dev/null -w "%{http_code} %{size_download}\n" \
    -D - "https://target.example$P" | head -3
done
```

| Signal | Interpretation |
| --- | --- |
| Traversal path returns 200 and admin body while `/admin` alone returns 403 | Access-control bypass via normalization |
| Body differs from the base path and leaks internal data | Traversal reached a non-public backend route |
| Client-side route changes but server 404s (or the reverse) | Client/server routing disagreement; CSPT candidate |
| `%2f` encoded slash treated as real slash by one layer | Delimiter differential |

For fragments, load the SPA route directly and watch XHR/API requests in devtools:
```
https://target.example/app/#/../../admin
https://target.example/app/#/..%2f..%2fadmin
https://target.example/app/#/%2e%2e%2fadmin
```
Compare the fragment against the outbound request path the app builds.

## Confirmation
Prove that attacker-controlled input changes a request path the server honors.

1. Capture the normal flow (e.g., clicking "account" makes `GET /api/v1/account`). Record it as the baseline.
2. Locate the parameter feeding the path (in `location.hash`, `location.search`, or a route segment used by the fetch wrapper).
3. Craft the value so the client-side join produces a request to a privileged path:
```
?target=..%2f..%2fadmin/users
?target=..%2f..%2finternal%2fconfig
#/profile/..%2f..%2fadmin
```
4. Observe the outbound request in devtools: confirm the path now points at `/admin/users` or an internal API.
5. Show the response contains data or functionality the current role should not reach, or triggers an unintended action.
6. Demonstrate with a marker account and non-destructive GETs only.

**False-positive discipline:**
- Marker uniqueness: use a distinct token in the target path and confirm it surfaces in the outbound request and response.
- Body-diff the base and traversed responses; a 200 with the same shell is not access.
- Verify the traversal is caused by your input, not by a prior cached or authenticated state.
- Confirm the reached resource is genuinely different (different object, different privilege), not a route alias.
- For XSS claims, show script execution in a browser context, not just reflection in the DOM.

## Bypass Techniques
- Encoding ladder: `..%2f`, `..%252f`, `..%5c`, `%2e%2e%2f`, `.%2e/`, `%2e./`, `..%c0%af`, `..%ef%bc%8f`.
- Delimiter tricks: `/..;/`, `/.;/`, `/%2f`, `//`, `/./`, `%00/`, `/..%09`.
- Use both fragment and query forms since some routers only sanitize one.
- Exploit double decoding: the proxy decodes once, the app decodes again, producing traversal only at the second pass.
- If the client uses `new URL(path, base)`, note it normalizes `..`; target a raw string concatenation instead.
- Mask the traversal with a valid-looking suffix: `/..;/..;/admin%23`, `/foo/..%2f..%2fadmin?x=.json`.

## Impact & Escalation
- Reach admin/internal APIs as a low-privilege user: broken access control and data exposure.
- Feed the traversal into an API URL that accepts a JSON body, escalating to SSRF through the client.
- Chain to DOM XSS when the resolved route writes the path into the DOM unsafely.
- Combine with cached responses to leak traversed content to an unauthenticated attacker.
- Escalate to account takeover if the traversed endpoint changes email/password or issues tokens.

## Reporting Notes
- Provide the exact fragment/parameter, the baseline request, and the new outbound request path, ideally with a devtools screenshot.
- Show the server response proving privileged access or script execution.
- State the normalizing layer that failed (edge proxy vs app router) and why the bypass works.
- CVSS guidance: authenticated privilege escalation to admin is High; unauthenticated DOM XSS via traversal can be High/Critical.
- Remediation: normalize and allowlist resolved paths server-side, construct URLs with a URL API and validate the final path prefix, and never trust a client-supplied path segment.
- Include negative results for the delimiter/encoding variants you tested.

## References
- [Doyensec — Client-Side Path Traversal (CSPT)](https://blog.doyensec.com/2024/07/02/cspt.html)
- [PortSwigger Web Security Academy — Path traversal](https://portswigger.net/web-security/file-path-traversal)
- [OWASP WSTG — Testing for Path Traversal](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/)
- [PayloadsAllTheThings — Path Traversal](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Path%20Traversal/README.md)

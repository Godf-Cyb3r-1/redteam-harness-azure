---
name: browser-extension-security
description: "Use when assessing a browser extension (Chrome, Edge, Firefox) included in scope. Covers dangerous manifest permissions, externally connected messaging, postMessage handlers in extension pages, web_accessible_resources exposure, content-script injection, and privilege escalation across the extension's origin. Routes to postmessage-exploitation for DOM sinks and to prototype-pollution for JS merge gadgets inside the extension. Also use for 'manifest v3', 'content script', 'chrome-extension://', or 'CRX analysis'."
sources: community, public_research
---

# Browser Extension Security

Browser extensions run with elevated privileges: they can call privileged `chrome.*` APIs, inject scripts into every page, intercept network requests, and access credentials. A flaw in how an extension validates messages, resolves resources, or merges data can let a web page or another extension escalate into these privileges, exfiltrate data, or take over accounts. Programs pay when a malicious page can drive extension APIs or when an exposed resource leaks secrets, because impact spans every user with the extension installed.

## When to use
- A `.crx`/`.xpi` extension, an extension ID, or a `chrome-extension://` URL is in scope.
- Manifests requesting `externally_connectable`, `<all_urls>`, `storage`, `cookies`, `webRequest`, or native messaging.
- Content scripts that read page data or `postMessage` between page and extension contexts.
- `web_accessible_resources` exposing HTML/JS that privileged pages also load.
- Extension pages that render data from the current tab or from received messages.

## Detection
Unpack the extension and review the manifest and privileged entry points.

```bash
# Grab and unpack the CRX (replace ID as needed).
# Chrome web store CRX URL pattern (download via browser, then):
unzip -o extension.crx -d extension/ 2>/dev/null || \
  (tail -c +17 extension.crx > extension.zip && unzip -o extension.zip -d extension/)
cat extension/manifest.json | python3 -m json.tool

# Enumerate sensitive surfaces.
grep -rn "externally_connectable\|onMessageExternal\|web_accessible_resources\|sendMessage\|onMessage\b" extension/
```

| Manifest / code signal | Interpretation |
| --- | --- |
| `externally_connectable.matches` includes broad or `*` matches | Any listed site can message the extension |
| `onMessageExternal` with no sender validation | Web page can invoke privileged actions |
| `web_accessible_resources: ["*"]` | Any page probes extension internals |
| Content script `postMessage` to page and page to extension | Message bridge; check origin/sender trust |
| Native messaging host or `<all_urls>` | High-privilege; focus escalation here |

## Confirmation
Prove a web page can drive privilege or read protected data, non-destructively.

1. Install the extension in an isolated browser profile with a test account.
2. Identify an `onMessageExternal` handler and craft a page that sends the expected message.
```html
<!doctype html><body>
<script>
  chrome.runtime.sendMessage("EXTENSION_ID",
    { action: "getToken", target: "https://target.example" },
    resp => console.log("extension said:", resp));
</script></body>
```
3. Open the page and observe whether the extension responds with data or performs a privileged action.
4. For a content-script bridge, host a page that `window.postMessage`s into the script and watch for escalation.
5. For exposed resources, request `chrome-extension://EXTENSION_ID/<path>` from a page and confirm the resource loads (data leak or script inclusion).
6. Use only test accounts and reversible actions; never exfiltrate real user data.

**False-positive discipline:**
- Marker uniqueness: send a random marker and confirm it only surfaces via the extension path you exercised.
- Confirm the message is accepted from *your* origin (a normal web page), not just from the extension's own context.
- Diff behavior with and without the extension installed to attribute effects.
- Verify the exposed resource actually contains secrets or executable script, not a public asset.
- Distinguish page-accessible resources (by design) from extension-internal data leaking.

## Bypass Techniques
- If `externally_connectable` is restrictive, look for `postMessage` bridges via content scripts that relay page messages.
- Exploit `web_accessible_resources` to load extension JS from an attacker page and observe its DOM.
- Chain a DOM XSS in an extension page (via injected data) to gain `chrome.*` API access.
- Use prototype pollution inside the extension's option merge to alter behavior globally for that user.
- If content scripts use `innerHTML` on page data, inject markup the script later reads and acts on.
- Check for message handlers that validate `event.origin` with `indexOf`/`endsWith` (see postmessage-exploitation).

## Impact & Escalation
- Web page driving privileged extension APIs: token theft, history/cookie access, request tampering.
- Exposed resources leaking secrets or allowing script inclusion into the extension origin (bypassing CSP).
- Privilege escalation from content-script context to background page APIs.
- Persistent compromise of every session while the extension is installed.
- Escalate to account takeover when the extension holds or can fetch auth tokens.

## Reporting Notes
- Provide the manifest snippet granting privilege, the attacker page PoC, and the observed privileged effect.
- Include the extension ID/version and the exact message or resource path.
- State whether the page must be on an allowlisted origin or any site.
- CVSS guidance: page-to-extension privilege escalation is High; token/data exfiltration escalates to Critical.
- Remediation: restrict `externally_connectable` to precise origins, validate `sender`/`origin` on every external message, avoid wildcard `web_accessible_resources`, and treat received data as untrusted.
- Note testing used an isolated profile and test account.

## References
- [Chrome Developers — Message passing in extensions](https://developer.chrome.com/docs/extensions/develop/concepts/messaging)
- [MDN — WebExtensions manifest and permissions](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json)
- [OWASP — Browser Extension Security](https://owasp.org/www-project-web-security-testing-guide/)
- [HackerOne Hacktivity — browser extension reports](https://hackerone.com/hacktivity?querystring=browser%20extension)

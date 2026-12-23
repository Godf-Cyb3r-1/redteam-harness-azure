---
name: saml-sso-attacks
description: "Use when the app federates login through SAML 2.0 with an IdP and consumes a POSTed SAMLResponse. Covers XML Signature Wrapping (XSW), signature stripping, comment/namespace injection in NameID, SigAlg/algorithm confusion, assertion replay, and XXE in the assertion. Routes to password-reset-poisoning when recovery is the fallback and to websocket-security only for token transport. Also use for 'SAMLResponse', 'RelayState', 'ACS URL', 'IdP metadata', or 'single sign-on assertion'."
sources: community, public_research
---

# SAML SSO Attacks

SAML 2.0 federates authentication by passing a signed XML assertion from an identity provider (IdP) to a service provider (SP). If the SP does not strictly bind the signature to the exact assertion it consumes, an attacker can wrap, duplicate, or re-sign XML to inject an arbitrary `NameID` and authenticate as any user. Programs pay because SAML flaws yield authentication bypass and account takeover at the federation layer, often affecting every user who signs in through SSO.

## When to use
- A login flow that issues a `POST` to an `AssertionConsumerService` (ACS) URL with a base64 `SAMLResponse`.
- SP metadata endpoints (`/saml/metadata`, `/sso/metadata`) or an IdP-initiated SSO entry point.
- `RelayState` parameters that redirect after login (open-redirect coupling).
- Signed assertions where the SP trusts `NameID`/attributes from the document.
- Responses referencing an XML Signature (`ds:Signature`, `SignatureMethod`, `DigestMethod`).

## Detection
Capture a real SAMLResponse for a test account and inspect how the SP validates it.

```bash
# Decode a captured POST body to read the assertion.
echo "$SAML_B64" | base64 -d | xmllint --format - | head -60

# List signature-relevant elements and algorithm references.
echo "$SAML_B64" | base64 -d | grep -oE "SignatureMethod Algorithm=\"[^\"]+\"|DigestMethod Algorithm=\"[^\"]+\"|Reference URI=\"[^\"]+\"" 

# Does the SP accept an unsigned assertion? Strip the ds:Signature and replay.
python3 - <<'PY'
import base64
raw = base64.b64decode(open("saml.b64","rb").read())
body = raw.split(b"</ds:Signature>")[-1]
open("saml_nosig.b64","wb").write(base64.b64encode(body))
PY
```

| Signal | Interpretation |
| --- | --- |
| Assertion accepted with the signature removed | Signature not enforced; trivial forgery |
| `Reference URI` does not cover the consumed assertion | Wrapping candidate; signature bound to another node |
| Weak `SignatureMethod` (RSA-SHA1) or `DigestMethod` (SHA1) | Algorithm-downgrade candidates |
| SP reflects `RelayState` into a redirect without validation | Open redirect coupling |
| SP parses DOCTYPE / external entities | XXE in the assertion |

## Confirmation
Prove you can authenticate as another identity, using accounts you control.

1. With SAML Raider (Burp) or a Python harness, capture a valid signed assertion.
2. Attempt attribute/NameID modification with the original signature and see if the SP still accepts it (signature not covering the consumed node).
3. If accepted, perform XSW: duplicate the assertion, keep the signed copy at a position the signature validates, and place a forged assertion where the SP reads the identity.
4. For a signature-stripping path, send an unsigned assertion with your own `NameID` set to a second test account.
5. Confirm login as the target test identity and capture the resulting session.
6. For `SigAlg` confusion, test whether the SP honors the algorithm named in the URL/query rather than the one in the XML.
7. Perform all of this against test accounts only and document each variant.

**False-positive discipline:**
- Marker uniqueness: set `NameID` to a distinctive test identity and confirm exactly that identity is authenticated.
- Diff a rejected baseline (untouched assertion) against each forged variant; only variants that change the authenticated identity count.
- Ensure the SP is not merely echoing the assertion in an error page; confirm a real session is issued.
- Verify replay protection independently; a fresh signed assertion replaying is a separate, real issue but not wrapping.
- Record the full request and the resulting authenticated principal.

## Bypass Techniques
- XSW variants I through VIII: move the original signed assertion into `Extensions`, `Advice`, or a second `Response`, and insert the forged assertion where the parser reads `NameID`.
- Comment injection in `NameID`: `admin@target.com<!---->.attacker@evil.com` if the parser strips comments but the signature does not.
- Namespace confusion: use a different XML namespace for the forged element.
- Signature stripping when the SP only checks for the presence of a `ds:Signature` element.
- `SigAlg`/`DigestMethod` downgrade to SHA1 or MD5 where the library accepts legacy algorithms.
- If the SP fetches IdP metadata from a URL you can influence, poison the metadata to point at your signing key.

## Impact & Escalation
- Authentication bypass: log in as any federated user, including administrators, by forging a signed assertion.
- Account takeover at scale if the identity provider is shared across many applications.
- `RelayState` open redirect enabling token or assertion leakage.
- XXE in assertions leading to SSRF or file disclosure from the SP.
- Escalate to full domain compromise when the forged identity is a privileged SSO account.

## Reporting Notes
- Provide the original captured `SAMLResponse` (redacted), the forged variant, and proof of the authenticated principal.
- Include the SP's signature-validation behavior and exactly which element the signature covered.
- Show whether the flaw is wrapping, stripping, algorithm confusion, or a parsing issue.
- CVSS guidance: authentication bypass/ATO via SSO is Critical.
- Remediation: bind the signature to the exact consumed assertion (validate `Reference URI` and enforce only the signed element), reject unsigned assertions, enforce strong algorithms, canonicalize and compare the full assertion, and validate `RelayState` against an allowlist.
- Note that only test accounts were used.

## References
- [PortSwigger Web Security Academy — SAML](https://portswigger.net/web-security/saml)
- [OASIS — SAML 2.0 Core Specification](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
- [OWASP — SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [HackerOne Hacktivity — SAML reports](https://hackerone.com/hacktivity?querystring=SAML)

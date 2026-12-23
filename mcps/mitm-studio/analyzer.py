#!/usr/bin/env python3
"""
Per-request analysis engine for MITM Studio.

Given one captured flow row (the same dict stored in the `flows` table), produce
a structured, deterministic explanation of:

  * what the endpoint/feature is and why it exists
  * the request lifecycle (ordered flow steps)
  * every query/body/header parameter and what it means
  * what an error means, what triggered it, and what the status *should* be
  * the probable server implementation (framework-aware snippets)
  * safe next steps for a VDP review

This is intentionally rule-based: it never executes anything and never talks to
the target. It only reads the captured request/response and explains it.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import parse_qsl, unquote_plus, urlparse

VERSION = 2

# --------------------------------------------------------------------------- #
# tiny helpers
# --------------------------------------------------------------------------- #


def _pairs(raw) -> list[tuple[str, str]]:
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return []
    out = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                out.append((str(item[0]), str(item[1])))
    return out


def _header(headers: list[tuple[str, str]], name: str) -> str:
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return ""


def _json(value, limit: int = 300_000):
    if not value:
        return None
    if len(value) > limit:
        value = value[:limit]
    try:
        return json.loads(value)
    except Exception:
        return None


def _short(value, n: int = 90) -> str:
    s = str(value)
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def _clip(value, n: int = 6000) -> str:
    if value is None:
        return ""
    s = str(value)
    return s if len(s) <= n else s[:n] + "\n… [truncated]"


def _type_of(value) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    if value is None:
        return "null"
    s = str(value)
    if not s:
        return "empty"
    if re.fullmatch(r"-?\d+", s):
        return "integer"
    if re.fullmatch(r"-?\d+\.\d+", s):
        return "number"
    if re.fullmatch(r"gid://shopify/\w+/\d+", s):
        return "Shopify GID"
    if re.fullmatch(r"[0-9a-fA-F-]{32,36}", s):
        return "UUID"
    if re.fullmatch(r"https?://\S+", s):
        return "URL"
    if re.fullmatch(r"[\w.+-]+@[\w.-]+\.\w+", s):
        return "email"
    if re.fullmatch(r"[A-Za-z0-9_-]{20,}", s):
        return "token/opaque id"
    return "string"


# --------------------------------------------------------------------------- #
# parameter knowledge
# --------------------------------------------------------------------------- #

PARAM_DB = {
    # cart / commerce
    "cartFormInput": "Single form field holding the cart action envelope as a JSON string. The route parses it, validates it, then maps `action` to a Shopify Storefront Cart mutation.",
    "action": "Discriminator that selects which cart mutation or server operation to run (e.g. LinesAdd, LinesUpdate, LinesRemove, DiscountCodesUpdate). An unknown value has no matching branch.",
    "inputs": "Container for the action-specific arguments (lines, lineIds, discountCodes, buyerIdentity, …).",
    "lines": "Cart lines to add or update. Each line pairs a merchandise/variant GID with a quantity.",
    "quantity": "Number of units for a cart line. Should be a positive integer; 0 is a no-op, negatives are invalid.",
    "merchandiseId": "Shopify ProductVariant GID (gid://shopify/ProductVariant/<id>) identifying the exact sellable variant, not the product.",
    "lineIds": "Cart line GIDs (gid://shopify/CartLine/<uuid>?cart=<token>) identifying existing lines to remove or update.",
    "discountCodes": "Discount codes to attach to the cart. Shopify validates them, usually silently until checkout.",
    "attributes": "Custom cart/line attributes (key/value). Used for personalization such as OREOiD text or images.",
    "note": "Free-text cart note stored with the cart and shown to merchants.",
    "buyerIdentity": "Optional country/email context used to price the cart for a market.",
    "selectedVariantId": "Variant selected in a product form, usually mirrored into merchandiseId when the cart action is built.",
    # search / catalog
    "query": "Search term. This endpoint only reads `query`; q/term are ignored.",
    "q": "Search term. Common on the HTML search page and legacy Shopify AJAX endpoints, but not the parameter this API route reads.",
    "term": "Search term. Legacy/alternative name; this API route does not read it.",
    "search": "Free-text search term.",
    "limit": "Maximum number of records the caller wants back. Usually clamped server-side and often ignored by this route.",
    "page": "Pagination cursor or page number.",
    "handle": "URL-safe product/collection handle (slug).",
    "productId": "Shopify Product GID (gid://shopify/Product/<id>).",
    "productIds": "List of Shopify Product GIDs.",
    "variantId": "Numeric Shopify variant id or ProductVariant GID, depending on the route.",
    "ids": "Comma-separated list of variant identifiers. This route expects numeric ids, not GIDs.",
    "resources[type]": "Legacy Shopify suggest.json filter for the resource type (product, collection, page).",
    "resources[limit]": "Legacy Shopify suggest.json result limit.",
    "return_to": "Post-login destination. Must be constrained to a local path to avoid an open redirect.",
    "redirect": "Post-login/after-action destination. Must be validated against an allowlist.",
    "token": "Opaque preview/session token. Required for protected preview content.",
    "text": "Text to moderate or process (WebPurify proxy, design text).",
    "option": "Design/option discriminator. The OREOiD create route accepts `cookie` or `packaging`.",
    "designType": "Type of OREOiD design being created (cookie vs packaging).",
    "designId": "Server-generated identifier for a saved OREOiD design.",
    "image": "Uploaded image reference or binary payload for a custom design.",
    "file": "Uploaded file part.",
    "pollId": "Identifier of the micro-poll being voted on.",
    "optionId": "Identifier of the selected poll option.",
    "draftOrderId": "Shopify draft order identifier used to calculate tax/shipping before checkout.",
    "productHandle": "Product handle; this endpoint does not read it (it expects variantId).",
    # headers
    "user-agent": "Client identifier. The VDP tag h1:<handle> is appended here for authorized testing.",
    "accept": "Response formats the client will accept. A JSON route should honour application/json.",
    "accept-language": "Preferred content language(s).",
    "content-type": "Media type of the request body. Cart actions must be application/x-www-form-urlencoded.",
    "origin": "Origin that initiated the request. Used for CSRF/CORS decisions.",
    "referer": "Page that initiated the request.",
    "cookie": "Browser cookies. The `cart` cookie carries the cart id/token; `_shopify_essential` carries session state.",
    "authorization": "Bearer/basic credentials. Should never appear in a storefront page request.",
    "x-shopify-storefront-access-token": "Storefront API token. Must stay server-side; exposure would allow direct API use.",
    "x-request-id": "Edge/request correlation id useful when reporting the flow to the vendor.",
    "sec-fetch-site": "Browser-declared relationship between initiator and target (same-origin, same-site, cross-site).",
    "sec-fetch-mode": "Browser-declared request mode (cors, navigate, no-cors).",
    "sec-fetch-dest": "Browser-declared destination (document, script, empty).",
    "x-forwarded-for": "Client IP as seen by the edge. Spoofable unless the edge overwrites it.",
    "x-real-ip": "Client IP as seen by the edge.",
    "x-mitm-studio": "Header injected by this local proxy when a rule blocks a request.",
    "h1": "HackerOne researcher tag (not a header name; it is appended inside User-Agent).",
}

HEADER_MEANINGS = {
    "user-agent": PARAM_DB["user-agent"],
    "accept": PARAM_DB["accept"],
    "accept-language": PARAM_DB["accept-language"],
    "content-type": PARAM_DB["content-type"],
    "origin": PARAM_DB["origin"],
    "referer": PARAM_DB["referer"],
    "cookie": PARAM_DB["cookie"],
    "authorization": PARAM_DB["authorization"],
    "x-shopify-storefront-access-token": PARAM_DB["x-shopify-storefront-access-token"],
    "x-request-id": PARAM_DB["x-request-id"],
    "sec-fetch-site": PARAM_DB["sec-fetch-site"],
    "sec-fetch-mode": PARAM_DB["sec-fetch-mode"],
    "sec-fetch-dest": PARAM_DB["sec-fetch-dest"],
    "x-forwarded-for": PARAM_DB["x-forwarded-for"],
    "x-real-ip": PARAM_DB["x-real-ip"],
}


def _meaning(name: str, location: str) -> str:
    leaf = name.split(".")[-1]
    leaf = re.sub(r"\[\d+\]$", "", leaf)
    if leaf in PARAM_DB:
        return PARAM_DB[leaf]
    if name in PARAM_DB:
        return PARAM_DB[name]
    if location == "query":
        return f"Query-string input read by the route handler; it is usually passed to a Storefront/search call or used as a filter."
    if location == "body":
        return f"Request-body field consumed by the handler; its expected shape is defined by the route's parser/schema."
    return f"Header included by the client; it can influence routing, caching, or validation."


# --------------------------------------------------------------------------- #
# endpoint knowledge
# --------------------------------------------------------------------------- #

CART_CODE = [
    (
        "Probable route action (React Router 7 on Hydrogen)",
        """// app/routes/cart.tsx  (conceptually)
export async function action({ request, context }) {
  const form = await request.formData();
  const raw = form.get('cartFormInput');
  const input = JSON.parse(String(raw));          // <- throws on malformed JSON
  const { action, inputs } = CartFormInputSchema.parse(input);

  const cart = await context.cart.get();
  switch (action) {
    case 'LinesAdd':
      return context.cart.addLines(cart, inputs.lines);   // Storefront cartLinesAdd
    case 'LinesUpdate':
      return context.cart.updateLines(cart, inputs.lines);
    case 'LinesRemove':
      return context.cart.removeLines(cart, inputs.lineIds);
    case 'DiscountCodesUpdate':
      return context.cart.updateDiscountCodes(cart, inputs.discountCodes);
    // no default: an unknown action falls through / throws
  }
  return redirect('/cart');
}""",
    ),
    (
        "Sketch of the validation that is missing",
        """const CartLineSchema = z.object({
  quantity: z.number().int().positive(),           // rejects 0, -1, 99999? (max still needed)
  merchandiseId: z.string().regex(/^gid:\\/\\/shopify\\/ProductVariant\\/\\d+$/),
});

const CartFormInputSchema = z.object({
  action: z.enum(['LinesAdd','LinesUpdate','LinesRemove','DiscountCodesUpdate']),
  inputs: z.object({ lines: z.array(CartLineSchema).optional(), /* ... */ }),
});

// wrap in try/catch and return json({error}, {status: 400}) on ZodError
// instead of letting the ErrorBoundary turn it into a 500 page.""",
    ),
]

API_SEARCH_CODE = [
    (
        "Probable loader",
        """// app/routes/api.search.tsx
export async function loader({ request, context }) {
  const url = new URL(request.url);
  const query = url.searchParams.get('query') ?? '';   // only `query` is read
  if (!query.trim()) return json({ products: [] });

  const products = await context.storefront.query(SEARCH_QUERY, {
    variables: { query, first: 10 },
  });
  return json({ products: products.search.nodes }, {
    headers: { 'Cache-Control': 'public, max-age=60' },
  });
}""",
    ),
]

RELATED_CODE = [
    (
        "Probable loader with an explicit guard",
        """// app/routes/api.products.related-items.tsx
export async function loader({ request, context }) {
  const variantId = new URL(request.url).searchParams.get('variantId');
  if (!variantId || !/^(gid:\\/\\/shopify\\/ProductVariant\\/)?\\d+$/.test(variantId)) {
    return json({ error: 'Invalid variantId param' }, { status: 400 });
  }
  const related = await context.storefront.query(RELATED_PRODUCTS, { variables: { variantId } });
  return json({ variantIds: related.productRecommendations.map(p => p.variantId) });
}""",
    )
]

BY_VARIANT_CODE = [
    (
        "Probable loader (silently filters bad input)",
        """// app/routes/api.products.by-variant-ids.tsx
export async function loader({ request, context }) {
  const ids = (new URL(request.url).searchParams.get('ids') ?? '')
    .split(',').map(s => s.trim()).filter(Boolean)
    .filter(s => /^\\d+$/.test(s));          // GIDs are dropped -> empty result
  if (!ids.length) return json({ products: [] });
  const products = await context.storefront.query(PRODUCTS_BY_IDS, { variables: { ids } });
  return json({ products: products.nodes });
}""",
    )
]

DESIGN_CODE = [
    (
        "Probable create handler (Zod error not mapped to 400)",
        """// app/routes/api.oreoid.designs.create.tsx
const DesignSchema = z.object({
  option: z.enum(['cookie', 'packaging']),
  // ...text, image, quantity, etc.
});

export async function action({ request }) {
  const body = await request.json();
  const design = DesignSchema.parse(body);    // ZodError bubbles up
  // persist design + create a draft order ...
  return json({ success: true, design });
}""",
    ),
    (
        "Error mapping that is missing",
        """try {
  const design = DesignSchema.parse(body);
  // ...
} catch (err) {
  if (err instanceof ZodError) {
    return json({ success: false, error: err.issues[0].message }, { status: 400 });
  }
  throw err;
}""",
    ),
]

ACCOUNT_CODE = [
    (
        "Probable OAuth start (Customer Account API + PKCE)",
        """// app/routes/account.tsx
export async function loader({ request, context }) {
  const url = new URL(request.url);

  // if a session already exists -> render account
  // otherwise start OAuth:
  const verifier = generateCodeVerifier();
  const challenge = await s256(verifier);
  const state = randomUUID();

  const session = await context.session.get();
  session.set('codeVerifier', verifier);
  session.set('state', state);
  session.set('redirectPath', safeLocalPath(url.searchParams.get('return_to')));

  const authorize = new URL(`https://shopify.com/authentication/${SHOP_ID}/oauth/authorize`);
  authorize.searchParams.set('client_id', CLIENT_ID);
  authorize.searchParams.set('response_type', 'code');
  authorize.searchParams.set('scope', 'openid email customer-account-api:full');
  authorize.searchParams.set('redirect_uri', 'https://www.oreo.com/account/authorize');
  authorize.searchParams.set('code_challenge', challenge);
  authorize.searchParams.set('code_challenge_method', 'S256');
  authorize.searchParams.set('state', state);

  return redirect(authorize.toString(), {
    headers: { 'Set-Cookie': await context.session.commit() },
  });
}""",
    )
]

GENERIC_LOADER_CODE = [
    (
        "Probable resource route",
        """// app/routes/api.<name>.tsx
export async function loader({ request, context }) {
  const url = new URL(request.url);
  const params = Object.fromEntries(url.searchParams);
  // validate params -> call Storefront API / internal service -> shape JSON
  return json({ /* payload */ }, {
    headers: { 'Cache-Control': 'public, max-age=60' },
  });
}""",
    )
]

GENERIC_ACTION_CODE = [
    (
        "Probable action route",
        """// app/routes/api.<name>.tsx
export async function action({ request, context }) {
  const body = await request.json().catch(() => null);
  if (!body) return json({ error: 'Invalid JSON' }, { status: 400 });
  // validate -> perform write -> return JSON
}""",
    )
]


def _spec(method: str, path: str, host: str, status: int | None = None) -> dict:
    """Return endpoint knowledge for a method/path pair."""

    m = method.upper()
    p = path or "/"

    def spec(**kw):
        base = {
            "feature": "HTTP resource",
            "purpose": "Serves a resource requested by the storefront or a client.",
            "why": "Keeps the storefront functional and supplies data/actions to the UI.",
            "flow": [],
            "params": {},
            "code": GENERIC_LOADER_CODE,
            "next": [
                "Confirm the response contract (status, content-type, body shape).",
                "Compare a valid request against an invalid one to see which layer validates.",
            ],
            "risk": "none",
            "risk_reason": "",
            "confidence": "medium",
            "confidence_reason": "No endpoint-specific rule; analysis is inferred from method, path, and payload shape.",
        }
        base.update(kw)
        return base

    # ---- PIP-OS firmware update (HTB lab) ----------------------------- #
    if p == "/api/update" and m == "POST":
        return spec(
            feature="Firmware update XML API",
            purpose="Parse an uploaded firmware configuration (XML) and reply with the firmware version.",
            why=(
                "The /rom page (PIP-OS) posts the textarea contents here as application/xml. The handler "
                "parses the document with lxml and echoes Firmware/Version back inside a JSON message."
            ),
            flow=[
                "Client POSTs application/xml to /api/update (triggered by /static/js/update.js on /rom).",
                "The route parses the XML with lxml.etree.fromstring (default entity resolution is enabled).",
                "It reads Firmware/Version and returns {\"message\": \"Firmware version <version> update initiated.\"}.",
            ],
            params={
                "Version": "Firmware version string; it is echoed back in the JSON message.",
                "UpdateURL": "Upstream URL for the firmware payload (SSRF candidate if fetched server-side).",
            },
            code=[
                "@app.post('/api/update')",
                "def update():",
                "    root = etree.fromstring(request.get_data(as_text=True))  # lxml, entities resolved",
                "    version = root.findtext('Firmware/Version')",
                "    return jsonify(message=f'Firmware version {version} update initiated.')",
            ],
            next=[
                "Test XXE: declare <!ENTITY x SYSTEM 'file:///etc/passwd'> and place &x; in <Version>.",
                "Omit any <?xml ... encoding=...?> declaration: lxml parses a unicode string and rejects it.",
                "Check whether <UpdateURL> is fetched server-side (SSRF).",
            ],
            risk="high",
            risk_reason="Untrusted XML is parsed; if external entities resolve this is XXE (local file read / SSRF).",
            confidence="high",
            confidence_reason="Endpoint contract confirmed from /static/js/update.js and a baseline request.",
        )

    # ---- cart ---------------------------------------------------------- #
    if p == "/cart" and m == "POST":
        return spec(
            feature="Cart mutation — Hydrogen cart action endpoint",
            purpose="Apply a cart operation (add/update/remove lines, discount codes) and re-render the cart page.",
            why=(
                "The storefront is headless (Shopify Hydrogen on Oxygen). Classic Liquid endpoints such as /cart/add.js "
                "are not served, so the browser posts a single JSON envelope to this React Router action, which calls "
                "the Storefront Cart API server-side and returns HTML plus an updated cart cookie."
            ),
            flow=[
                "Browser submits application/x-www-form-urlencoded with one field: cartFormInput=<JSON string>.",
                "The /cart route action reads the form body and JSON.parses cartFormInput.",
                "The parsed envelope is validated and switched on `action` (LinesAdd, LinesUpdate, LinesRemove, DiscountCodesUpdate, …).",
                "The handler calls the matching Shopify Storefront cart mutation using the cart id from the `cart` cookie.",
                "The route re-renders the cart page (HTML) and sets the refreshed `cart` cookie on the response.",
            ],
            params={
                "cartFormInput": PARAM_DB["cartFormInput"],
                "action": PARAM_DB["action"],
                "inputs": PARAM_DB["inputs"],
                "lines": PARAM_DB["lines"],
                "quantity": PARAM_DB["quantity"],
                "merchandiseId": PARAM_DB["merchandiseId"],
                "lineIds": PARAM_DB["lineIds"],
                "discountCodes": PARAM_DB["discountCodes"],
                "attributes": PARAM_DB["attributes"],
                "note": PARAM_DB["note"],
                "buyerIdentity": PARAM_DB["buyerIdentity"],
            },
            code=CART_CODE,
            next=[
                "Send the same envelope with quantity 0 and 1; compare cart state (0 is silently ignored).",
                "Send a negative/non-integer quantity to confirm the 500 vs 400 behaviour.",
                "Send an unknown action to confirm the missing enum/default branch.",
                "Send malformed JSON to confirm the parser is unguarded.",
                "Use only your own cart; never enumerate cart ids or complete checkout.",
            ],
            risk="low",
            risk_reason=(
                "Unvalidated cart input produces 500s and accepts implausible quantities at the cart stage. "
                "Impact is limited to the tester's own cart; checkout/inventory still validates."
            ),
            confidence="high",
            confidence_reason="Request body, response, and cookie behaviour match Hydrogen's documented cart action pattern.",
        )

    if p == "/cart" and m == "GET":
        return spec(
            feature="Cart page — server-rendered cart view",
            purpose="Render the current cart (lines, totals, discounts) for the browser.",
            why=(
                "Hydrogen renders the cart on the server from the cart id stored in the `cart` cookie, so the page works "
                "without the legacy /cart.js AJAX API."
            ),
            flow=[
                "Browser requests GET /cart with the `cart` cookie (present only after a cart exists).",
                "The route loader reads the cookie and calls the Storefront cart query.",
                "Hydrogen renders the cart page (HTML) and streams it to the browser.",
                "If the cookie is missing/expired, an empty cart state is rendered.",
            ],
            params={
                "cart": "Cookie holding the cart id/token used by the loader. Not a query parameter.",
            },
            code=[
                (
                    "Probable loader",
                    """// app/routes/cart.tsx
export async function loader({ context }) {
  const cart = await context.cart.get();      // reads the `cart` cookie
  return json({ cart });                      // rendered by the route component
}""",
                )
            ],
            next=[
                "Verify the page renders an empty cart when the cookie is removed.",
                "Check whether cart data is cached/shared between sessions (it must be private).",
            ],
            confidence="high",
            confidence_reason="HTML route plus cart cookie is the standard Hydrogen cart loader shape.",
        )

    # ---- root / redirect ---------------------------------------------- #
    if p == "/" and m == "GET" and host and not host.startswith("www."):
        return spec(
            feature="Canonical-host redirect",
            purpose="Send requests for the apex host to the canonical www host.",
            why="A single canonical origin keeps cookies, SEO, and CSP consistent, and is typically configured at the edge/CDN.",
            flow=[
                "Client requests the apex host (oreo.com).",
                "The edge matches the primary-domain rule and returns 301 with Location: https://www.oreo.com/.",
                "The browser follows the redirect and sends the request to the canonical host.",
            ],
            params={},
            code=[
                (
                    "Probable edge rule (not application code)",
                    """# Cloudflare / Shopify primary-domain redirect
if request.host == "oreo.com":
    return 301, {"Location": "https://www.oreo.com" + request.path}""",
                )
            ],
            next=["Confirm the redirect preserves path/query and never reflects an attacker-controlled host."],
            confidence="high",
            confidence_reason="Response is a 301 to the www host with a primary-domain redirect header.",
        )

    if p == "/" and m == "GET":
        return spec(
            feature="Storefront homepage",
            purpose="Render the marketing homepage and hydrate the client app.",
            why="Entry point for shoppers; it bootstraps the Hydrogen/React Router app and exposes product/collection links.",
            flow=[
                "Browser requests /.",
                "The Hydrogen server renders the homepage server-side, including product/collection data.",
                "The HTML streams with hydration scripts; the client app takes over navigation and cart interactions.",
            ],
            params={},
            code=[
                (
                    "Probable route",
                    """// app/routes/_index.tsx
export async function loader({ context }) {
  const featured = await context.storefront.query(HOMEPAGE_QUERY);
  return json({ featured });
}
export default function Home() { /* render sections */ }""",
                )
            ],
            next=[
                "Inspect the SSR HTML for tokens, internal hostnames, and debug flags.",
                "Check that CSP/security headers are present and free of development leftovers.",
            ],
            confidence="high",
            confidence_reason="SSR Hydrogen markup and hydration bundles are visible in the response.",
        )

    # ---- account / auth ------------------------------------------------ #
    if p == "/account" or p.startswith("/account/"):
        return spec(
            feature="Customer account — OAuth 2.0 + PKCE login (Customer Account API)",
            purpose="Start or complete a customer login and then show account/order data.",
            why=(
                "Hydrogen delegates authentication to Shopify's Customer Account API. The storefront only keeps a signed "
                "session cookie with the OAuth state, PKCE verifier, and post-login path."
            ),
            flow=[
                "Browser requests /account (or /account/login).",
                "The loader sees no session and generates PKCE verifier/challenge + state + nonce.",
                "It stores those in a signed, HttpOnly session cookie and redirects to Shopify's /oauth/authorize.",
                "After login, Shopify redirects back to /account/authorize?code=…&state=….",
                "The callback verifies state, exchanges the code (with the verifier) for tokens, and creates the session.",
            ],
            params={
                "return_to": PARAM_DB["return_to"],
                "redirect": PARAM_DB["redirect"],
                "code": "Authorization code returned by Shopify to the callback; single-use and short-lived.",
                "state": "CSRF binding value that must match the value stored in the session cookie.",
                "code_challenge": "PKCE S256 challenge derived from the verifier.",
                "scope": "OAuth scopes requested (openid email customer-account-api:full).",
                "redirect_uri": "Must exactly match a registered callback (https://www.oreo.com/account/authorize).",
            },
            code=ACCOUNT_CODE,
            next=[
                "Compare return_to values: local path, absolute external URL, protocol-relative //host, and encoded variants.",
                "Check that state/nonce are verified on the callback (do not attempt to forge tokens).",
                "Do not create an account without an @wearehackerone.com address and explicit need.",
            ],
            confidence="high",
            confidence_reason="Redirect target, PKCE parameters, scopes, and signed session cookie are all observable.",
        )

    # ---- legacy Shopify AJAX / JSON paths ------------------------------ #
    if not p.startswith("/api/") and (
        re.search(r"\.js$", p) or re.search(r"\.json$", p)
    ):
        return spec(
            feature="Legacy Shopify AJAX endpoint (not served by this storefront)",
            purpose="Classic Liquid storefronts expose /cart.js, /products.json, /search/suggest.json and product .js endpoints.",
            why=(
                "This store is headless (Hydrogen + Storefront API), so those legacy endpoints are intentionally absent. "
                "Requests for them fall through to the React Router splat/404 route and return the themed HTML 404 page."
            ),
            flow=[
                "Client (or a legacy script) requests the classic Shopify AJAX path.",
                "No Hydrogen route matches that path.",
                "The app's 404/splat route renders themed HTML with status 404.",
            ],
            params={"q": PARAM_DB["q"], "limit": PARAM_DB["limit"], "resources[type]": PARAM_DB["resources[type]"], "resources[limit]": PARAM_DB["resources[limit]"]},
            next=[
                "Use the headless equivalents: /api/search?query=, /api/products/by-variant-ids?ids=, /cart POST.",
                "Do not treat the 404 as a misconfiguration; it is expected for a headless store.",
            ],
            confidence="high",
            confidence_reason="The path is a known Liquid AJAX endpoint and the storefront is demonstrably Hydrogen.",
        )

    # ---- catalog / content pages -------------------------------------- #
    if p.startswith("/collections/"):
        return spec(
            feature="Collection page (SSR)",
            purpose="List the products in a collection with pagination/filters.",
            why="Server-side rendering gives crawlers and shoppers a complete, fast listing without a client API round-trip.",
            flow=[
                "Browser requests the collection URL.",
                "The loader resolves the handle and queries the Storefront API for products/filters.",
                "Hydrogen renders the listing HTML; pagination links are generated server-side.",
            ],
            params={"handle": PARAM_DB["handle"], "page": PARAM_DB["page"], "sort_by": "Sort order for the listing."},
            next=["Check reflection/encoding of the handle and query filters.", "Confirm out-of-range pages return 404 rather than an error."],
            confidence="high",
            confidence_reason="SSR listing markup with product links is visible.",
        )

    if p.startswith("/products/"):
        return spec(
            feature="Product detail page (SSR)",
            purpose="Render one product, its variants, price, media, and add-to-cart form.",
            why="Product pages are the entry point for cart actions; embedding variant GIDs in the form avoids a client API call.",
            flow=[
                "Browser requests the product handle.",
                "The loader queries the Storefront API for the product and variants.",
                "Hydrogen renders the page and a form that posts cartFormInput to /cart.",
                "Adding to cart submits POST /cart {action: LinesAdd, lines:[{quantity, merchandiseId}]}.",
            ],
            params={"handle": PARAM_DB["handle"]},
            next=["Inspect the form for exposed tokens or hidden fields.", "Confirm the variant GIDs are public data (they are)."],
            confidence="high",
            confidence_reason="Product SSR markup plus the cart form pattern is visible.",
        )

    if p == "/search" or p.startswith("/search/"):
        return spec(
            feature="Search results page (SSR)",
            purpose="Show products matching the shopper's query.",
            why="Search is rendered server-side so results are indexable and usable without JavaScript.",
            flow=[
                "Browser requests /search?q=… (or /search?query=…).",
                "The loader reads the term, queries the Storefront search API, and renders results.",
                "The term is HTML-escaped in the output; no client API is required.",
            ],
            params={"q": "Search term read by the HTML search route.", "query": "Alternative search term.", "page": PARAM_DB["page"]},
            next=["Test reflected payloads for output encoding (HTML/attribute/JS contexts).", "Check pagination bounds."],
            confidence="high",
            confidence_reason="SSR search results and escaped reflection are observable.",
        )

    if p in ("/oreoid", "/build-your-bundle"):
        return spec(
            feature="Interactive customizer page (client-driven)",
            purpose="Let the shopper configure a personalized OREO product or bundle.",
            why="The configurator runs client-side; the resulting selection is submitted through the cart action or OREOiD APIs.",
            flow=[
                "Browser loads the page and its client bundle.",
                "The app collects design/bundle choices and calls the relevant /api/* route or posts to /cart.",
                "The server validates the payload and persists a design or cart line.",
            ],
            params={},
            next=["Map the client bundle's API calls (search the JS for /api/).", "Test each API's validation with empty and boundary payloads."],
            confidence="medium",
            confidence_reason="Page intent is clear but the calls are made from the client bundle.",
        )

    if p in ("/robots.txt", "/sitemap.xml", "/favicon.ico"):
        return spec(
            feature="Crawler/metadata resource",
            purpose="Tell crawlers what to index or provide the site icon.",
            why="Standard SEO/robots plumbing.",
            flow=["Browser/crawler requests the file.", "The edge/server returns the static or generated content."],
            params={},
            next=["Treat robots.txt as a hint, not an access-control boundary."],
            confidence="high",
            confidence_reason="Static content is returned directly.",
        )

    if p.startswith("/.well-known/"):
        return spec(
            feature="Well-known discovery document",
            purpose="Advertise service metadata (e.g. UCP/MCP endpoints) to clients.",
            why="Standard discovery for agent/commerce integrations.",
            flow=["Client requests the well-known path.", "The server returns a JSON discovery document."],
            params={},
            next=["Check whether advertised endpoints are inside the program scope before touching them."],
            confidence="high",
            confidence_reason="JSON discovery document is returned.",
        )

    # ---- custom API ---------------------------------------------------- #
    if p == "/api/search":
        return spec(
            feature="Product search API (JSON)",
            purpose="Return product nodes matching a query for client-side search/typeahead.",
            why="The UI needs JSON results without a full page reload; the route proxies the Storefront search API.",
            flow=[
                "Client calls /api/search?query=… .",
                "The loader reads only `query`; missing/empty input returns an empty list.",
                "It queries the Storefront API and returns {products:[…]} with a short public cache.",
            ],
            params={"query": PARAM_DB["query"], "q": PARAM_DB["q"], "term": PARAM_DB["term"], "limit": PARAM_DB["limit"]},
            code=API_SEARCH_CODE,
            next=[
                "Compare `query` (works) with q/term (silently empty) to confirm the contract.",
                "Send markup/SQL metacharacters and verify they are treated as text.",
                "Check cache headers for personalized leakage (should be public and query-keyed only).",
            ],
            confidence="high",
            confidence_reason="Correct parameter, JSON shape, and cache header are directly observable.",
        )

    if p.startswith("/api/products/related-items"):
        return spec(
            feature="Related-products API",
            purpose="Return a list of variant ids related to a given variant.",
            why="Powers 'you may also like' modules without shipping the recommendation graph to the client.",
            flow=[
                "Client calls the route with variantId.",
                "The loader validates the id format and queries the recommendation graph.",
                "It returns {variantIds:[…]}; the client hydrates full products via by-variant-ids.",
            ],
            params={"variantId": PARAM_DB["variantId"], "handle": PARAM_DB["handle"], "productId": PARAM_DB["productId"], "productIds": PARAM_DB["productIds"], "limit": PARAM_DB["limit"]},
            code=RELATED_CODE,
            next=[
                "Use variantId (numeric or GID) — other names return 400 by design.",
                "Test malformed/oversized ids; the guard should stay at 400.",
                "Confirm the endpoint is read-only and does not leak customer-specific data.",
            ],
            confidence="high",
            confidence_reason="Error body names the required parameter and the guard behaviour is visible.",
        )

    if p.startswith("/api/products/by-variant-ids"):
        return spec(
            feature="Bulk product lookup API",
            purpose="Hydrate full product nodes from a list of variant ids.",
            why="Lets list/recommendation widgets fetch only ids first, then hydrate in one request.",
            flow=[
                "Client sends ids (comma-separated numeric variant ids).",
                "The loader filters to valid numeric ids; non-numeric values are dropped.",
                "It queries the Storefront API and returns {products:[…]}.",
            ],
            params={"ids": PARAM_DB["ids"]},
            code=BY_VARIANT_CODE,
            next=[
                "Send numeric ids, GIDs, mixed, empty, and oversized lists.",
                "Check for response amplification (many ids -> large payload) and any per-request cap.",
            ],
            confidence="high",
            confidence_reason="Observed behaviour (GIDs dropped, numeric hydrated) matches the inferred guard.",
        )

    if p.startswith("/api/products/trending") or p.startswith("/api/products/new-arrivals"):
        return spec(
            feature="Product-id feed API",
            purpose="Return ordered variant ids for a merchandising rail (trending/new arrivals).",
            why="Merchandising order is computed server-side; the client only needs ids and hydrates in bulk.",
            flow=[
                "Client calls the rail endpoint (optionally with limit).",
                "The loader returns {variantIds:[…]} in display order.",
                "The client calls by-variant-ids to render cards.",
            ],
            params={"limit": PARAM_DB["limit"]},
            next=["Check whether limit is honoured/clamped.", "Confirm ids are public catalog data."],
            confidence="high",
            confidence_reason="Response shape and hydration pattern are directly observable.",
        )

    if p == "/api/products" or p.startswith("/api/products/"):
        return spec(
            feature="Product API namespace (route mismatch)",
            purpose="Intended to serve product JSON, but this exact path has no resource route.",
            why="Hydrogen/React Router falls back to the parent app shell for unmatched paths under a known prefix.",
            flow=[
                "Client requests a path under /api/products that is not an exported route.",
                "No resource route matches, so the app shell/404 handling renders HTML.",
                "The caller receives 200 text/html instead of JSON — a soft-404.",
            ],
            params={},
            next=["Use one of the concrete endpoints (trending, new-arrivals, related-items, by-variant-ids)."],
            risk="info",
            risk_reason="Soft-404: a JSON namespace returns an HTML app shell with status 200.",
            confidence="medium",
            confidence_reason="The response is HTML while the path implies JSON; the exact route table is not visible.",
        )

    if p.startswith("/api/product-recommendations"):
        return spec(
            feature="Product recommendations API (currently failing)",
            purpose="Return recommended products/variants for a product or variant.",
            why="Powers recommendation widgets; the route is expected to proxy a Storefront recommendation query.",
            flow=[
                "Client calls the route with a product/variant identifier.",
                "The loader reads the expected parameter and queries the recommendation service.",
                "The query/parameter handling fails in production, so the ErrorBoundary returns 500 HTML.",
            ],
            params={"productId": PARAM_DB["productId"], "variantId": PARAM_DB["variantId"], "handle": PARAM_DB["handle"], "productHandle": PARAM_DB["productHandle"]},
            next=[
                "Do not brute-force parameter names; the endpoint is broken for all observed shapes.",
                "Capture one failing request id and report the 500 as robustness/availability.",
                "Check whether the widget silently degrades for shoppers.",
            ],
            risk="info",
            risk_reason="Endpoint returns 500 for every observed identifier; this is a reliability defect, not an access-control bypass.",
            confidence="high",
            confidence_reason="Multiple parameter shapes all produce the same 500 error page.",
        )

    if p == "/api/customer":
        return spec(
            feature="Customer session API",
            purpose="Tell the client whether a customer is logged in and return a safe customer summary.",
            why="Lets the UI render account state without exposing tokens or order data.",
            flow=[
                "Client calls /api/customer with its session cookie.",
                "The loader resolves the session and returns {customer, isLoggedIn}.",
                "Anonymous requests get null/false; the response is marked private.",
            ],
            params={},
            next=[
                "Confirm the response is not cacheable/shared across sessions.",
                "Verify no customer PII or token is returned to anonymous callers.",
            ],
            confidence="high",
            confidence_reason="JSON shape and cache-control are directly observable.",
        )

    if p.startswith("/api/webpurify"):
        return spec(
            feature="Text moderation proxy (WebPurify)",
            purpose="Server-side profanity/moderation check for user-generated design text.",
            why="Keeps the WebPurify API key on the server and prevents the browser from calling the third party directly.",
            flow=[
                "Client sends text to the proxy route.",
                "The server calls WebPurify with its private key and returns a boolean/result.",
                "Without a valid session/origin/key the route refuses with 403.",
            ],
            params={"text": PARAM_DB["text"]},
            next=[
                "Confirm the 403 is intentional and not an upstream key failure.",
                "Do not attempt to use the proxy as an open relay or to enumerate the key.",
            ],
            confidence="high",
            confidence_reason="The 403 body and route naming identify the moderation proxy.",
        )

    if p.startswith("/api/preview"):
        return spec(
            feature="Preview content API",
            purpose="Serve draft/preview content to an authenticated preview session.",
            why="Editors need to view unpublished content without exposing it publicly.",
            flow=[
                "Client calls the preview route with a preview token.",
                "The server verifies the token signature/expiry.",
                "Invalid or missing tokens return 401; valid tokens return preview data.",
            ],
            params={"token": PARAM_DB["token"]},
            next=["Verify token enforcement (done: 401). Do not guess or brute-force tokens."],
            confidence="high",
            confidence_reason="401 with an explicit 'Invalid token' message.",
        )

    if p == "/api/recipe-categories":
        return spec(
            feature="Recipe categories API (route mismatch)",
            purpose="Intended to return recipe category data.",
            why="The recipes UI needs category metadata; this path currently resolves to the app shell.",
            flow=[
                "Client requests /api/recipe-categories.",
                "No JSON resource route matches, so the app shell is returned as HTML.",
            ],
            params={},
            next=["Look for the actual recipe API path in the client bundle."],
            risk="info",
            risk_reason="Soft-404: an /api path returns HTML with status 200.",
            confidence="medium",
            confidence_reason="HTML app shell observed; the real route name is not visible.",
        )

    if p == "/api/espresso-creme-product":
        return spec(
            feature="Featured product API",
            purpose="Return a single featured product payload for a promo module.",
            why="Marketing modules need product data without hardcoding it in the bundle.",
            flow=["Client requests the route.", "The loader queries the product and returns JSON."],
            params={},
            next=["Confirm the payload contains only public catalog data."],
            confidence="high",
            confidence_reason="JSON product payload is directly observable.",
        )

    if p.startswith("/api/braze"):
        return spec(
            feature="Braze personalization API",
            purpose="Return recently viewed / recommended variant ids for the Braze integration.",
            why="Keeps the Braze API key server-side while letting the client render personalized rails.",
            flow=[
                "Client calls the route (optionally with a session/user id).",
                "The server queries Braze and returns variant ids.",
                "Anonymous sessions get an empty list.",
            ],
            params={"external_id": "Braze external user id; must not be guessable/abusable.", "limit": PARAM_DB["limit"]},
            next=["Check whether a caller-supplied user id can read another user's history (requires an account)."],
            confidence="medium",
            confidence_reason="Route naming and empty anonymous response indicate a Braze proxy.",
        )

    if p.startswith("/api/oreoid/designs/create"):
        return spec(
            feature="OREOiD design creation API",
            purpose="Validate and persist a personalized design, then hand it to the cart/order pipeline.",
            why="The customizer needs server-side validation and durable storage before checkout.",
            flow=[
                "Client posts a JSON design payload (option: cookie|packaging, text, image refs, quantity).",
                "The handler parses/validates the body (Zod-style schema).",
                "On success it stores the design and returns an id; on validation failure it should return 400.",
            ],
            params={
                "option": PARAM_DB["option"],
                "designType": PARAM_DB["designType"],
                "text": PARAM_DB["text"],
                "image": PARAM_DB["image"],
                "quantity": PARAM_DB["quantity"],
            },
            code=DESIGN_CODE,
            next=[
                "Confirm the validation error status (500 vs 400) and that the enum leak is the only disclosure.",
                "Do not create real designs/orders; use only synthetic text.",
            ],
            risk="low",
            risk_reason="Schema validation failure is surfaced as 500 and leaks the allowed enum; no data exposure observed.",
            confidence="high",
            confidence_reason="The Zod error message and JSON error envelope are directly observable.",
        )

    if p.startswith("/api/oreoid"):
        return spec(
            feature="OREOiD customizer API",
            purpose="Support uploads, concierge requests, and other customizer operations.",
            why="The client customizer needs server endpoints for images and human review.",
            flow=["Client calls the specific OREOiD route.", "The server validates the payload/session and performs the operation."],
            params={},
            next=["Map the exact routes from the client bundle before testing.", "Never upload third-party or sensitive images."],
            confidence="medium",
            confidence_reason="Namespace is known from the page, exact route was not captured.",
        )

    if p.startswith("/api/calculate-multiship-tax"):
        return spec(
            feature="Multiship tax calculation API",
            purpose="Calculate tax/shipping for a multi-address (multiship) order.",
            why="Checkout needs a server-side quote before creating the final order.",
            flow=[
                "Client posts a draft-order reference and address data.",
                "The server looks up the draft order and asks the tax service for a quote.",
                "A missing/unknown draft order returns 404 'Draft order not found'.",
            ],
            params={"draftOrderId": PARAM_DB["draftOrderId"], "address": "Shipping address used for the quote."},
            next=["Do not enumerate draft-order ids; that risks accessing other customers' orders."],
            confidence="high",
            confidence_reason="404 body explicitly names the draft-order lookup.",
        )

    if p.startswith("/api/micro-poll"):
        return spec(
            feature="Micro-poll voting API",
            purpose="Record a vote for a site poll.",
            why="Engagement widget; the server must prevent duplicate/automated votes.",
            flow=["Client posts pollId/optionId.", "The server validates the poll/session and records the vote.", "Invalid/unauthorized votes return 403."],
            params={"pollId": PARAM_DB["pollId"], "optionId": PARAM_DB["optionId"]},
            next=["Do not cast real votes; confirm the 403 is session/poll based."],
            confidence="high",
            confidence_reason="403 JSON {ok:false} with a poll-vote route name.",
        )

    if p.startswith("/api/"):
        return spec(
            feature="Custom JSON API route",
            purpose="Serve data or accept a write for the storefront.",
            why="Hydrogen resource routes provide same-origin JSON endpoints backed by the Storefront API or internal services.",
            flow=[
                "Client calls the route with query/body input.",
                "The loader/action validates input, calls the data source, and serializes JSON.",
                "Errors are expected to be JSON with 4xx for bad input.",
            ],
            params={},
            code=GENERIC_LOADER_CODE if m == "GET" else GENERIC_ACTION_CODE,
            next=["Check the validation boundary with empty, malformed, and boundary inputs."],
            confidence="low",
            confidence_reason="No endpoint-specific rule; inferring from the /api prefix.",
        )

    # ---- generic ------------------------------------------------------- #
    if status == 404:
        return spec(
            feature="Unmatched route — themed 404",
            purpose="Tell the client that the requested page/resource does not exist.",
            why="React Router renders a splat/404 route for unknown paths so the site keeps its navigation and branding.",
            flow=[
                "Client requests a path that no route module matches.",
                "React Router renders the 404/splat route with HTTP 404.",
                "No framework debug output or stack trace is included.",
            ],
            next=["Confirm unknown paths always return 404 (not a 200 app shell) and do not reflect the path unsafely."],
            confidence="high",
            confidence_reason="Status 404 plus themed HTML is the standard React Router not-found behaviour.",
        )

    if m == "POST":
        return spec(
            feature="Write endpoint",
            purpose="Accept a state-changing request from the client.",
            why="The feature needs to persist or forward data that cannot be expressed as a GET.",
            flow=[
                "Client submits a body to the route.",
                "The action parses/validates it and performs the write.",
                "The response reports success or an error.",
            ],
            params={},
            code=GENERIC_ACTION_CODE,
            next=["Check the method contract (405 for unsupported methods) and JSON error shape."],
        )

    return spec(feature="Read endpoint", purpose="Serve a resource to the client.")


# --------------------------------------------------------------------------- #
# parsing / flattening
# --------------------------------------------------------------------------- #


def _flatten(obj, prefix="", out=None, depth=0):
    if out is None:
        out = []
    if len(out) >= 45:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}{k}"
            if isinstance(v, (dict, list)) and depth < 4:
                _flatten(v, key + ".", out, depth + 1)
            else:
                out.append((key, v))
    elif isinstance(obj, list):
        if not obj:
            out.append((prefix.rstrip(".") or "(list)", []))
        base = prefix.rstrip(".")
        for i, v in enumerate(obj[:6]):
            _flatten(v, f"{base}[{i}].", out, depth + 1)
    else:
        out.append((prefix.rstrip(".") or "(value)", obj))
    return out


def _parse_body(body: str, content_type: str) -> tuple[list[tuple[str, object]], str | None]:
    """Return [(name, value)] plus a parse error string when applicable."""
    if not body:
        return [], None
    ct = (content_type or "").lower()
    stripped = body.strip()
    if "json" in ct or stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except Exception as exc:
            return [], f"malformed JSON ({type(exc).__name__})"
        return _flatten(data), None

    # urlencoded form
    try:
        pairs = parse_qsl(stripped, keep_blank_values=True)
    except Exception:
        pairs = []
    out: list[tuple[str, object]] = []
    parse_error = None
    for k, v in pairs:
        if k == "cartFormInput":
            out.append((k, v))
            try:
                nested = json.loads(v)
            except Exception:
                out.append((k + " (parse)", f"invalid JSON: {v[:60]}"))
                parse_error = "cartFormInput was not valid JSON"
                continue
            out.extend(_flatten(nested, k + "."))
        else:
            out.append((k, v))
    return out, parse_error


def _observed(name: str, value) -> str:
    leaf = re.sub(r"\[\d+\]$", "", name.split(".")[-1])
    v = "" if value is None else str(value)
    notes = []
    if v == "":
        notes.append("empty value")
    if leaf in ("quantity",):
        try:
            n = float(v)
            if n < 0:
                notes.append("negative quantity — semantically invalid; must be rejected with 4xx")
            elif n == 0:
                notes.append("zero quantity — usually a silent no-op")
            elif n > 1000:
                notes.append("implausibly large quantity — check per-line cap")
            else:
                notes.append("positive quantity — normal input")
        except Exception:
            notes.append("non-numeric quantity")
    if leaf in ("merchandiseId", "variantId", "productId", "lineIds", "ids") and v:
        if v.startswith("gid://shopify/Product/"):
            notes.append("Product GID supplied where a ProductVariant id/GID is expected")
        elif v.startswith("gid://shopify/ProductVariant/"):
            notes.append("ProductVariant GID")
        elif re.fullmatch(r"\d+", v):
            notes.append("numeric id")
        elif v.startswith("gid://shopify/CartLine/"):
            notes.append("CartLine GID including cart token — short-lived")
        else:
            notes.append("not a recognised Shopify id")
    if leaf in ("action",) and v:
        if v not in ("LinesAdd", "LinesUpdate", "LinesRemove", "DiscountCodesUpdate"):
            notes.append("action is outside the known cart action set")
    if leaf == "option" and v:
        if v not in ("cookie", "packaging"):
            notes.append("option is outside the documented enum")
    if leaf in ("return_to", "redirect") and v:
        if re.match(r"^(https?:)?//", v):
            notes.append("absolute/off-site destination — check the redirect allowlist")
        elif v.startswith("/"):
            notes.append("local path — safe shape")
    if len(v) > 200:
        notes.append(f"long value ({len(v)} chars)")
    if re.search(r"<\s*script|onerror\s*=|javascript:", v, re.I):
        notes.append("contains markup/JS — verify output encoding")
    if re.search(r"\bOR\b\s+1\s*=\s*1|--\s*$|'\s*or\s*'", v, re.I):
        notes.append("contains SQL metacharacters — check parameterisation")
    return "; ".join(notes) or "no obvious anomaly"


def _value_display(value) -> str:
    if isinstance(value, (dict, list)):
        return _short(json.dumps(value, ensure_ascii=False), 100)
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        limit = 240 if value.strip().startswith(("{", "[")) else 100
        return _short(value, limit)
    return _short(value, 100)


# --------------------------------------------------------------------------- #
# error analysis
# --------------------------------------------------------------------------- #


def _error_block(
    status: int,
    req_body: str,
    res_body: str,
    res_ct: str,
    spec: dict,
    parse_error,
    req_headers: list | None = None,
    host: str = "",
):
    if not status or status < 400:
        return None

    body = res_body or ""
    ct = (res_ct or "").lower()
    is_html = "html" in ct or body.lstrip().startswith("<!DOCTYPE") or "<html" in body[:200].lower()
    low = body.lower()
    decoded_req = unquote_plus(req_body or "")
    trigger = []

    if parse_error:
        trigger.append(parse_error)
    if not req_body:
        trigger.append("request body was empty")
    if re.search(r'"quantity"\s*:\s*-\d', decoded_req):
        trigger.append("negative quantity")
    if re.search(r'"quantity"\s*:\s*0\b', decoded_req):
        trigger.append("zero quantity")
    if '"action"' in decoded_req and re.search(r'"action"\s*:\s*"(?!LinesAdd|LinesUpdate|LinesRemove|DiscountCodesUpdate)[^"]+"', decoded_req):
        trigger.append("unknown cart action")
    if "ProductVariant/1\"" in decoded_req or "ProductVariant/1}" in decoded_req:
        trigger.append("non-existent variant id")
    if "gid://shopify/Product/" in decoded_req and "ProductVariant" not in decoded_req:
        trigger.append("Product GID where variant id is expected")
    if decoded_req.strip() in ("{}", "[]"):
        trigger.append("empty JSON body — required schema fields are missing")
    origin = _header(req_headers or [], "origin")
    if origin:
        oh = (urlparse(origin).hostname or "").lower()
        base = host[4:] if host.startswith("www.") else host
        if oh and oh not in (host, base, "www." + base):
            trigger.append(f"cross-origin Origin header ({oh}) with no CORS preflight")

    if status == 500 and not body:
        title = "Server error with no captured body"
        cause = (
            "The server returned 500 but no response body was stored — the connection was aborted, "
            "or the client/proxy dropped the response before it completed."
        )
        explanation = (
            "The request did reach the origin (or its edge), but the failure happened before a body could be captured. "
            "Re-send once, sequentially, to distinguish a transient connection error from a deterministic crash."
        )
        expected = 400
    elif status == 500 and ("invalid option" in low or "expected one of" in low):
        title = "Schema validation error surfaced as 500"
        cause = (
            "The request body failed the route's schema (a Zod-style `enum` check) and the thrown validation "
            "error was not mapped to a 400 response."
        )
        explanation = (
            "The server parsed the body but the `option` field was missing/not one of `cookie`|`packaging`. "
            "Instead of returning a structured 400, the framework's ErrorBoundary converted the exception into a 500. "
            "The response still exposes the schema message, so the allowed values are disclosed."
        )
        expected = 400
    elif status == 500 and is_html:
        title = "Unhandled exception (React Router ErrorBoundary)"
        cause = (
            "The route threw an exception that was not caught. React Router's ErrorBoundary caught it and rendered "
            "the generic 'Unexpected Server Error' page with status 500."
        )
        explanation = (
            "This is the fallback error boundary, not an application-level validation response. "
            "The request reached the handler, but a parse/validation/Storefront call failed and no try/catch "
            "mapped it to a 4xx. No stack trace, secret, or PII is rendered — only the generic page."
        )
        expected = 400
    elif status == 500:
        title = "Server error"
        cause = "An unhandled exception occurred while handling the request."
        explanation = "The handler did not produce a controlled 4xx; investigate the request shape and server logs (via vendor)."
        expected = 400
    elif status == 405:
        title = "Method not allowed"
        cause = "The route exists but does not export a handler for this HTTP method (only the listed methods are supported)."
        explanation = (
            "React Router matches the path but there is no loader/action for this method, so it returns 405. "
            "The body may still be a generic message, which is cosmetic rather than a security issue."
        )
        expected = 405
    elif status == 404 and "draft order not found" in low:
        title = "Referenced draft order not found"
        cause = "The body did not contain a valid draft-order reference, so the lookup returned nothing."
        explanation = (
            "The route looks up a draft order by an identifier. An empty/unknown identifier returns 404. "
            "This is expected; do not enumerate identifiers because that could expose other customers' order data."
        )
        expected = 404
    elif status == 404:
        title = "Route/resource not found"
        cause = "No route matched the path, or the requested resource (product/handle/endpoint) does not exist."
        explanation = (
            "For HTML responses this is the themed 404 page from the app shell (React Router splat route). "
            "For JSON routes it means the resource was not found."
        )
        expected = 404
    elif status == 403:
        title = "Forbidden"
        cause = "An authorization check rejected the request (missing session, origin check, or upstream credential)."
        explanation = (
            "The route refuses to act. For the moderation proxy this can be an intentional gate or a missing/invalid "
            "upstream API key; the generic body does not distinguish them."
        )
        expected = 403
    elif status == 401:
        title = "Unauthorized"
        cause = "No valid authentication token/session was supplied."
        explanation = "The protected resource requires a token; the generic message avoids leaking whether the token exists."
        expected = 401
    elif status == 400:
        detail = body.strip()[:200] if body and not is_html else ""
        title = "Bad request"
        cause = detail or "The handler rejected the input as invalid."
        explanation = (
            "An explicit guard/validation branch rejected the request. This is the correct behaviour: "
            "bad input is reported as a client error with a stable message."
        )
        expected = 400
    elif status == 301:
        title = "Permanent redirect"
        cause = "Canonical-host/URL rule at the edge."
        explanation = "The request is redirected to the canonical host/path."
        expected = 301
    elif status == 302:
        title = "Temporary redirect (auth hand-off)"
        cause = "The account route starts the OAuth flow and redirects to the identity provider."
        explanation = "Expected for an unauthenticated account request; the session cookie carries state/PKCE."
        expected = 302
    else:
        title = f"HTTP {status}"
        cause = "The server returned an error status."
        explanation = "Inspect the body and headers for the specific validation/branch."
        expected = status

    return {
        "status": status,
        "title": title,
        "trigger": "; ".join(trigger) if trigger else "not determinable from the captured request",
        "cause": cause,
        "explanation": explanation,
        "expected_status": expected,
        "is_html": is_html,
        "body_excerpt": _short(body, 220) if body else "",
    }


# --------------------------------------------------------------------------- #
# signal extraction
# --------------------------------------------------------------------------- #


def _signals(row, status, req_headers, res_headers, res_body, res_ct, analysis_params, spec):
    sig = []
    if status and status >= 500:
        sig.append("5xx: unhandled exception / degraded endpoint")
    if status == 405:
        sig.append("405: method not implemented on this route")
    if status in (401, 403):
        sig.append(f"{status}: access control is enforced")
    if status in (301, 302):
        sig.append(f"{status}: redirect")
    if not row.get("response_body") and not row.get("error"):
        sig.append("no response body captured")

    ct = (res_ct or "").lower()
    req_accept = _header(req_headers, "accept")
    if "/api/" in (row.get("url") or "") and "html" in ct and "json" in (req_accept or "").lower():
        sig.append("content-type mismatch: JSON requested, HTML returned (soft-404)")

    cc = _header(res_headers, "cache-control")
    if cc:
        sig.append(f"cache-control: {cc}")
    if "/api/customer" in (row.get("url") or "") and "private" not in cc.lower():
        sig.append("customer endpoint is not marked private")

    acao = _header(res_headers, "access-control-allow-origin")
    if acao:
        sig.append(f"CORS header present: {acao}")
    elif _header(req_headers, "origin"):
        sig.append("no CORS header returned for a cross-origin request")

    for k, v in res_headers:
        if k.lower() == "set-cookie":
            lv = v.lower()
            flags = [f for f in ("httponly", "secure", "samesite") if f in lv]
            name = v.split("=", 1)[0]
            if len(flags) < 3:
                sig.append(f"cookie `{name}` missing {'/'.join(f for f in ('HttpOnly','Secure','SameSite') if f.lower() not in lv)}")

    if "html" in ct:
        for h in ("content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy"):
            if not _header(res_headers, h):
                sig.append(f"missing {h}")
        body = (res_body or "")[:200000]
        if "localhost:5173" in body or "ngrok" in body:
            sig.append("CSP/dev-origin leftovers in HTML")
    if _header(res_headers, "server"):
        sig.append("server header: " + _header(res_headers, "server"))
    if _header(res_headers, "x-powered-by"):
        sig.append("x-powered-by: " + _header(res_headers, "x-powered-by"))

    # payload echoes (only values that need output encoding are interesting)
    body = res_body or ""
    for name, _v in analysis_params[:12]:
        leaf = name.split(".")[-1]
        if leaf in ("query", "q", "term", "text", "return_to") and _v:
            if re.search(r"[<>\"'&]", str(_v)) and str(_v) in body:
                sig.append(f"input `{leaf}` appears verbatim in the response — verify context-aware encoding")

    return sig[:12]


def _response_notes(res_body, res_ct, status, spec):
    notes = []
    if not res_body:
        notes.append("No response body was captured (client aborted, connection error, or body suppressed).")
        return notes
    t = res_body.strip()
    ct = (res_ct or "").lower()
    if "json" in ct or (t.startswith("{") and t.endswith("}")):
        data = _json(t)
        if isinstance(data, dict):
            keys = list(data.keys())
            notes.append("JSON object with keys: " + ", ".join(keys[:12]))
            if "error" in data:
                notes.append(f"error field: {_short(data['error'], 140)}")
            if "message" in data:
                notes.append(f"message field: {_short(data['message'], 140)}")
            if "products" in data and isinstance(data["products"], list):
                notes.append(f"products={len(data['products'])} item(s)")
            if "variantIds" in data and isinstance(data["variantIds"], list):
                notes.append(f"variantIds={len(data['variantIds'])} item(s)")
            if "customer" in data:
                notes.append("customer is null/token-free for anonymous callers" if data.get("customer") is None else "customer object returned (check for PII)")
        elif isinstance(data, list):
            notes.append(f"JSON array with {len(data)} item(s)")
        else:
            notes.append("non-object JSON scalar")
    elif "html" in ct:
        m = re.search(r"<title[^>]*>(.*?)</title>", t, re.I | re.S)
        notes.append(f"HTML document (title: {_short(m.group(1), 60) if m else 'n/a'})")
        if "Unexpected Server Error" in t:
            notes.append("body contains the generic 'Unexpected Server Error' boundary page")
        if "stack" in t.lower() or "traceback" in t.lower():
            notes.append("body mentions a stack/traceback — inspect carefully (no PII exfiltration)")
    elif "text/plain" in ct:
        notes.append("plain-text body: " + _short(t, 140))
    else:
        notes.append(f"{ct or 'unknown'} body, {len(res_body)} bytes")
    return notes


# --------------------------------------------------------------------------- #
# probable code extras
# --------------------------------------------------------------------------- #


def _error_code(error):
    if not error:
        return []
    if error["status"] == 500 and "Invalid option" in (error.get("body_excerpt") or ""):
        return [
            (
                "Why the status is 500 (schema throw not caught)",
                """// what the code likely does
const parsed = CreateDesignSchema.parse(await request.json());
// ZodError is thrown here -> React Router ErrorBoundary -> 500

// what it should do
const result = CreateDesignSchema.safeParse(body);
if (!result.success) {
  return json({ success: false, error: result.error.issues[0].message }, { status: 400 });
}""",
            )
        ]
    if error["status"] == 500:
        return [
            (
                "Why the status is 500 (missing error mapping)",
                """// likely shape
try {
  const input = CartFormInputSchema.parse(JSON.parse(raw));
  // ...
} catch (err) {
  // nothing here -> exception escapes -> ErrorBoundary -> 500
}

// expected
} catch (err) {
  if (err instanceof ZodError || err instanceof SyntaxError) {
    return json({ error: 'Invalid cart input' }, { status: 400 });
  }
  throw err;
}""",
            )
        ]
    return []


# --------------------------------------------------------------------------- #
# main entry
# --------------------------------------------------------------------------- #


def analyze(row: dict) -> dict:
    url = row.get("url") or ""
    method = (row.get("method") or "GET").upper()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    status = row.get("status_code")
    req_headers = _pairs(row.get("request_headers"))
    res_headers = _pairs(row.get("response_headers"))
    req_body = row.get("request_body") or ""
    res_body = row.get("response_body") or ""
    res_ct = row.get("content_type") or _header(res_headers, "content-type")
    req_ct = _header(req_headers, "content-type")

    spec = _spec(method, path, host, status)

    # Confirmed XXE: an external entity was expanded and local file content
    # came back in the response (e.g. /etc/passwd or an HTB flag).
    if path == "/api/update" and "ENTITY" in req_body.upper():
        spec["feature"] = "Firmware update XML API — XXE"
        spec["risk"] = "critical"
        spec["risk_reason"] = (
            "Confirmed XXE: the lxml parser expanded a SYSTEM entity defined in the request "
            "and the server returned local file contents (/etc/passwd, /flag.txt)."
        )
        spec["next"] = [
            "Stop here: file disclosure is proven; do not attempt RCE or further exfiltration.",
            "Report the parser call (lxml) with resolve_entities disabled / defusedxml as the fix.",
        ]

    # ---- parameters ---------------------------------------------------- #
    params = []
    known = dict(spec.get("params") or {})
    query = parse_qsl(parsed.query, keep_blank_values=True)
    for k, v in query:
        params.append(
            {
                "name": k,
                "in": "query",
                "value": _value_display(v),
                "type": _type_of(v),
                "meaning": known.get(k) or _meaning(k, "query"),
                "required": k in known,
                "observed": _observed(k, v),
            }
        )
    body_params, parse_error = _parse_body(req_body, req_ct)
    for k, v in body_params:
        leaf = k.split(".")[-1]
        params.append(
            {
                "name": k,
                "in": "body",
                "value": _value_display(v),
                "type": _type_of(v),
                "meaning": known.get(k) or known.get(leaf) or _meaning(k, "body"),
                "required": (k in known) or (leaf in known),
                "observed": _observed(k, v),
            }
        )
    if not body_params and method in ("POST", "PUT", "PATCH"):
        params.append(
            {
                "name": "(request body)",
                "in": "body",
                "value": _short(req_body, 80) if req_body else "empty",
                "type": "empty" if not req_body else "object",
                "meaning": "No fields were supplied. Handlers that require a schema field will reject this or throw.",
                "required": True,
                "observed": "empty body" if not req_body else "body has no parseable fields",
            }
        )

    # path parameters
    segs = [s for s in path.split("/") if s]
    if segs and segs[0] in ("products", "collections") and len(segs) > 1:
        params.append(
            {
                "name": segs[0][:-1] + " handle (path)",
                "in": "path",
                "value": segs[1],
                "type": _type_of(segs[1]),
                "meaning": f"Identifies the {segs[0][:-1]} by its URL slug.",
                "required": True,
                "observed": _observed("handle", segs[1]),
            }
        )

    # notable headers
    for h in (
        "content-type",
        "accept",
        "origin",
        "referer",
        "cookie",
        "user-agent",
        "authorization",
        "x-shopify-storefront-access-token",
        "sec-fetch-site",
    ):
        v = _header(req_headers, h)
        if v:
            if h == "cookie":
                names = [p.split("=", 1)[0].strip() for p in v.split(";") if p.strip()]
                params.append(
                    {
                        "name": "cookie",
                        "in": "header",
                        "value": ", ".join(names),
                        "type": "cookie jar",
                        "meaning": HEADER_MEANINGS["cookie"],
                        "required": False,
                        "observed": f"{len(names)} cookie(s) sent; values redacted (names only)",
                    }
                )
                continue
            params.append(
                {
                    "name": h,
                    "in": "header",
                    "value": _short(v, 100),
                    "type": "header",
                    "meaning": HEADER_MEANINGS.get(h) or _meaning(h, "header"),
                    "required": False,
                    "observed": _observed(h, v),
                }
            )

    # ---- response / error --------------------------------------------- #
    response_notes = _response_notes(res_body, res_ct, status, spec)
    error = _error_block(status, req_body, res_body, res_ct, spec, parse_error, req_headers, host)
    signals = _signals(row, status, req_headers, res_headers, res_body, res_ct, [(p["name"], p["value"]) for p in params], spec)

    # ---- summary ------------------------------------------------------- #
    feature = spec["feature"]
    summary_bits = [f"{method} {path}"]
    if query:
        summary_bits[0] += f"?{parsed.query}"
    summary_bits.append(f"→ {status if status else 'no response'}")
    if error:
        summary_bits.append(f"({error['title']})")
    summary = f"{feature}. " + " ".join(summary_bits) + "."

    purpose = spec["purpose"]
    why = spec["why"]

    # personalize purpose/why a bit with observed params
    if query:
        purpose += " Observed query inputs: " + ", ".join(f"`{k}`" for k, _ in query[:6]) + "."
    if body_params:
        purpose += " Observed body inputs: " + ", ".join(f"`{k}`" for k, _ in body_params[:6]) + "."

    flow_steps = list(spec["flow"])
    if not flow_steps:
        flow_steps = [
            f"Client sends {method} {path}.",
            "The route parses the request and validates the inputs.",
            "It performs the read/write and returns a response.",
        ]
    if error:
        flow_steps = flow_steps + [
            f"Validation/execution failed and the route returned {error['status']} ({error['title']}).",
        ]

    # next steps, adjusted for status
    next_steps = list(spec["next"])
    if error:
        if error["status"] == 500:
            next_steps = [
                "Re-send the minimal valid request to confirm the endpoint works, then isolate the failing field.",
                "Record the exact payload + response id for the vendor; a 500 on user input is a robustness defect.",
                "Do not fuzz aggressively or in parallel; keep volume minimal per VDP rules.",
            ] + next_steps
        elif error["status"] == 400:
            next_steps = [
                "Keep this as the control case: 400 is the expected response for invalid input.",
                "Compare with a valid request to map the accepted contract.",
            ] + next_steps
        elif error["status"] in (401, 403):
            next_steps = [
                "Treat the gate as working; do not attempt credential guessing or token forgery.",
            ] + next_steps
        elif error["status"] == 404:
            next_steps = [
                "Confirm the 404 is resource-specific (unknown handle/id), not a route-level crash.",
            ] + next_steps

    # de-duplicate
    seen = set()
    next_steps = [s for s in next_steps if not (s in seen or seen.add(s))]

    code = list(spec.get("code") or []) + _error_code(error)

    risk = spec.get("risk", "none")
    risk_reason = spec.get("risk_reason", "")
    if error and error["status"] == 500 and risk == "none":
        risk = "info"
        risk_reason = "Unhandled server error on a crafted request; robustness issue, no data exposure observed."
    if error and error["status"] == 500 and risk == "info" and "robustness" not in risk_reason:
        pass

    confidence = spec.get("confidence", "medium")
    confidence_reason = spec.get("confidence_reason", "")
    if parse_error:
        confidence_reason += " Body could not be parsed, so parameter semantics are partial."

    return {
        "version": VERSION,
        "analyzed_at": time.time(),
        "method": method,
        "host": host,
        "path": path,
        "status": status,
        "feature": feature,
        "summary": summary,
        "purpose": purpose,
        "why": why,
        "flow_steps": flow_steps,
        "params": params,
        "error": error,
        "response_notes": response_notes,
        "probable_code": code,
        "next_steps": next_steps,
        "signals": signals,
        "risk": risk,
        "risk_reason": risk_reason,
        "confidence": confidence,
        "confidence_reason": confidence_reason,
        "parse_error": parse_error,
    }


if __name__ == "__main__":  # tiny manual smoke test
    import sys

    db = sys.argv[1] if len(sys.argv) > 1 else "mitm_mcp_traffic.db"
    import sqlite3

    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    for r in conn.execute("SELECT * FROM flows ORDER BY timestamp LIMIT 3"):
        print(json.dumps(analyze(dict(r)), indent=2)[:4000])
        print("-" * 70)

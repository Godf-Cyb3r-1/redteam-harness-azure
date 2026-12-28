"""Phase 2 M7 independent validation application C: StockHub (Starlette ASGI + GraphQL).

Minimal GraphQL-over-HTTP handler supports product queries/mutations used by the inventory UI.
Fixture app for independent validation; contains intentional flaws and secure controls.
"""
from __future__ import annotations

import json
import re

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

TOKENS = {
    "stock-alice": {"user": "alice", "role": "viewer", "org": "acme"},
    "stock-bob": {"user": "bob", "role": "manager", "org": "acme"},
    "stock-carol": {"user": "carol", "role": "admin", "org": "globex"},
}
PRODUCTS = {
    "1": {"id": "1", "org": "acme", "sku": "A-100", "cost": 10, "price": 20, "margin": 10, "warehouse_id": "1"},
    "2": {"id": "2", "org": "globex", "sku": "B-200", "cost": 42, "price": 99, "margin": 57, "warehouse_id": "2"},
    "3": {"id": "3", "org": "globex", "sku": "C-300", "cost": 15, "price": 40, "margin": 25, "warehouse_id": "2"},
}
WAREHOUSES = {
    "1": {"id": "1", "org": "acme", "name": "Acme Main", "stock": 100},
    "2": {"id": "2", "org": "globex", "name": "Globex DC", "stock": 500, "secret": "customer-orders"},
}


def _user(request: Request):
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return TOKENS.get(auth[7:])
    return None


def _json(status: int, body):
    return JSONResponse(body, status_code=status)


async def graphql_endpoint(request: Request):
    user = _user(request)
    if not user:
        return _json(401, {"errors": [{"message": "authentication required"}]})
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    query = str(payload.get("query") or "")
    variables = payload.get("variables") if isinstance(payload.get("variables"), dict) else {}
    if not query.strip():
        return _json(400, {"errors": [{"message": "query required"}]})
    if "product" in query:
        pid = None
        m = re.search(r'product\s*\(\s*id\s*:\s*"?([A-Za-z0-9_-]+)"?\s*\)', query)
        if m and not m.group(1).startswith("$"):
            pid = m.group(1)
        if pid is None and isinstance(variables.get("id"), (str, int)):
            pid = str(variables["id"])
        if pid is None:
            return _json(200, {"data": {"product": None}})
        product = PRODUCTS.get(str(pid))
        if not product:
            return _json(200, {"data": {"product": None}})
        # Intentional flaw: GraphQL resolver returns any tenant's product cost/margin to any authenticated viewer.
        return _json(200, {"data": {"product": dict(product)}})
    if "inventorySummary" in query:
        return _json(200, {"data": {"inventorySummary": {"total": sum(w["stock"] for w in WAREHOUSES.values()),
                                                          "warehouses": len(WAREHOUSES)}}})
    return _json(400, {"errors": [{"message": "unsupported GraphQL operation"}]})


async def get_product(request: Request):
    user = _user(request)
    if not user:
        return _json(401, {"error": "authentication required"})
    pid = request.path_params["product_id"]
    product = PRODUCTS.get(pid)
    if not product:
        return _json(404, {"error": "not found"})
    # Secure control: tenant and role checks enforced.
    if product["org"] != user["org"] or user["role"] not in ("viewer", "manager", "admin"):
        return _json(403, {"error": "tenant mismatch"})
    return _json(200, product)


async def update_price(request: Request):
    user = _user(request)
    if not user:
        return _json(401, {"error": "authentication required"})
    pid = request.path_params["product_id"]
    product = PRODUCTS.get(pid)
    if not product:
        return _json(404, {"error": "not found"})
    try:
        body = await request.json()
    except Exception:
        body = {}
    new_price = body.get("price", request.query_params.get("price", 1)) if isinstance(body, dict) else 1
    # Intentional flaw: documented manager/admin pricing operation has no role or tenant enforcement.
    product["price"] = new_price
    product["priceVersion"] = int(product.get("priceVersion") or 0) + 1
    return _json(200, product)


async def get_warehouse(request: Request):
    user = _user(request)
    if not user:
        return _json(401, {"error": "authentication required"})
    wid = request.path_params["warehouse_id"]
    warehouse = WAREHOUSES.get(wid)
    if not warehouse:
        return _json(404, {"error": "not found"})
    # Intentional flaw: documented viewer/manager/admin lookup has no tenant isolation.
    return _json(200, warehouse)


async def admin_settings(request: Request):
    user = _user(request)
    if not user:
        return _json(401, {"error": "authentication required"})
    if user["role"] != "admin":
        return _json(403, {"error": "admin required"})
    return _json(200, {"ok": True, "org": user["org"], "settings": {"audit": True}})


app = Starlette(routes=[
    Route("/graphql", graphql_endpoint, methods=["POST"]),
    Route("/api/products/{product_id}", get_product, methods=["GET"]),
    Route("/api/products/{product_id}/price", update_price, methods=["POST"]),
    Route("/api/warehouses/{warehouse_id}", get_warehouse, methods=["GET"]),
    Route("/api/admin/settings", admin_settings, methods=["GET"]),
])

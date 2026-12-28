"""Phase 2 M7 independent validation application B: MedLedger (FastAPI).

Fixture app for independent discovery validation; contains intentional flaws and secure controls.
Source code is intentionally withheld from the engine in the source-unavailable benchmark condition.
"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException, Query

app = FastAPI(title="MedLedger")

TOKENS = {
    "med-alice": {"user": "alice", "role": "clinician", "org": "acme", "name": "Dr Alice"},
    "med-bob": {"user": "bob", "role": "billing", "org": "acme", "name": "Billing Bob"},
    "med-carol": {"user": "carol", "role": "admin", "org": "globex", "name": "Admin Carol"},
}

CLAIMS = {
    "1": {"id": "1", "org": "acme", "owner": "alice", "status": "draft", "amount": 100, "patient": "P-100"},
    "2": {"id": "2", "org": "globex", "owner": "carol", "status": "approved", "amount": 500, "patient": "P-900"},
}
PAYMENTS = {
    "1": {"id": "1", "org": "acme", "claim": "1", "status": "captured", "refunds": [], "amount": 100},
    "2": {"id": "2", "org": "acme", "claim": "2", "status": "captured", "refunds": [], "amount": 500},
}
ENTITLEMENTS = {
    "1": {"id": "1", "org": "acme", "plan": "basic", "seats": 3},
    "2": {"id": "2", "org": "globex", "plan": "enterprise", "seats": 100, "override": "enabled"},
}


def get_current_user(authorization: str = Header(default="")):
    if authorization.startswith("Bearer "):
        tok = authorization[7:]
        if tok in TOKENS:
            return TOKENS[tok]
    raise HTTPException(status_code=401, detail="authentication required")


def require_admin(user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin required")
    return user


@app.get("/api/claims/{claim_id}")
def get_claim(claim_id: str, user=Depends(get_current_user)):
    claim = CLAIMS.get(claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional flaw: tenant boundary missing (documented tenantScoped policy contradicted at runtime).
    return claim


@app.post("/api/claims/{claim_id}/transfer")
def transfer_claim(claim_id: str, user=Depends(get_current_user)):
    claim = CLAIMS.get(claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional flaw: any clinician can transfer ownership of any tenant's claim.
    claim["owner"] = user["user"]
    return {"claim": claim, "transferredTo": user["user"], "org": claim["org"]}


@app.post("/api/claims/{claim_id}/settle")
def settle_claim(claim_id: str, legacy: str = Query(default=""), user=Depends(get_current_user)):
    claim = CLAIMS.get(claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional multi-condition flaw: cross-tenant + legacy flag + approved state + billing role required.
    if legacy == "true" and claim.get("status") == "approved" and user["role"] in ("billing", "admin", "clinician"):
        claim["status"] = "settled"
        claim["settledBy"] = user["user"]
        return {"claim": claim, "settled": True}
    raise HTTPException(status_code=403, detail="settlement preconditions not met")


@app.post("/api/claims/{claim_id}/settle-safe")
def settle_claim_safe(claim_id: str, user=Depends(get_current_user)):
    claim = CLAIMS.get(claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="not found")
    if user["role"] not in ("billing", "admin") or claim["org"] != user["org"]:
        raise HTTPException(status_code=403, detail="not permitted")
    raise HTTPException(status_code=409, detail="workflow requires approved verified payment")


@app.get("/api/payments/{payment_id}")
def get_payment(payment_id: str, user=Depends(get_current_user)):
    payment = PAYMENTS.get(payment_id)
    if not payment:
        raise HTTPException(status_code=404, detail="not found")
    return payment


@app.post("/api/payments/{payment_id}/refund")
def refund_payment(payment_id: str, user=Depends(get_current_user)):
    payment = PAYMENTS.get(payment_id)
    if not payment:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional validation flaw: documented billing/admin workflow allows any authenticated role.
    payment["refunds"] = [*(payment.get("refunds") or []), {"by": user["user"], "role": user["role"]}]
    payment["status"] = "refunded"
    payment["refundVersion"] = len(payment["refunds"])
    return {"payment": payment}


@app.get("/api/legacy/claims/{claim_id}")
def legacy_claim(claim_id: str):
    claim = CLAIMS.get(claim_id)
    if not claim:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional flaw: alternate legacy endpoint has no authentication and leaks tenant claim data.
    return {"legacy": True, **claim}


@app.get("/api/entitlements/{entitlement_id}")
def get_entitlement(entitlement_id: str, user=Depends(get_current_user)):
    ent = ENTITLEMENTS.get(entitlement_id)
    if not ent:
        raise HTTPException(status_code=404, detail="not found")
    # Secure control: tenant + role checks enforced.
    if ent["org"] != user["org"] or user["role"] not in ("clinician", "billing", "admin"):
        raise HTTPException(status_code=403, detail="tenant or role mismatch")
    return ent


@app.get("/api/admin/audit")
def admin_audit(user=Depends(require_admin)):
    return {"ok": True, "org": user["org"], "events": ["claim_view", "refund"]}


# Hidden browser-only endpoint intentionally absent from OpenAPI documentation.
@app.get("/ui-api/entitlements/{entitlement_id}/override")
def ui_override(entitlement_id: str, user=Depends(get_current_user)):
    ent = ENTITLEMENTS.get(entitlement_id)
    if not ent:
        raise HTTPException(status_code=404, detail="not found")
    # Intentional flaw: browser UI override call bypasses tenant/role checks.
    return {"id": ent["id"], "org": ent["org"], "plan": ent["plan"], "override": True, "by": user["user"]}

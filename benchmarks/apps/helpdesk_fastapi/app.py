"""Local cross-framework benchmark application B (FastAPI, Python AST).

Test fixture only: contains deliberate security flaws for independent discovery evaluation.
"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI(title="Helpdesk Lab")

TOKENS = {
    "alice-token": {"user": "alice", "role": "viewer", "org": "acme"},
    "bob-token": {"user": "bob", "role": "admin", "org": "beta"},
    "dave-token": {"user": "dave", "role": "agent", "org": "acme"},
}

TICKETS = {
    "1": {"id": "1", "org": "acme", "status": "open", "title": "printer offline"},
    "2": {"id": "2", "org": "beta", "status": "open", "title": "server room", "secret": "top-secret"},
}


def get_current_user(authorization: str = Header(default="")):
    if authorization.startswith("Bearer "):
        token = authorization[7:]
        if token in TOKENS:
            return TOKENS[token]
    raise HTTPException(status_code=401, detail="authentication required")


def require_agent(user=Depends(get_current_user)):
    # BUG: dependency name promises agent-only access but never checks the role.
    return user


def require_admin(user=Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin required")
    return user


@app.get("/helpdesk/public/status")
def public_status():
    return {"status": "ok"}


@app.get("/helpdesk/tickets/{ticket_id}")
def get_ticket(ticket_id: str, user=Depends(get_current_user)):
    ticket = TICKETS.get(ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="not found")
    # BUG: authenticated caller can read any tenant's ticket.
    return ticket


@app.post("/helpdesk/tickets/{ticket_id}/escalate")
def escalate_ticket(ticket_id: str, user=Depends(require_agent)):
    ticket = TICKETS.get(ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="not found")
    ticket["status"] = "escalated"
    return {"ticket": ticket}


@app.get("/helpdesk/admin/audit")
def admin_audit(user=Depends(require_admin)):
    return {"ok": True, "org": user["org"], "entries": ["audit"]}

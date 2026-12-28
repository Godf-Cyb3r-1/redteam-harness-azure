from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import threading
import time

from app import browser_intel, discovery, intelligence
from app.db import Database


def _db(tmp_path):
    return Database(tmp_path / "browser.db")


def test_browser_observer_integration_workflow_graph_and_storage_redaction(tmp_path):
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="tenant-a")
    obs = browser_intel.BrowserObserver(db, "t1", "cart-seq", identity="alice", base_url="http://app.test")
    r_store = obs.emit({"type": "storage", "storageType": "localStorage", "key": "authToken",
                        "value": "super-secret-token"})
    assert r_store["ok"] and r_store["authRelevant"] is True
    r_session = obs.emit({"type": "session", "sessionEvent": "login", "identity": "alice", "authenticated": True})
    assert r_session["ok"] and r_session["identity"] == "alice"
    r_nav = obs.emit({"type": "navigation", "url": "http://app.test/cart", "state": "cart"})
    assert r_nav["ok"] and r_nav["state"] == "cart" and r_nav["stateSource"] == "explicit"
    obs.emit({"type": "ui_action", "action": "checkout_click", "selector": "#checkout",
              "fields": {"coupon": "SAVE10", "password": "hunter2"}})
    req = obs.emit({"type": "network_request", "requestId": "r1", "method": "POST",
                    "url": "http://app.test/api/cart/1/checkout",
                    "postData": '{"password":"hunter2","qty":1,"coupon":"SAVE10"}',
                    "headers": {"Authorization": "Bearer raw-secret", "Content-Type": "application/json"}})
    assert req["ok"] and req["correlated"] if "correlated" in req else req["ok"]
    resp = obs.emit({"type": "network_response", "requestId": "r1", "status": 200,
                     "body": '{"cart":{"id":"1","status":"checked_out","token":"leak-token"}}'})
    assert resp["ok"] and resp["correlated"] is True and resp["interactionId"] == 1
    assert resp["ids"]["id"] == "1" and resp["normalizedPath"] == "/api/cart/{id}/checkout"
    assert obs.emit({"type": "navigation", "url": "http://app.test/order/1", "state": "ordered"})["ok"]
    obs.emit({"type": "ui_action", "action": "state_snapshot", "state": "ordered"})
    obs.emit({"type": "network", "requestId": "r2", "method": "GET",
              "url": "http://app.test/api/cart/1", "status": 200,
              "body": '{"id":"1","status":"checked_out"}'})
    assert obs.emit({"type": "mystery_event", "x": 1})["ok"] is False  # unknown type logged but flagged

    # raw secrets never persisted to browser_events
    with db.session() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM browser_events WHERE target_id='t1' ORDER BY id").fetchall()]
    assert {r["event_type"] for r in rows} >= {"storage", "session", "navigation", "ui_action",
                                                "network_request", "network_response", "mystery_event"}
    joined = "\n".join(r["payload_json"] for r in rows)
    for secret in ("super-secret-token", "hunter2", "Bearer raw-secret", "raw-secret"):
        assert secret not in joined
    assert any(r["request_id"] == "r1" and r["event_type"] == "network_response" and r["interaction_id"] == 1
               for r in rows)

    interactions = discovery.list_interactions(db, "t1")
    assert len(interactions) == 2
    assert all(i["source"] == "browser" and i["sequence_id"] == "cart-seq" for i in interactions)
    assert interactions[0]["method"] == "POST" and interactions[0]["ui_state"] == "cart"
    assert interactions[0]["ui_action"] == "checkout_click"
    assert interactions[1]["method"] == "GET" and interactions[1]["ui_state"] == "ordered"
    assert "hunter2" not in (interactions[0]["request_body"] or "")

    final = obs.finalize(analyze=True)
    assert final["workflowsMined"] == 1 and final["interactions"] == 2
    wf = final["workflows"][0]
    assert wf["provenance"]["source"] == "mined:browser+network"
    states = [s["name"] for s in wf["states"]]
    assert states == ["cart", "ordered"]
    op = wf["operations"][0]
    assert op["method"] == "POST" and op["path"] == "/api/cart/{id}/checkout"
    assert op["fromState"] == "cart" and op["toState"] == "ordered"
    assert op["evidence"][0]["sequenceId"] == "cart-seq"

    # workflow automatically produces an investigation with an executable plan using browser-discovered IDs
    invs = intelligence.list_investigations(db, "t1")
    wf_inv = next(i for i in invs if i["category"] == "business_logic" and "/api/cart/{id}/checkout" in i["title"])
    assert wf_inv["planSource"] == "auto" and wf_inv["status"] == "ready_to_execute"
    steps = wf_inv["plan"]["steps"]
    assert [s["name"] for s in steps] == ["precondition", "action", "postcondition"]
    assert steps[1]["path"] == "/api/cart/1/checkout" and steps[0]["path"] == "/api/cart/1"
    assert final["investigationsGenerated"] >= 1

    graph = intelligence.graph_payload(db, "t1")
    nodes = {n["key"]: n for n in graph["nodes"]}
    kinds = {n["kind"] for n in graph["nodes"]}
    assert {"browser_session", "browser_storage", "browser_page", "ui_state", "frontend_action",
            "operation", "object", "identity"} <= kinds
    session = next(n for n in graph["nodes"] if n["kind"] == "browser_session")
    assert "authToken" in session["properties"]["authStorageKeys"]
    assert session["properties"]["transitions"][0]["identity"] == "alice"
    storage = next(n for n in graph["nodes"] if n["kind"] == "browser_storage")
    assert storage["properties"]["valueHash"] and "super-secret-token" not in json.dumps(storage["properties"])
    obj = next(n for n in graph["nodes"] if n["kind"] == "object" and "browser:" in n["key"])
    assert obj["properties"]["sampleIds"]["id"] == "1"
    edges = {(e["from"], e["relation"], e["to"]) for e in graph["edges"]}
    assert any(r == "visited_page" for _, r, _ in edges)
    assert any(r == "performed" for _, r, _ in edges)
    assert any(r == "calls_backend" for _, r, _ in edges)
    assert any(r == "browser_observed_object" for _, r, _ in edges)
    assert any(r == "stores_metadata" for _, r, _ in edges)
    assert any(r == "active_identity" for _, r, _ in edges)
    assert any(n["kind"] == "sensitive_data" and n["name"] == "token" for n in graph["nodes"])


def test_ingest_browser_events_external_and_storage_entries(tmp_path):
    db = _db(tmp_path)
    events = [
        {"type": "navigation", "url": "http://app.test/items", "state": "list"},
        {"type": "ui_action", "action": "open_item", "selector": "li"},
        {"type": "window", "bad": True},
        {"type": "network_request", "requestId": "x1", "method": "GET",
         "url": "http://app.test/api/items/7"},
        {"type": "network_response", "requestId": "x1", "status": 200, "body": '{"id":"7","name":"n"}'},
        {"type": "storage", "entries": [
            {"storageType": "sessionStorage", "key": "csrf", "value": "abc123"},
            {"storageType": "localStorage", "key": "theme", "value": "dark"}]},
    ]
    res = browser_intel.ingest_browser_events(db, "t1", events, sequence_id="ext-seq",
                                              identity="alice", base_url="http://app.test", analyze=False)
    assert res["eventsProcessed"] == 6 and res["eventsAccepted"] == 5
    assert res["interactionsRecorded"] == 1 and res["workflowsMined"] == 0
    with db.session() as c:
        raw = "\n".join(r["payload_json"] for r in c.execute("SELECT payload_json FROM browser_events").fetchall())
    assert "abc123" not in raw and "dark" not in raw  # storage values hashed, metadata kept
    graph = intelligence.graph_payload(db, "t1")
    storage = {n["name"]: n for n in graph["nodes"] if n["kind"] == "browser_storage"}
    assert storage["csrf"]["properties"]["authRelevant"] is True
    assert storage["theme"]["properties"]["present"] is True
    # external origin requests are not recorded as app interactions
    res2 = browser_intel.ingest_browser_events(db, "t1", [
        {"type": "network", "requestId": "e1", "method": "POST", "url": "https://third-party.test/x",
         "status": 200, "body": "{}"}], sequence_id="ext2", base_url="http://app.test", analyze=False)
    assert res2["interactionsRecorded"] == 0


# --------------------------------------------------------------------------- fake CDP WebSocket server
def _server_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126); header += struct.pack("!H", n)
    else:
        header.append(127); header += struct.pack("!Q", n)
    return bytes(header) + payload


def _read_client_frame(conn: socket.socket) -> bytes:
    hdr = conn.recv(2)
    ln = hdr[1] & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", conn.recv(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", conn.recv(8))[0]
    mask = conn.recv(4)
    data = b""
    while len(data) < ln:
        chunk = conn.recv(ln - len(data))
        if not chunk:
            break
        data += chunk
    return bytes(b ^ mask[i % 4] for i, b in enumerate(data))


class _FakeCDPServer:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.received: list[dict] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            headers = {}
            for line in data.decode().split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            key = headers.get("sec-websocket-key", "")
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            while True:
                payload = _read_client_frame(conn)
                if not payload:
                    break
                msg = json.loads(payload.decode())
                self.received.append(msg)
                mid, method = msg.get("id"), msg.get("method")
                if method == "Test.echo":
                    event = {"method": "Page.frameNavigated",
                             "params": {"frame": {"url": "http://app.test/echo", "id": "1"}}}
                    conn.sendall(_server_frame(json.dumps(event).encode()))
                    conn.sendall(_server_frame(json.dumps({"id": mid, "result": {"echo": msg.get("params")}}).encode()))
                else:
                    conn.sendall(_server_frame(json.dumps({"id": mid, "result": {}}).encode()))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def test_cdp_websocket_client_and_adapter_event_normalization(tmp_path):
    srv = _FakeCDPServer()
    events: list[tuple[str, dict]] = []
    conn = browser_intel.CDPConnection(f"ws://127.0.0.1:{srv.port}/devtools/page/abc",
                                       on_event=lambda m, p: events.append((m, p))).connect()
    try:
        result = conn.call("Test.echo", {"hello": "world"})
        assert result == {"echo": {"hello": "world"}}
        assert any(m == "Page.frameNavigated" for m, _ in events)
        # normal RPC call works too
        assert conn.call("Page.enable") == {}
        assert [m["method"] for m in srv.received] == ["Test.echo", "Page.enable"]
        # frame helpers used by the client are masked and parseable
        frame = browser_intel._masked_frame(0x1, b"ping")
        assert frame[1] & 0x80  # client frames must be masked
    finally:
        conn.close()
        srv.close()

    # Adapter CDP event -> observer interaction pipeline (no real browser required)
    db = _db(tmp_path)
    obs = browser_intel.BrowserObserver(db, "t1", "cdp-seq", identity="alice", base_url="http://app.test")

    class FakeConn:
        def call(self, method, params=None):
            if method == "Network.getResponseBody":
                return {"body": '{"id":"9","org":"acme","token":"t"}', "base64Encoded": False}
            return {}

    adapter = object.__new__(browser_intel.CDPBrowserAdapter)
    adapter.observer = obs
    adapter.base_url = "http://app.test"
    adapter.requests = {}
    adapter.responses = {}
    adapter.failed = {}
    adapter.ready = []
    adapter._handled_ready = set()
    adapter.conn = FakeConn()
    adapter._on_event("Page.frameNavigated", {"frame": {"url": "http://app.test/items", "parentId": ""}})
    adapter._on_event("Network.requestWillBeSent", {"requestId": "c1", "request": {
        "url": "http://app.test/api/items/9", "method": "GET", "headers": {"Authorization": "Bearer x"}}})
    adapter._on_event("Network.responseReceived", {"requestId": "c1", "response": {
        "status": 200, "headers": {"Content-Type": "application/json"}, "url": "http://app.test/api/items/9"}})
    adapter._on_event("Network.loadingFinished", {"requestId": "c1"})
    emitted = adapter.flush_responses()
    assert len(emitted) == 1 and emitted[0]["interactionId"] == 1
    assert emitted[0]["path"] == "/api/items/9" and emitted[0]["status"] == 200
    ints = discovery.list_interactions(db, "t1")
    assert len(ints) == 1 and ints[0]["source"] == "browser" and ints[0]["sequence_id"] == "cdp-seq"
    with db.session() as c:
        raw = "\n".join(r["payload_json"] for r in c.execute("SELECT payload_json FROM browser_events").fetchall())
    assert "Bearer x" not in raw
    final = obs.finalize(analyze=True)
    assert final["workflowsMined"] == 0 and final["interactions"] == 1
    graph = intelligence.graph_payload(db, "t1")
    assert any(n["kind"] == "object" and n["properties"].get("sampleIds", {}).get("id") == "9" for n in graph["nodes"])

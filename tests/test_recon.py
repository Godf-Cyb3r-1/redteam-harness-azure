"""Technical fetch-layer tests: arbitrary methods, redirect cap, size cap, stop, timeouts."""
from __future__ import annotations

import threading

from app.recon import (DEFAULT_TIMEOUT_SECONDS, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BYTES, MAX_REDIRECTS,
                       USER_AGENT, fetch_http)
from conftest import LabServer


def test_fetch_constants_are_technical_only():
    assert DEFAULT_TIMEOUT_SECONDS == 5.0
    assert MAX_REDIRECTS == 3
    assert MAX_RESPONSE_BYTES == 262144
    assert MAX_REQUEST_BODY_BYTES == 262144
    assert USER_AGENT == "RedTeamHarness/0.1 (agentic-redteam)"


def test_fetch_http_executes_arbitrary_methods_and_bodies():
    server = LabServer()
    try:
        seen: list[tuple[str, str]] = []
        res = fetch_http(server.url + "/", on_request=lambda u, m: seen.append((u, m)))
        assert res["ok"] is True and res["statusCode"] == 200 and res["hops"] == 1
        assert res["method"] == "GET" and res["headers"].get("x-powered-by") == "PHP/8.1"
        assert seen == [(server.url + "/", "GET")]

        post = fetch_http(server.url + "/login", method="POST", body="username=admin&password=admin")
        assert post["ok"] is True and post["statusCode"] == 200 and post["method"] == "POST"
        assert server.requests[-1] == {"method": "POST", "path": "/login",
                                       "body": "username=admin&password=admin"}
        head = fetch_http(server.url + "/", method="HEAD")
        assert head["ok"] is True and head["method"] == "HEAD" and head["body"] == ""
        put = fetch_http(server.url + "/admin", method="PUT", body='{"x":1}')
        assert put["ok"] is True and server.requests[-1]["method"] == "PUT"
        assert server.requests[-1]["body"] == '{"x":1}'

        bad = fetch_http(server.url + "/", method="BAD METHOD")
        assert bad["ok"] is False and bad["errorCode"] == "invalid_method"
        bad_url = fetch_http("ftp://127.0.0.1/x")
        assert bad_url["ok"] is False and bad_url["errorCode"] == "invalid_url"
        too_big = fetch_http(server.url + "/", method="POST", body="x" * (MAX_REQUEST_BODY_BYTES + 1))
        assert too_big["ok"] is False and too_big["errorCode"] == "request_too_large"

        stop = threading.Event()
        stop.set()
        stopped = fetch_http(server.url + "/", stop_event=stop)
        assert stopped["ok"] is False and stopped["errorCode"] == "stopped"
    finally:
        server.close()


def test_fetch_http_follows_cross_origin_redirect():
    other = LabServer({"/dest": (200, [("Content-Type", "text/plain")], b"destination", 0)})
    main = LabServer({"/go": (302, [("Location", other.url + "/dest")], b"", 0)})
    try:
        res = fetch_http(main.url + "/go")
        assert res["ok"] is True and res["statusCode"] == 200
        assert res["finalUrl"] == other.url + "/dest"
        assert res["hops"] == 2 and len(res["redirects"]) == 1
        assert res["redirects"][0] == {"from": main.url + "/go", "to": other.url + "/dest", "status": 302}
        assert main.requested == ["/go"] and other.requested == ["/dest"]
    finally:
        main.close()
        other.close()


def test_fetch_http_redirect_limit_and_size_cap():
    routes = {
        "/a": (302, [("Location", "/b")], b"", 0),
        "/b": (302, [("Location", "/c")], b"", 0),
        "/c": (302, [("Location", "/d")], b"", 0),
        "/d": (302, [("Location", "/e")], b"", 0),
        "/e": (200, [("Content-Type", "text/plain")], b"end", 0),
        "/big": (200, [("Content-Type", "text/plain")], b"x" * (MAX_RESPONSE_BYTES + 500), 0),
    }
    server = LabServer(routes)
    try:
        res = fetch_http(server.url + "/a")
        assert res["ok"] is True and res["statusCode"] == 302  # last successfully fetched hop
        assert res["errorCode"] == "redirect_limit"
        assert res["finalUrl"] == server.url + "/d" and len(res["redirects"]) == MAX_REDIRECTS
        assert server.requested == ["/a", "/b", "/c", "/d"]

        big = fetch_http(server.url + "/big")
        assert big["ok"] is True and big["statusCode"] == 200
        assert big["truncated"] is True and big["bytes"] == MAX_RESPONSE_BYTES
        assert len(big["body"]) == MAX_RESPONSE_BYTES
    finally:
        server.close()


def test_fetch_http_timeout_returns_structured_error():
    server = LabServer({"/slow": (200, [("Content-Type", "text/plain")], b"slow", 1.0)})
    try:
        res = fetch_http(server.url + "/slow", timeout=0.1)
        assert res["ok"] is False and res["errorCode"] == "timeout"
        assert "timed out" in (res["error"] or "")
    finally:
        server.close()

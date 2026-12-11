"""Read-only HTTP canary check. Reads credentials only from environment."""
import json
import os
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = build_opener(NoRedirect)
URL = os.environ.get("KOMODO_TEST_MCP_URL", "")
KEY = "X-Api-Key"
SECRET = "X-Api-Secret"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def raw(method, params, identity, request_id=1):
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        body["id"] = request_id
    req = Request(URL, data=json.dumps(body).encode(), headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
        **identity,
    }, method="POST")
    try:
        with opener.open(req, timeout=25) as response:
            data = response.read(2_097_153)
            require(len(data) <= 2_097_152, "response exceeded smoke-test limit")
            return response.status, data, response.headers.get("Cache-Control", "")
    except HTTPError as response:
        status = response.code
        response.close()
        return status, b"", ""


def rpc(method, params, identity):
    status, wire, cache_control = raw(method, params, identity)
    require(status == 200, f"{method}: HTTP {status}")
    require("no-store" in cache_control.lower(), f"{method}: missing Cache-Control: no-store")
    if wire.lstrip().startswith(b"{"):
        messages = [json.loads(wire)]
    else:
        messages = [json.loads(line[5:].strip()) for line in wire.splitlines() if line.startswith(b"data:")]
    result = next((m.get("result") for m in messages if m.get("id") == 1), None)
    require(isinstance(result, dict), f"{method}: no successful response")
    return result


def init(identity):
    rpc("initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "komodo-http-canary", "version": "1"},
    }, identity)
    status, _, _ = raw("notifications/initialized", {}, identity, request_id=None)
    require(status in (200, 202, 204), f"initialized: HTTP {status}")


def call(tool, args, identity):
    result = rpc("tools/call", {"name": tool, "arguments": args}, identity)
    require(not result.get("isError"), f"{tool}: tool returned an error")
    obj = result.get("structuredContent")
    require(isinstance(obj, dict), f"{tool}: missing structured content")
    return obj


def view(identity, suffix):
    init(identity)
    tools = rpc("tools/list", {}, identity).get("tools", [])
    names = {tool["name"] for tool in tools}
    require({"capabilities", "inventory"} <= names, "read tools missing")
    require(not names.intersection({
        "stack_action", "deployment_action", "stack_pull", "job_action",
        "resource_config_update", "resource_create",
    }), "write tools are exposed; disable writes for this canary")
    capabilities = call("capabilities", {}, identity)
    require(bool(capabilities.get("core_version")), f"identity {suffix}: Core rejected or unavailable")
    names = set()
    for page in range(32):
        report = call("inventory", {"page": page, "limit": 50}, identity)
        require(report.get("complete") is True, f"identity {suffix}: incomplete inventory")
        stacks = next(r["data"] for r in report["results"] if r["target"] == "ListStacks")
        for stack in stacks["items"]:
            require(stack.get("name") not in names, f"identity {suffix}: duplicate stack across pages")
            names.add(stack["name"])
        if not stacks["possibly_more"]:
            break
    else:
        raise ValueError(f"identity {suffix}: reached inventory page limit")
    expected = os.environ.get(f"KOMODO_TEST_{suffix}_VISIBLE_STACK")
    forbidden = os.environ.get(f"KOMODO_TEST_{suffix}_HIDDEN_STACK")
    if expected:
        require(expected in names, f"identity {suffix}: expected stack missing")
    if forbidden:
        require(forbidden not in names, f"identity {suffix}: out-of-scope stack visible")
    print(f"PASS identity {suffix}: Core {capabilities['core_version']}, {len(names)} visible stacks, writes hidden")


def main():
    u = urlsplit(URL)
    require(
        (u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "::1", "localhost")))
        and u.hostname and not (u.username or u.password or u.query or u.fragment)
        and u.path.endswith("/mcp"),
        "set KOMODO_TEST_MCP_URL to the HTTPS /mcp URL (loopback HTTP allowed)",
    )
    a = {KEY: os.environ.get("KOMODO_TEST_KEY", ""), SECRET: os.environ.get("KOMODO_TEST_SECRET", "")}
    b = {KEY: os.environ.get("KOMODO_TEST_KEY_B", ""), SECRET: os.environ.get("KOMODO_TEST_SECRET_B", "")}
    require(all(a.values()), "set KOMODO_TEST_KEY and KOMODO_TEST_SECRET")
    require(not any(b.values()) or (all(b.values()) and a[KEY] != b[KEY]), "set both identity B values with a distinct key")
    for identity in ({}, {KEY: a[KEY]}, {SECRET: a[SECRET]}):
        status, _, _ = raw("tools/list", {}, identity)
        require(status == 401, f"missing headers: expected 401, got {status}")
    print("PASS missing either or both auth headers: HTTP 401")
    status, _, _ = raw("tools/list", {}, {**a, "Origin": "https://example.invalid"})
    require(status == 403, f"unexpected browser Origin: expected 403, got {status}")
    status, _, _ = raw("tools/list", {}, {**a, KEY: a[KEY] + ",duplicate"})
    require(status == 401, f"combined duplicate header: expected 401, got {status}")
    print("PASS unexpected Origin and combined duplicate header")
    view(a, "A")
    if all(b.values()):
        view(b, "B")
        # A again after B proves the proxy/client has not reused B's identity.
        view(a, "A")
    else:
        print("SKIP second identity (KOMODO_TEST_KEY_B / KOMODO_TEST_SECRET_B not configured)")
    wrong = {KEY: a[KEY], SECRET: "invalid-smoke-test-secret"}
    init(wrong)
    capabilities = call("capabilities", {}, wrong)
    require(not capabilities.get("core_version") and bool(capabilities.get("core_version_error")),
            "invalid secret was accepted or masked by a fallback key")
    print("PASS wrong secret forwarded to Core and not authenticated")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(f"FAIL: {exc}")
    except Exception as exc:
        sys.exit(f"FAIL: {type(exc).__name__}; check access, TLS and response format")

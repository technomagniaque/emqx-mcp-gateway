import io
import json

from mqtt_agent_bus.mcp_core import McpDispatcher, Tool, ToolError, schema
from mqtt_agent_bus.mcp_stdio import serve_stdio


def make_dispatcher():
    def add(a: int, b: int = 0):
        return {"sum": a + b}

    def boom():
        raise ToolError("raté")

    return McpDispatcher(
        "test", "1.0",
        [Tool("add", "addition", schema({"a": {"type": "integer"}, "b": {"type": "integer"}}, ["a"]), add),
         Tool("boom", "erreur", schema(), boom)],
        instructions="hello",
    )


def req(method, params=None, id_=1):
    return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}


def test_initialize_negotiates_version():
    d = make_dispatcher()
    res = d.handle(req("initialize", {"protocolVersion": "2025-03-26"}))["result"]
    assert res["protocolVersion"] == "2025-03-26"
    assert res["capabilities"] == {"tools": {"listChanged": False}}
    assert res["instructions"] == "hello"
    unknown = d.handle(req("initialize", {"protocolVersion": "1999-01-01"}))["result"]
    assert unknown["protocolVersion"] == "2025-06-18"


def test_notifications_get_no_response():
    d = make_dispatcher()
    assert d.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert d.initialized


def test_tools_list_and_call():
    d = make_dispatcher()
    names = [t["name"] for t in d.handle(req("tools/list"))["result"]["tools"]]
    assert names == ["add", "boom"]
    res = d.handle(req("tools/call", {"name": "add", "arguments": {"a": 2, "b": 3}}))["result"]
    assert res["isError"] is False and res["structuredContent"] == {"sum": 5}


def test_tool_errors_are_reported_in_result():
    d = make_dispatcher()
    res = d.handle(req("tools/call", {"name": "boom"}))["result"]
    assert res["isError"] is True and "raté" in res["content"][0]["text"]
    bad = d.handle(req("tools/call", {"name": "add", "arguments": {"zz": 1}}))["result"]
    assert bad["isError"] is True


def test_protocol_errors():
    d = make_dispatcher()
    assert d.handle(req("tools/call", {"name": "nope"}))["error"]["code"] == -32602
    assert d.handle(req("resources/list"))["error"]["code"] == -32601
    assert d.handle({"id": 1})["error"]["code"] == -32600


def test_batch():
    d = make_dispatcher()
    out = d.handle([req("ping", id_=1), {"jsonrpc": "2.0", "method": "notifications/x"}, req("ping", id_=2)])
    assert [r["id"] for r in out] == [1, 2]


def test_stdio_loop_round_trip():
    lines = [req("initialize", {"protocolVersion": "2025-06-18"}, 1), req("ping", id_=2)]
    stdin = io.StringIO("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    stdout = io.StringIO()
    serve_stdio(make_dispatcher(), stdin, stdout, drain=True)
    responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert sorted(str(r.get("id")) for r in responses) == ["1", "2", "None"]

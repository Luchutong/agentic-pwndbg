import json
from pathlib import Path

import pytest

from agentic_pwndbg.protocol import PROTOCOL_VERSION, RpcRequest, RpcResponse


def test_rpc_request_roundtrip():
    request = RpcRequest(method="eval_batch", params={"expressions": ["packet_head->id", "π"]})

    frame = request.to_line()

    assert isinstance(frame, bytes)
    assert frame.endswith(b"\n")
    assert json.loads(frame) == {
        "v": PROTOCOL_VERSION,
        "id": request.id,
        "method": request.method,
        "params": request.params,
    }
    assert RpcRequest.from_line(frame) == request


@pytest.mark.parametrize(
    "response",
    [
        RpcResponse.success("request-1", {"output": "résultat\n"}),
        RpcResponse.failure("request-2", "invalid_request", "Invalid input", {"field": "target"}),
    ],
    ids=["success", "failure"],
)
def test_rpc_response_roundtrip(response):
    frame = response.to_line()

    assert isinstance(frame, bytes)
    assert frame.endswith(b"\n")
    assert frame.count(b"\n") == 1
    assert json.loads(frame)["v"] == PROTOCOL_VERSION
    assert RpcResponse.from_line(frame.decode("utf-8")) == response


@pytest.mark.parametrize("message_type", [RpcRequest, RpcResponse])
def test_rpc_rejects_malformed_json(message_type):
    with pytest.raises(json.JSONDecodeError):
        message_type.from_line(b'{"id":\n')


@pytest.mark.parametrize("frame", ['{"params": {}}', '{"method": null}', '{"method": 42}'])
def test_rpc_request_requires_string_method(frame):
    with pytest.raises(ValueError, match="missing string 'method'"):
        RpcRequest.from_line(frame)


@pytest.mark.parametrize("params", [[], "text", 0, False])
def test_rpc_request_rejects_non_dict_params(params):
    frame = json.dumps({"method": "ping", "params": params})

    with pytest.raises(ValueError, match="'params' must be an object"):
        RpcRequest.from_line(frame)


@pytest.mark.parametrize("frame", ['{"method": "ping"}', '{"method": "ping", "params": null}'])
def test_rpc_request_defaults_to_empty_params(frame):
    assert RpcRequest.from_line(frame).params == {}


def test_rpc_response_serializes_non_json_objects_as_strings():
    path = Path("fixtures") / "target_basic"
    response = RpcResponse.success("request-1", {"files": [path]})

    assert RpcResponse.from_line(response.to_line()).result == {"files": [str(path)]}


@pytest.fixture
def budget():
    return pytest.importorskip("agentic_pwndbg.server.budget", exc_type=ModuleNotFoundError)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("plain\ntext", "plain\ntext"),
        ("\x1b[1;31mred\x1b[0m\n\x1b[32mgreen\x1b[0m", "red\ngreen"),
    ],
)
def test_strip_ansi(budget, text, expected):
    assert budget.strip_ansi(text) == expected


def test_apply_text_budget_keeps_text_at_limit(budget, tmp_path):
    text = "café\n"

    result = budget.apply_text_budget(text, max_chars=len(text), spill_dir=tmp_path)

    assert result["text"] == text
    assert result["truncated"] is False
    assert result["total_chars"] == len(text)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("max_chars", [32, 4096], ids=["explicit-limit", "default-limit"])
def test_apply_text_budget_truncates_without_spilling(budget, max_chars):
    text = "0123456789\n" * 500
    limits = {} if max_chars == 4096 else {"max_chars": max_chars}

    result = budget.apply_text_budget(text, **limits)

    assert result["truncated"] is True
    assert result["total_chars"] == len(text)
    assert len(result["text"]) <= max_chars
    assert result.get("spill_path") is None


def test_apply_text_budget_spills_full_text_and_returns_tail(budget, tmp_path):
    text = "first line\n" + "middle line\n" * 1500 + "last line"

    result = budget.apply_text_budget(text, max_chars=128, spill_dir=tmp_path, prefix="debug")

    assert result["truncated"] is True
    assert result["total_chars"] == len(text)
    assert len(result["text"]) <= 128
    spill_path = Path(result["spill_path"])
    assert spill_path.resolve().parent == tmp_path.resolve()
    assert spill_path.read_text(encoding="utf-8") == text
    assert result["tail"].endswith("last line")
    assert text.endswith(result["tail"])

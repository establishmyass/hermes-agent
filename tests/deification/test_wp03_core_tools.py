"""Contracts for the Deification tool surface and its server-side boundaries."""
import json
import subprocess
import sys

import httpx
import pytest

from toolsets import _HERMES_CORE_TOOLS, resolve_toolset


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "profile"))


def test_core_tools():
    expected = {
        "terminal", "process_manage", "read_file", "write_file", "patch", "search_files",
        "browser_exec", "browser_cdp", "browser_dialog", "web_search", "web_extract",
        "vision_analyze", "text_to_speech", "asr_transcribe", "memory", "session_search",
        "cronjob_manage", "delegate_task", "vps_control",
    }
    assert sorted(_HERMES_CORE_TOOLS) == sorted(expected)
    assert set(resolve_toolset("hermes-cli")) == expected


def test_audio_round_trip_through_tools(tmp_path, monkeypatch):
    from agent.secret_scope import reset_secret_scope, set_secret_scope
    from tools import asr_tool, tts_tool, transcription_tools
    from tools.file_tools_paths import bind_workspace_root
    from tools.registry import registry

    config = {"provider": "http", "providers": {"http": {
        "base_url": "http://audio.test/v1/", "model": "sidecar", "api_key_env": "AUDIO_TEST_KEY",
        "timeout_sec": 11, "max_bytes": 8}}}
    monkeypatch.setattr(transcription_tools, "_load_stt_config", lambda: config)
    monkeypatch.setattr(tts_tool, "_load_tts_config", lambda: config)
    calls = []

    def respond(request):
        calls.append(request.url.path)
        assert request.headers["Authorization"] == "Bearer scoped-test-key"
        assert b"scoped-test-key" not in request.read()
        assert request.extensions["timeout"]["read"] == 11
        if request.url.path == "/v1/audio/speech":
            assert json.loads(request.content) == {
                "input": "Hello", "model": "sidecar", "voice": "alloy", "response_format": "mp3"}
            return httpx.Response(200, content=b"audio123")
        assert request.headers["Content-Type"].startswith("multipart/form-data; boundary=")
        assert b'name="model"\r\n\r\nsidecar' in request.content
        assert b'name="file"; filename="sample.mp3"' in request.content
        assert b"audio123" in request.content
        return httpx.Response(200, json={"text": "Hello"})

    transport = httpx.MockTransport(respond)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", lambda self, req: transport.handle_request(req))
    token = set_secret_scope({"AUDIO_TEST_KEY": "scoped-test-key"})
    try:
        with bind_workspace_root(tmp_path):
            spoken = json.loads(registry.dispatch("text_to_speech", {"text": "Hello", "output_path": "sample.mp3"}))
            assert spoken["success"], spoken
            assert (tmp_path / "sample.mp3").read_bytes() == b"audio123"
            result = registry.dispatch("asr_transcribe", {"file_path": "sample.mp3"})
            assert json.loads(result) == {"success": True, "transcript": "Hello", "provider": "http"}
            for name, size in (("sample.mp3", 9), ("missing.mp3", None)):
                if size:
                    (tmp_path / name).write_bytes(b"x" * size)
                refused = json.loads(registry.dispatch("asr_transcribe", {"file_path": name}))
                assert refused["success"] is False and refused["error"]
                assert refused["transcript"] == "" and "provider" in refused
        assert calls == ["/v1/audio/speech", "/v1/audio/transcriptions"]
        assert "scoped-test-key" not in json.dumps([result, spoken, registry.definition_for("asr_transcribe")])
    finally:
        reset_secret_scope(token)


def test_http_limits_and_private_errors(tmp_path):
    from tools.audio_http_providers import HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider

    path = tmp_path / "sample.wav"
    path.write_bytes(b"old!")
    token = "synthetic-private-token"
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(403, text=token)

    options = {"base_url": "https://example.test", "model": "voice", "api_key": token,
               "max_bytes": 3, "transport": httpx.MockTransport(respond)}
    asr = HttpOpenAICompatibleASRProvider(**options)
    assert "size limit" in asr.transcribe(path)["error"]
    assert not requests
    path.write_bytes(b"old")
    assert asr.transcribe(path)["error"] == "Audio service returned HTTP 403."
    tts = HttpOpenAICompatibleTTSProvider(**options)
    with pytest.raises(ValueError, match="HTTP 403") as caught:
        tts.synthesize("hello", path)
    assert token not in str(caught.value)
    assert path.read_bytes() == b"old"

    def disconnected(request):
        raise httpx.ConnectError(token, request=request)

    options.update(transport=httpx.MockTransport(disconnected))
    error = HttpOpenAICompatibleASRProvider(**options).transcribe(path)["error"]
    assert error == "Audio service request failed."
    with pytest.raises(ValueError, match="Audio service request failed") as caught:
        HttpOpenAICompatibleTTSProvider(**options).synthesize("hello", path)
    assert token not in str(caught.value)

    def oversized(request):
        assert "Authorization" not in request.headers
        assert request.url.path == "/v1/audio/speech"
        return httpx.Response(200, stream=httpx.ByteStream(b"1234"))

    options.update(api_key=None, transport=httpx.MockTransport(oversized))
    with pytest.raises(ValueError, match="size limit"):
        HttpOpenAICompatibleTTSProvider(**options).synthesize("hello", path)
    assert path.read_bytes() == b"old"


@pytest.mark.parametrize("spelling", ["parent", "absolute", "link", "inside_parent", "linked_directory"])
def test_workspace_paths(tmp_path, spelling):
    from tools import asr_tool, file_tools
    from tools.file_tools_paths import _resolve_path_for_task, bind_workspace_root
    from tools.registry import registry

    root = tmp_path / "work"
    root.mkdir()
    outside = tmp_path / "escape.txt"
    outside.write_text("untouched")
    (root / "alias").symlink_to(outside)
    (root / "parent").symlink_to(tmp_path, target_is_directory=True)
    path = {"parent": "../escape.txt", "absolute": str(outside), "link": "alias",
            "inside_parent": "dir/../new.txt", "linked_directory": "parent/escape.txt"}[spelling]
    with bind_workspace_root(root):
        assert _resolve_path_for_task("new.txt") == root / "new.txt"
        for tool, args in (
            ("read_file", {"path": path}), ("write_file", {"path": path, "content": "new"}),
            ("patch", {"path": path, "old_string": "untouched", "new_string": "new"}),
            ("search_files", {"pattern": "untouched", "path": path}),
            ("asr_transcribe", {"file_path": path}),
            ("patch", {"mode": "patch", "patch": f"*** Move File: good.txt -> {path}"}),
        ):
            result = json.loads(registry.dispatch(tool, args))
            assert "workspace" in result.get("error", "").lower() or "traversal" in result.get("error", ""), result
    assert outside.read_text() == "untouched"
    assert not (root / "new.txt").exists()


def test_subprocess_env_scrub(monkeypatch):
    from tools.environments.local import _make_run_env, build_subprocess_env

    forbidden = {"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AUTH_SECRET",
                 "DB_ENCRYPTION_KEY", "LLM_ENDPOINT", "SESSION_SECRET", "UNLISTED_SETTING"}
    for key in forbidden:
        monkeypatch.setenv(key, "server-only-value")
    for child in (build_subprocess_env(), _make_run_env({}),
                  build_subprocess_env(extra={"_HERMES_FORCE_OPENAI_API_KEY": "server-only-value"})):
        assert not forbidden.intersection(child)
        assert "server-only-value" not in child.values()
        assert child["PATH"]
        observed = subprocess.check_output(
            [sys.executable, "-c", "import json, os; print(json.dumps(sorted(os.environ)))"],
            env=child, text=True)
        assert forbidden.isdisjoint(json.loads(observed))


def test_system_control_service_binding():
    from tools.registry import registry
    from tools.system_control_tool import bind_system_control_actor, set_system_control_client

    names = {"vps_control"}
    args = {"method": "status", "params": {"unit": "demo"}}
    identity = {"actor_user_id": "user1", "actor_role": "viewer", "workspace_id": "ws1", "approval_id": "receipt"}
    calls = []

    class FakeClient:
        def invoke(self, method, params, **context):
            calls.append((method, params, context))
            return {"success": True, "state": "ready"}

    assert not registry.get_definitions(names)
    assert "unavailable" in json.loads(registry.dispatch("vps_control", args))["error"]
    set_system_control_client(FakeClient())
    try:
        assert registry.get_definitions(names)[0]["function"]["name"] == "vps_control"
        assert "error" in json.loads(registry.dispatch("vps_control", {**args, **identity}))
        with bind_system_control_actor(**identity):
            assert "error" in json.loads(registry.dispatch("vps_control", {**args, "params": {"actor_role": "owner"}}))
            assert json.loads(registry.dispatch("vps_control", args)) == {"success": True, "state": "ready"}
        assert calls == [("status", {"unit": "demo"}, identity)]
    finally:
        set_system_control_client(None)
    assert not registry.get_definitions(names)

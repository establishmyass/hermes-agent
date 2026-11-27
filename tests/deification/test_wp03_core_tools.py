"""Contracts for the Deification tool surface and its server-side boundaries."""
import asyncio
import json
import os
import subprocess
import sys

import httpx
import pytest

from toolsets import _HERMES_CORE_TOOLS, resolve_toolset


MP3 = b"ID3\x04\x00\x00\x00\x00\x00\x00"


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
        "timeout_sec": 11, "max_bytes": len(MP3)}}}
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
            return httpx.Response(200, content=MP3)
        assert request.headers["Content-Type"].startswith("multipart/form-data; boundary=")
        assert b'name="model"\r\n\r\nsidecar' in request.content
        assert b'name="file"; filename="sample.mp3"' in request.content
        assert MP3 in request.content
        return httpx.Response(200, json={"text": "Hello scoped-test-key"})

    transport = httpx.MockTransport(respond)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request",
                        lambda self, req: transport.handle_async_request(req))
    token = set_secret_scope({"AUDIO_TEST_KEY": "scoped-test-key"})
    try:
        with bind_workspace_root(tmp_path):
            spoken = json.loads(registry.dispatch("text_to_speech", {"text": "Hello", "output_path": "sample.mp3"}))
            assert spoken["success"], spoken
            assert (tmp_path / "sample.mp3").read_bytes() == MP3
            result = registry.dispatch("asr_transcribe", {"file_path": "sample.mp3"})
            assert json.loads(result)["success"] and json.loads(result)["transcript"].startswith("Hello")
            for name, size in (("sample.mp3", len(MP3) + 1), ("missing.mp3", None)):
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

    path = tmp_path / "sample.mp3"
    path.write_bytes(MP3 + b"!")
    token = "synthetic-private-token"
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(403, text=token)

    options = {"base_url": "https://example.test", "model": "voice", "api_key": token,
               "max_bytes": len(MP3), "transport": httpx.MockTransport(respond)}
    asr = HttpOpenAICompatibleASRProvider(**options)
    assert "size limit" in asr.transcribe(path)["error"]
    assert not requests
    path.write_bytes(MP3)
    assert asr.transcribe(path)["error"] == "Audio service returned HTTP 403."
    tts = HttpOpenAICompatibleTTSProvider(**options)
    with pytest.raises(ValueError, match="HTTP 403") as caught:
        tts.synthesize("hello", path)
    assert token not in str(caught.value)
    assert path.read_bytes() == MP3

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
        return httpx.Response(200, stream=httpx.ByteStream(MP3 + b"!"))

    options.update(api_key=None, transport=httpx.MockTransport(oversized))
    with pytest.raises(ValueError, match="size limit"):
        HttpOpenAICompatibleTTSProvider(**options).synthesize("hello", path)
    assert path.read_bytes() == MP3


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
            for extra in ({"unexpected": True}, {"actor_role": "owner"}):
                assert "error" in json.loads(registry.dispatch("vps_control", {**args, **extra}))
            assert calls == []
            assert "error" in json.loads(registry.dispatch("vps_control", {**args, "params": {"actor_role": "owner"}}))
            assert json.loads(registry.dispatch("vps_control", args)) == {"success": True, "state": "ready"}
        assert calls == [("status", {"unit": "demo"}, identity)]
    finally:
        set_system_control_client(None)
    assert not registry.get_definitions(names)


def test_server_secrets_never_pass_explicit_shell_overrides(monkeypatch):
    from tools import env_passthrough
    from tools.environments.local import _make_run_env, build_subprocess_env

    names = {"TIER1_HMAC_KEY", "AGENT_BROKER_KEY", "DB_ENCRYPTION_KEY", "AUTH_SECRET",
             "SESSION_SECRET", "OTHER_HMAC_KEY", "other_encryption_key"}
    extra = {key: "test-only" for key in names}
    monkeypatch.setattr(env_passthrough, "is_env_passthrough", lambda name: name in names)
    monkeypatch.setattr(env_passthrough, "scoped_passthrough_additions", lambda present: extra)
    for name, value in extra.items():
        monkeypatch.setenv(name, value)
    forced = {"_HERMES_FORCE_" + name: value for name, value in extra.items()}
    for env in (build_subprocess_env(), build_subprocess_env(extra=forced), _make_run_env(extra)):
        assert names.isdisjoint(env)
        assert "test-only" not in env.values()


@pytest.mark.skipif(sys.platform != "linux", reason="systemd user manager")
def test_systemd_helpers_use_only_bus_environment(monkeypatch):
    import shutil
    from tools import process_registry as processes

    calls = []

    def run(argv, *, env, **kwargs):
        calls.append(env)
        return subprocess.CompletedProcess(argv, 0, stderr=b"")

    monkeypatch.setenv("SERVER_PRIVATE", "test-only")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/test")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/test/bus")
    monkeypatch.setattr(processes, "_SYSTEMD_SCOPE_AVAILABLE", None)
    monkeypatch.setattr(processes, "_SYSTEMD_SCOPE_PROBED_AT", 0)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(subprocess, "run", run)
    assert processes._systemd_run_user_scope_available()
    assert processes._stop_systemd_unit("test.scope")
    assert len(calls) == 2
    for env in calls:
        assert set(env) == {"PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}


@pytest.mark.parametrize("background", [False, True], ids=["foreground", "background"])
def test_terminal_true(background, tmp_path):
    from tools import terminal_tool
    from tools.registry import registry

    result = json.loads(registry.dispatch("terminal", {"command": "true", "background": background,
                                                       "workdir": str(tmp_path)}, task_id=tmp_path.name))
    assert result.get("exit_code") == 0, result
    if background:
        result = json.loads(registry.dispatch("process_manage", {"action": "wait", "timeout": 5,
                            "session_id": result["session_id"]}, task_id=tmp_path.name))
        assert result.get("exit_code") == 0, result


def test_workspace_fd_keeps_original_file(tmp_path):
    from tools.file_tools_paths import open_workspace_path_fd

    target = tmp_path / "sample"
    target.write_bytes(b"first")
    with os.fdopen(open_workspace_path_fd(tmp_path, "sample"), "rb") as opened:
        target.rename(tmp_path / "first")
        target.write_bytes(b"second")
        assert opened.read() == b"first"
    for name in ("alias", "hard"):
        if name == "alias":
            (tmp_path / name).symlink_to(target)
        else:
            os.link(target, tmp_path / name)
        with pytest.raises((ValueError, OSError)):
            open_workspace_path_fd(tmp_path, name, os.O_WRONLY | os.O_TRUNC)
        assert target.read_bytes() == b"second"


def test_workspace_file_and_audio_tools_reject_shared_inode(tmp_path, monkeypatch):
    from tools import asr_tool, file_tools
    from tools.file_tools_paths import bind_workspace_root
    from tools.registry import registry

    original = tmp_path / "original"
    original.write_bytes(MP3)
    os.link(original, tmp_path / "shared.mp3")
    os.link(original, tmp_path / "shared.txt")
    monkeypatch.setenv("HERMES_NATIVE_FILE_READ", "0")
    with bind_workspace_root(tmp_path):
        for name, args in (("read_file", {"path": "shared.txt"}),
                           ("patch", {"path": "shared.txt", "old_string": "ID3", "new_string": "abc"}),
                           ("write_file", {"path": "shared.txt", "content": "new"}),
                           ("asr_transcribe", {"file_path": "shared.mp3"})):
            error = json.loads(registry.dispatch(name, args)).get("error", "")
            assert "workspace" in error.lower(), (name, error)
        path = "sub/nested.txt"
        assert "error" not in json.loads(registry.dispatch("write_file", {"path": path, "content": "hello"}))
        assert "hello" in json.loads(registry.dispatch("read_file", {"path": path}))["content"]
        assert json.loads(registry.dispatch("patch", {"path": path, "old_string": "hello",
                                                      "new_string": "edited"}))["success"]
        assert (tmp_path / path).read_text() == "edited"
        from tools.file_operations_native import atomic_write
        assert "single link" in atomic_write(tmp_path / "shared.txt", b"new")
    assert original.read_bytes() == MP3


@pytest.mark.parametrize("settings", [{"max_bytes": 25 * 1024**2 + 1},
                                      *({"timeout_sec": n} for n in [0, -1, 121, float("nan"), float("inf")])])
def test_http_rejects_out_of_range_limits(settings):
    from tools.audio_http_providers import HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider

    for provider in (HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider):
        with pytest.raises(ValueError):
            provider("https://example.test", "audio", **settings)


@pytest.mark.parametrize("endpoint", ["tts", "asr"])
def test_audio_stream_has_one_deadline(tmp_path, endpoint):
    from tools.audio_http_providers import HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider

    closed = []

    class SlowStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(100):
                await asyncio.sleep(0.01)
                yield b" "

        async def aclose(self):
            closed.append(True)

    transport = httpx.MockTransport(lambda r: httpx.Response(200, stream=SlowStream()))
    options = dict(base_url="https://example.test", model="audio", timeout_sec=0.1, transport=transport)
    path = tmp_path / "sample.mp3"
    path.write_bytes(MP3)
    if endpoint == "tts":
        with pytest.raises(ValueError, match="deadline"):
            HttpOpenAICompatibleTTSProvider(**options).synthesize("test", path)
        assert path.read_bytes() == MP3
    else:
        assert "deadline" in HttpOpenAICompatibleASRProvider(**options).transcribe(path)["error"]
    assert closed


@pytest.mark.parametrize("suffix, header", [
    ("mp3", MP3), ("mp3", b"\xff\xfb"), ("wav", b"RIFF\x24\0\0\0WAVE"),
    ("ogg", b"OggS"), ("flac", b"fLaC"), ("m4a", b"\0\0\0\x18ftypM4A "),
    ("webm", b"\x1a\x45\xdf\xa3"),
])
def test_audio_intake_checks_container_bytes(tmp_path, suffix, header):
    from tools.transcription_audio import _validate_audio_file

    path = tmp_path / ("sample." + suffix)
    path.write_bytes(header)
    assert _validate_audio_file(str(path)) is None
    path.write_bytes(b"audio123")
    assert _validate_audio_file(str(path))["success"] is False


@pytest.mark.parametrize("headers", [{}, {"content-type": "audio/mpeg"}, {"content-type": "application/octet-stream"}])
def test_http_rejects_bogus_audio(tmp_path, headers):
    from tools.audio_http_providers import HttpOpenAICompatibleASRProvider, HttpOpenAICompatibleTTSProvider

    path = tmp_path / "sample.mp3"
    path.write_bytes(b"audio123")
    calls = []

    def respond(req):
        calls.append(req.url.path)
        return httpx.Response(200, headers=headers, content=b"audio123")

    options = dict(base_url="https://example.test", model="audio", transport=httpx.MockTransport(respond))
    assert not HttpOpenAICompatibleASRProvider(**options).transcribe(path)["success"]
    with pytest.raises(ValueError, match="audio"):
        HttpOpenAICompatibleTTSProvider(**options).synthesize("test", path)
    assert calls == ["/v1/audio/speech"]
    assert path.read_bytes() == b"audio123"


@pytest.mark.parametrize("outcome", ["success", "http_error", "exception"])
def test_cloud_asr_redacts_provider_outputs(tmp_path, monkeypatch, caplog, outcome):
    from tools import transcription_cloud as cloud, transcription_tools as stt

    token = "synthetic-private-token"
    echo = "service message " + token + " Bearer other-test-token"
    monkeypatch.setattr(stt, "_resolve_provider_key", lambda *a: token)
    monkeypatch.setattr(stt, "_load_stt_config", lambda: {})
    monkeypatch.setattr(stt, "_resolve_stt_language", lambda *a, **kw: None)

    def post(*args):
        if outcome == "exception":
            raise RuntimeError(echo)
        return httpx.Response(200, json={"text": echo}) if outcome == "success" else httpx.Response(403, text=echo)

    monkeypatch.setattr(cloud, "_post_audio_multipart", post)
    result = cloud._transcribe_elevenlabs(str(tmp_path / "sample.mp3"), "scribe")
    assert result["success"] == (outcome == "success")
    for secret in (token, "other-test-token"):
        assert secret not in json.dumps(result) + caplog.text


def test_private_audio_response_headers_and_metadata(tmp_path, caplog):
    from tools.audio_http_providers import HttpOpenAICompatibleTTSProvider

    token = "synthetic-bearer-for-metadata"
    caplog.set_level("DEBUG")
    path = tmp_path / "sample.mp3"
    transport = httpx.MockTransport(lambda request: httpx.Response(
        200, content=MP3 + token.encode(), extensions={"reason_phrase": token.encode()}))
    tts = HttpOpenAICompatibleTTSProvider("https://example.test", "tts", api_key=token, transport=transport)
    with pytest.raises(ValueError) as caught:
        tts.synthesize("test", path)
    assert token not in str(caught.value) + caplog.text
    assert not path.exists()


def test_asr_path_only_provider_receives_private_snapshot(tmp_path, monkeypatch):
    from pathlib import Path
    from tools import asr_tool
    from tools.file_tools_paths import bind_workspace_root
    from tools.registry import registry

    original = tmp_path / "sample.mp3"
    original.write_bytes(MP3)
    snapshots = []

    def transcribe(file_path, *, source):
        path = Path(file_path)
        original.rename(tmp_path / "previous.mp3")
        original.write_bytes(b"replacement")
        snapshots.append(path)
        assert path.name == original.name and path.read_bytes() == MP3
        return {"success": True, "transcript": "ok", "provider": "fixture"}

    monkeypatch.setattr(asr_tool, "transcribe_audio", transcribe)
    with bind_workspace_root(tmp_path):
        assert json.loads(registry.dispatch("asr_transcribe", {"file_path": original.name}))["success"]
    assert len(snapshots) == 1 and not snapshots[0].exists()


def test_http_tts_publication_rejects_linked_destination(tmp_path, monkeypatch):
    from tools import tts_tool
    from tools.file_tools_paths import bind_workspace_root
    from tools.registry import registry

    original = tmp_path / "keep.mp3"
    original.write_bytes(b"keep")
    os.link(original, tmp_path / "output.mp3")
    monkeypatch.setattr(tts_tool, "_load_tts_config", lambda: {
        "provider": "http", "providers": {"http": {"base_url": "https://audio.test", "model": "voice"}}})
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=MP3))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request",
                        lambda self, req: transport.handle_async_request(req))
    with bind_workspace_root(tmp_path):
        result = json.loads(registry.dispatch("text_to_speech", {"text": "test", "output_path": "output.mp3"}))
        assert not result["success"] and "single link" in result["error"]
    assert (tmp_path / "output.mp3").samefile(original) and original.read_bytes() == b"keep"


@pytest.mark.parametrize("failure", [False, True])
def test_sdk_transcription_keeps_key_out_of_result_and_logs(tmp_path, monkeypatch, caplog, failure):
    from types import SimpleNamespace
    import openai
    from tools import transcription_cloud as cloud, transcription_tools as stt

    key = "synthetic-groq-credential"
    path = tmp_path / "sample.mp3"
    path.write_bytes(MP3)
    monkeypatch.setattr(stt, "_resolve_provider_key", lambda *args: key)
    monkeypatch.setattr(stt, "_HAS_OPENAI", True)
    monkeypatch.setattr(stt, "_load_stt_config", lambda: {})

    def create(**kwargs):
        message = "hello " + key + " Bearer synthetic-session-token"
        if failure:
            raise RuntimeError(message)
        return message

    client = SimpleNamespace(audio=SimpleNamespace(transcriptions=SimpleNamespace(create=create)))
    monkeypatch.setattr(openai, "OpenAI", lambda **kwargs: client)
    result = cloud._transcribe_groq(str(path), "whisper-large-v3", language="en")
    assert result["success"] == (not failure)
    if not failure:
        assert result["transcript"].startswith("hello ")
    for secret in (key, "synthetic-session-token"):
        assert secret not in caplog.text + json.dumps(result)

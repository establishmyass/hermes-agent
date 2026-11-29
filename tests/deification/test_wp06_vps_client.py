"""WP-06 exercises the production daemon entry point across two real Unix sockets."""

from concurrent.futures import ThreadPoolExecutor
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from threading import Event

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.vps_client import SystemControlClient
from tools.registry import registry
from tools.system_control_tool import bind_system_control_actor, set_system_control_client

ROOT = Path(__file__).resolve().parents[2]
OWNER = dict(actor_user_id="operator", workspace_id="ws", actor_role="owner")
ORIGIN = "https://owner.example"
SECRET = b"12345678901234567890"  # RFC 6238 test key, evaluated at Unix time 59


@pytest.fixture(scope="module")
def broker_binary(tmp_path_factory):
    binary = tmp_path_factory.mktemp("go-bin") / "broker.test"
    subprocess.run(["go", "test", "-c", "-o", binary, "./cmd/agent-broker"],
                   cwd=ROOT / "broker", check=True, timeout=120)
    return binary


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


@pytest.fixture
def passkey():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def broker(broker_binary, passkey):
    with tempfile.TemporaryDirectory(prefix="wp6-") as temp:
        root = Path(temp)
        for name in ("rpc", "auth", "private"):
            (root / name).mkdir(mode=0o700)
        (root / "clock").write_text("59")
        (root / "key").write_bytes(os.urandom(32))
        (root / "policy").write_text(json.dumps({"allowed_peer_uids": [os.getuid()],
            "allowed_peer_gids": [os.getgid()], "tier1_hmac_key_file": str(root / "key")}))
        der = passkey.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        (root / "owner").write_text(json.dumps(dict(actor_user_id="operator", origin=ORIGIN,
            pwa_origin="https://app.example", rp_id="owner.example", credential_id=b64url(b"test-key"),
            public_key=base64.b64encode(der).decode(), totp_secret=base64.b32encode(SECRET).decode())))
        (root / "owner").chmod(0o600)
        command = [broker_binary, "-test.run=^TestPythonBroker$", "--", root / "clock",
                   "-policy", root / "policy", "-dev-insecure-policy", "-credentials", root / "owner",
                   "-auth-gid", str(os.getgid()), "-socket", root / "rpc/s", "-auth-socket", root / "auth/s", "-lock-file",
                   root / "private/lock", "-audit", root / "private/audit.jsonl"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as proc:
            try:
                deadline = time.monotonic() + 5
                while not (root / "auth/s").exists():
                    assert proc.poll() is None, proc.stdout.read()
                    assert time.monotonic() < deadline, "broker startup timed out"
                    Event().wait(0.01)
                yield root, SystemControlClient(str(root / "rpc/s"))
            finally:
                proc.terminate()
                proc.wait(timeout=12)


def host_request(root, method, path, payload=None, *, cookie="", origin=ORIGIN):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(str(root / "auth/s"))
        conn = http.client.HTTPConnection("owner.example")
        conn.sock = sock
        conn.request(method, path, body=None if payload is None else json.dumps(payload),
                     headers={"Content-Type": "application/json", "Origin": origin, "Cookie": cookie})
        response = conn.getresponse()
        return response.status, response.getheader("Set-Cookie", "").split(";", 1)[0], response.read()


def challenge(root, pending):
    status, cookie, raw = host_request(root, "GET", "/broker-auth/challenge/" + pending["approval_id"])
    assert status == 200
    data = json.loads(raw)
    assert data["summary"] == pending["summary"] and data["action_hash"] == pending["action_hash"]
    return cookie, {k: data[k] for k in ("approval_id", "action_hash", "session_binding")}


def submit(root, cookie, binding, code="287082", **kw):
    return host_request(root, "POST", "/broker-auth/approve", dict(binding, totp=code),
                        cookie=cookie, **kw)[0]


def test_tool_and_broker_lifecycle(broker):
    root, client = broker
    params = {"argv": ["printf", "%s", "路径 <&> ; $HOME \u2028 literal \\u2028"], "cwd": str(root), "timeout": 5}
    client.install()
    try:
        with bind_system_control_actor(**OWNER):
            pending = json.loads(registry.dispatch("vps_control", {"method": "host.exec", "params": params}))
        assert pending["status"] == "approval_required"
        canonical = json.dumps({"method": "host.exec", "params": {**params, **OWNER}},
                               sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assert pending["summary"] == canonical
        assert pending["action_hash"] == hashlib.sha256(canonical.encode()).hexdigest()
        retry = dict(OWNER, approval_id=pending["approval_id"])
        assert client.invoke("host.exec", params, **retry)["code"] == -32003
        cookie, binding = challenge(root, pending)
        assert submit(root, "", binding) == 403
        assert submit(root, cookie, binding, origin="https://app.example") == 403
        assert submit(root, cookie, binding) == 204
        assert client.invoke("host.exec", dict(params, argv=["printf", "swapped"]), **retry)["code"] == -32003
        with bind_system_control_actor(**retry):
            assert json.loads(registry.dispatch("vps_control", {"method": "host.exec", "params": params}))["output"] == params["argv"][-1]
        assert client.invoke("host.exec", params, **retry)["code"] == -32003
    finally:
        set_system_control_client(None)
    records = [json.loads(line) for line in (root / "private/audit.jsonl").read_text().splitlines()]
    previous = "0" * 64
    for record in records:
        assert record["prev_hash"] == previous
        head = record.pop("entry_hash")
        payload = json.dumps(record, separators=(",", ":"))
        assert hashlib.sha256((previous + payload).encode()).hexdigest() == head
        previous = head
    target = "/".join((pending["approval_id"], pending["action_hash"]))
    assert [r["decision"] for r in records if r["target"] == target] == [
        "approval_required", "deny", "approved", "allow", "completed", "deny"]
    http_denials = [r for r in records if r["method"] == "broker-auth.http" and r["decision"] == "deny"]
    assert len(http_denials) == 2


def test_install_from_env_binds_production_client(tmp_path, monkeypatch):
    from core.vps_client import install_from_env
    from hermes_cli.main import configure_runtime_services

    fake_sock = tmp_path / "broker.sock"
    fake_sock.write_text("")
    monkeypatch.setenv("AGENT_BROKER_SOCKET", str(fake_sock))
    try:
        client = configure_runtime_services()
        assert client is not None and client.socket_path == str(fake_sock)
        assert registry.is_toolset_available("system_control")
    finally:
        set_system_control_client(None)
    monkeypatch.setenv("AGENT_BROKER_SOCKET", str(tmp_path / "missing.sock"))
    assert install_from_env() is None


def test_socket_cannot_grant_approval(broker):
    root, client = broker
    for method, params in [("host.exec", {"argv": ["true"]}), ("host.file_patch", {"path": "/example", "diff": "x"}),
                           ("firewall.apply", {"rule": "inet filter input tcp dport 443 accept"}),
                           ("systemd.unit_write", {"unit": "example.service", "content": "[Unit]\n"})]:
        for extra in ({"approved": True}, {"headers": {"X-Approved": "true"}}, {"approval_id": "guess"}):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                sock.connect(str(root / "rpc/s"))
                sock.sendall(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                              "params": {**params, **OWNER, **extra}}).encode() + b"\n")
                with sock.makefile("rb") as f:
                    assert json.loads(f.readline())["error"]["code"] == -32003
        assert client.invoke(method, params, **OWNER)["status"] == "approval_required"


def test_expiry_totp_replay_and_lockout(broker):
    root, client = broker
    params = {"argv": ["true"]}
    pending = client.invoke("host.exec", params, **OWNER)
    cookie, binding = challenge(root, pending)
    assert submit(root, cookie, binding) == 204
    second = client.invoke("host.exec", params, **OWNER)
    cookie, binding = challenge(root, second)
    assert submit(root, cookie, binding) == 403
    assert [submit(root, cookie, binding, "invalid") for _ in range(5)] == [403, 403, 403, 429, 429]
    (root / "clock").write_text("180")
    assert client.invoke("host.exec", params, **OWNER, approval_id=pending["approval_id"])["code"] == -32003


def test_file_patch_backs_up_original_and_writes_atomically(broker):
    root, client = broker
    target = root / "config"
    target.write_text("first\nold\n")
    target.chmod(0o640)
    params = {"path": str(target), "diff": "--- a/config\n+++ b/config\n@@ -1,2 +1,2 @@\n first\n-old\n+new\n"}
    pending = client.invoke("host.file_patch", params, **OWNER)
    assert submit(root, *challenge(root, pending)) == 204
    with target.open() as old:
        result = client.invoke("host.file_patch", params, **OWNER, approval_id=pending["approval_id"])
        assert old.read() == "first\nold\n"
    assert Path(result["backup"]).read_text() == "first\nold\n"
    assert target.read_text() == "first\nnew\n" and target.stat().st_mode & 0o777 == 0o640


def test_local_rbac_precedes_socket_and_issuer(monkeypatch):
    def forbidden(*args):
        pytest.fail("denied request reached the issuer or socket")
    client = SystemControlClient(principal_issuer=forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    for method in ("systemd.restart", "host.exec", "firewall.apply", "host.file_patch", "systemd.unit_write"):
        assert client.invoke(method, {}, **dict(OWNER, actor_role="member"))["code"] == -32001
    assert client.invoke("host.metrics", {"principal_token": "bogus"}, **OWNER)["code"] == -32001


def test_tier0_uses_external_principal(broker):
    root, _ = broker
    def issue(request_id, method, wire):
        expiry = str(int(time.time()) + 60)
        scope = ["agent-broker/principal/v1", expiry, json.dumps(request_id), method, wire["actor_user_id"],
                 wire["actor_role"], wire["workspace_id"], "", "", "", "50"]
        mac = hmac.digest((root / "key").read_bytes(), json.dumps(scope, separators=(",", ":")).encode(), "sha256")
        return expiry + "." + mac.hex()
    client = SystemControlClient(str(root / "rpc/s"), principal_issuer=issue)
    response = client.invoke("audit.tail", {}, **OWNER)
    assert response["chain_ok"] and response["entries"] == []


def test_webauthn_assertion_over_host_socket(broker, passkey):
    root, client = broker
    params = {"argv": ["printf", "passkey approved"]}
    pending = client.invoke("host.exec", params, **OWNER)
    status, cookie, raw = host_request(root, "GET", "/broker-auth/challenge/" + pending["approval_id"])
    c = json.loads(raw)
    assert status == 200
    bound = base64.urlsafe_b64decode(c["challenge"] + "==")
    assert len(bound) == 64 and bound[32:].hex() == pending["action_hash"]
    client_data = json.dumps({"type": "webauthn.get", "challenge": c["challenge"], "origin": ORIGIN}).encode()
    auth_data = hashlib.sha256(c["rpId"].encode()).digest() + b"\x05\x00\x00\x00\x01"
    response = {"authenticatorData": b64url(auth_data), "clientDataJSON": b64url(client_data),
                "userHandle": b64url(b"operator")}
    assertion = {"id": c["credential_id"], "rawId": c["credential_id"], "type": "public-key",
                 "clientExtensionResults": {}, "authenticatorAttachment": "cross-platform", "response": response}
    body = {k: c[k] for k in ("approval_id", "action_hash", "session_binding")}
    signed_bytes = auth_data + hashlib.sha256(client_data).digest()
    for key, expected in ((ec.generate_private_key(ec.SECP256R1()), 403), (passkey, 204)):
        response["signature"] = b64url(key.sign(signed_bytes, ec.ECDSA(hashes.SHA256())))
        status, _, _ = host_request(root, "POST", "/broker-auth/approve", dict(body, assertion=assertion), cookie=cookie)
        assert status == expected
    assert client.invoke("host.exec", params, **OWNER, approval_id=c["approval_id"])["output"] == "passkey approved"


def test_concurrent_rpc_consumption_and_output_budget(broker):
    root, client = broker
    params = {"argv": ["head", "-c", "65536", "/dev/zero"]}
    pending = client.invoke("host.exec", params, **OWNER)
    assert submit(root, *challenge(root, pending)) == 204
    def retry(_):
        return client.invoke("host.exec", params, **OWNER, approval_id=pending["approval_id"])
    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(retry, range(10)))
    successes = [r for r in results if "output" in r]
    assert len(successes) == 1 and successes[0]["truncated"]
    assert 0 < len(json.dumps(successes[0])) < 65536
    assert sum(r.get("code") == -32003 for r in results) == 9


def test_exact_gate_parameter_swap(broker):
    root, client = broker
    pending = client.invoke("host.exec", {"argv": ["ls", "/var/log"]}, **OWNER)
    assert submit(root, *challenge(root, pending)) == 204
    # The test binary traps this executable before OS dispatch if the gate regresses.
    denied = client.invoke("host.exec", {"argv": ["rm", "-rf", "/"]}, **OWNER, approval_id=pending["approval_id"])
    assert denied["code"] == -32003

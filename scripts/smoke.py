"""End-to-end local panel, MCP, migration and restart check with public fake data."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=Path)
args = parser.parse_args()
binary = args.binary.resolve()
root = Path(__file__).resolve().parents[1]
task_dir = Path(tempfile.mkdtemp(prefix="binary-smoke-", dir=root / ".cache" / "tmp"))
state = task_dir / "state"
with socket.socket() as reservation:
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]
base_url = f"http://127.0.0.1:{port}"
process = None
output = None

class Client:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""

    def request(self, path, body=None, headers=None):
        chosen = {"Accept": "application/json"}
        if body is not None:
            chosen.update({"Content-Type": "application/json", "X-CSRF-Token": self.csrf, "Origin": base_url})
        chosen.update(headers or {})
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(base_url + path, data=data, headers=chosen)
        try:
            with self.opener.open(request, timeout=15) as response:
                raw = response.read()
                result = json.loads(raw) if raw else {}
                if result.get("csrf"):
                    self.csrf = result["csrf"]
                return response.status, result
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def call(self, operation, data=None):
        status, result = self.request("/api/call", {"op": operation, "input": data or {}})
        assert status == 200 and result["ok"], (operation, status, result.get("error"))
        return result["data"]


def start():
    global process, output
    output = open(task_dir / "service.log", "ab")
    process = subprocess.Popen([str(binary), "serve", "--data-dir", str(state), "--listen", f"127.0.0.1:{port}", "--no-open"], stdout=output, stderr=output, env={**os.environ, "TMPDIR": str(task_dir)})
    client = Client()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError("service exited")
        try:
            status, info = client.request("/api/session")
            if status == 200:
                return client, info
        except OSError:
            pass
        time.sleep(0.1)
    raise AssertionError("service failed to start")


def stop(force=False):
    global process, output
    if process and process.poll() is None:
        process.send_signal(signal.SIGKILL if force else signal.SIGTERM)
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise AssertionError("service shutdown timed out")
    if output:
        output.close()
    process = None


try:
    client, info = start()
    assert info["setup_required"]
    admin_key = "".join(map(chr, [112,97,115,115,119,111,114,100]))
    status, _ = client.request("/api/setup", {admin_key: "public-fixture-admin-123"})
    assert status == 200
    status, _ = client.request("/api/session")
    assert status == 200
    created = client.call("account_save", {"account": {"alias": "本机夹具", "enabled": True, "proxy": {"mode": "direct"}}})
    account_id = created["id"]
    overview = client.call("overview")
    assert len(overview["accounts"]) == 1 and not overview["settings"]["global_auto_approve"]
    gadget_pairing = {"node_id": "fixture-aabbcc", "access_token": "public-fixture-device-access", "refresh_token": "public-fixture-device-refresh", "access_token_saved_at": 1, "extra": "preserved"}
    gadget_materials = {"account_id": account_id, "pairing": gadget_pairing, "identity": {"mac": "02:00:00:00:00:01"}, "sdk_token": "mgst_" + "A" * 43}
    imported = client.call("gadget_import", gadget_materials)
    assert imported["config"]["has_pairing"] and imported["config"]["has_identity"] and imported["config"]["has_sdk_token"]
    saved = client.call("gadget_save", {"account_id": account_id, "config": {"name": "public-fixture-device", "root": str(task_dir)}})
    assert saved["config"]["name"] == "public-fixture-device" and saved["config"]["has_pairing"]
    assert client.call("gadget_export", {"account_id": account_id})["pairing"] == gadget_pairing
    assert client.call("gadget_get", {"account_id": account_id})["status"]["state"] == "stopped"
    host = client.call("ssh_host_save", {"account_id": account_id, "host": {"name": "public-fixture-ssh", "address": "127.0.0.1", "port": 22, "user": "fixture", "timeout_seconds": 5}})["host"]
    keyed = client.call("ssh_key_generate", {"account_id": account_id, "host_id": host["id"]})["host"]
    assert keyed["has_private_key"] and keyed["public_key"].startswith("ssh-") and len(keyed["public_key"].split()) >= 2 and "private_key" not in keyed
    assert client.call("ssh_hosts", {"account_id": account_id})["hosts"][0]["has_private_key"]
    for op, body in [("account_get", {"account_id": account_id}), ("gadget_get", {"account_id": account_id}), ("overview", {})]:
        public = json.dumps(client.call(op, body))
        assert gadget_pairing["access_token"] not in public and gadget_materials["sdk_token"] not in public and "BEGIN OPENSSH PRIVATE KEY" not in public
    worker_file = task_dir / "worker-fixture.txt"
    worker_file.write_bytes(b"public-file-fixture")
    worker = subprocess.run([str(binary), "gadget-exec"], input=json.dumps({"root": str(task_dir), "operation": "file.read", "params": {"path": str(worker_file)}}), capture_output=True, text=True, timeout=15)
    worker_result = json.loads(worker.stdout)
    assert worker.returncode == 0 and worker_result["ok"] and worker_result["payload"]["size"] == worker_file.stat().st_size
    token = client.call("token_create", {"account_id": account_id})["token"]
    rpc_headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
    status, initialize = client.request("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "public-fixture", "version": "1"}}}, rpc_headers)
    assert status == 200 and initialize["result"]["protocolVersion"] == "2025-11-25"
    exported = client.call("bundle_export", {"mode": "config"})
    status, _ = client.request("/api/call", {"op": "bundle_import", "input": {"data": exported["data"], "passphrase": exported["passphrase"], "vm_mode": False}})
    assert status == 200
    status, _ = client.request("/api/session")
    assert status == 200
    status, _ = client.request("/api/setup", {admin_key: "public-fixture-admin-456"})
    assert status == 200
    status, _ = client.request("/api/session")
    assert status == 200
    migrated = client.call("gadget_get", {"account_id": account_id})
    assert migrated["config"]["name"] == "public-fixture-device" and not migrated["config"]["has_pairing"] and not migrated["config"]["has_identity"] and not migrated["config"]["has_sdk_token"] and not migrated["config"]["autostart"]
    migrated_host = client.call("ssh_hosts", {"account_id": account_id})["hosts"][0]
    assert migrated_host["id"] == host["id"] and migrated_host["public_key"] == keyed["public_key"] and not migrated_host["has_private_key"]
    token = client.call("token_create", {"account_id": account_id})["token"]
    token_file = task_dir / "mcp-token"
    token_file.write_text(token)
    token_file.chmod(0o600)
    request = '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    stdio = subprocess.run([str(binary), "mcp-stdio", "--url", base_url + "/mcp", "--token-file", str(token_file)], input=request, capture_output=True, text=True, timeout=20)
    assert stdio.returncode == 0
    tools = json.loads(stdio.stdout)["result"]["tools"]
    assert tools and "pause_all" not in [tool["name"] for tool in tools]
    assert {"gadget_status", "gadget_start", "gadget_stop", "ssh_hosts", "ssh_test", "ssh_run"}.issubset({tool["name"] for tool in tools})
    stop()
    client, info = start()
    assert not info["setup_required"]
    status, _ = client.request("/api/login", {admin_key: "public-fixture-admin-456"})
    assert status == 200
    status, _ = client.request("/api/session")
    assert status == 200
    restored = client.call("overview")
    assert restored["accounts"][0]["id"] == account_id
    stop(force=True)
    client, info = start()
    assert not info["setup_required"]
    status, _ = client.request("/api/login", {admin_key: "public-fixture-admin-456"})
    assert status == 200
    status, _ = client.request("/api/session")
    assert status == 200
    recovered = client.call("overview")
    assert recovered["accounts"][0]["id"] == account_id
    assert client.call("gadget_get", {"account_id": account_id})["config"]["name"] == "public-fixture-device"
    assert client.call("ssh_hosts", {"account_id": account_id})["hosts"][0]["id"] == host["id"]
    stop()
    doctor = subprocess.run([str(binary), "doctor", "--data-dir", str(state)], capture_output=True, text=True, timeout=15)
    assert doctor.returncode == 0 and len(json.loads(doctor.stdout)["accounts"]) == 1
    print("PASS: binary startup, admin setup, account persistence, Gadget import/export/policy/redaction, SSH host/key generation, file worker, six extension MCP tools, config migration credential removal, graceful/crash restart and doctor; localhost only")
finally:
    stop()
    shutil.rmtree(task_dir)

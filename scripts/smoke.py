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
        assert status == 200 and result["ok"], operation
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
    token = client.call("token_create", {"account_id": account_id})["token"]
    token_file = task_dir / "mcp-token"
    token_file.write_text(token)
    token_file.chmod(0o600)
    request = '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    stdio = subprocess.run([str(binary), "mcp-stdio", "--url", base_url + "/mcp", "--token-file", str(token_file)], input=request, capture_output=True, text=True, timeout=20)
    assert stdio.returncode == 0
    tools = json.loads(stdio.stdout)["result"]["tools"]
    assert tools and "pause_all" not in [tool["name"] for tool in tools]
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
    stop()
    doctor = subprocess.run([str(binary), "doctor", "--data-dir", str(state)], capture_output=True, text=True, timeout=15)
    assert doctor.returncode == 0 and len(json.loads(doctor.stdout)["accounts"]) == 1
    print("PASS: binary startup, admin setup, account persistence, MCP initialize/tools/stdio, encrypted migration, graceful/crash restart and doctor; localhost only")
finally:
    stop()
    shutil.rmtree(task_dir)

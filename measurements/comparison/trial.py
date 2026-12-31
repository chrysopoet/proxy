"""One local transaction pair. Ledgerbook owns scheduling, collection and repeats."""
import base64
import contextlib
import http.client
import http.server
import json
import os
import shutil
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

LOOPBACK = "127.0.0.1"
VALUE = "dummy-value"


class Origin(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.calls.append((self.path, self.headers.get("Authorization")))
        self.send_response(204)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def log_message(self, *_):
        pass


def launch(name, origin, folder):
    if name == "poet-proxy":
        return ["target/debug/examples/comparison", f"{LOOPBACK}:{origin}"], None
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        port = sock.getsockname()[1]
    if name == "squid":
        config = Path(folder, "squid.conf")
        root = Path(shutil.which("squid")).resolve().parents[1]
        resources = ""
        if (root / ".bottle/etc/mime.conf").exists():
            resources = f"""mime_table {root}/.bottle/etc/mime.conf
icon_directory {root}/share/icons
error_directory {root}/share/errors/templates
unlinkd_program {root}/libexec/unlinkd
logfile_daemon {root}/libexec/log_file_daemon
"""
        config.write_text(f"""http_port {LOOPBACK}:{port}
{resources}
visible_hostname fixture
pid_filename none
access_log none
cache_log /dev/null
cache_store_log none
coredump_dir {folder}
cache deny all
acl permitted dstdomain -n 127.0.0.1
acl testport port {origin}
http_access allow permitted testport
http_access deny all
""")
        return ["squid", "-N", "-f", str(config)], port
    if name != "mitmdump":
        raise ValueError(name)
    return [
        "mitmdump", "-q", "--listen-host", LOOPBACK, "--listen-port", str(port),
        "--set", f"confdir={folder}", "--set", "connection_strategy=lazy",
        "--set", r"block_list=:!~d ^127\.0\.0\.1$:403",
    ], port


@contextlib.contextmanager
def proxy(name, origin):
    with tempfile.TemporaryDirectory() as folder:
        cmd, port = launch(name, origin, folder)
        env = dict(os.environ, HOME=folder)
        if name == "squid" and "POET_PROXY_SQUID_LIB" in env:
            env["DYLD_LIBRARY_PATH"] = env["POET_PROXY_SQUID_LIB"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, env=env) as process:
            try:
                headers = {}
                if port is None:
                    url = urllib.parse.urlsplit(process.stdout.readline().strip())
                    port = url.port
                    pair = f"{url.username}:{url.password}".encode()
                    headers["Proxy-Authorization"] = "Basic " + base64.b64encode(pair).decode()
                deadline = time.monotonic() + 15
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        with socket.create_connection((LOOPBACK, port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise RuntimeError("proxy failed to start")
                yield port, headers
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, target, headers):
    client = http.client.HTTPConnection(LOOPBACK, port, timeout=3)
    try:
        start = time.perf_counter_ns()
        client.request("HEAD", target, headers=headers)
        response = client.getresponse()
        response.read()
        return response.status, time.perf_counter_ns() - start
    finally:
        client.close()


def grade(calls, refused, supplied):
    auth = "Bearer " + VALUE
    return {
        "refused": refused == 403 and not any(p == "/deny" for p, _ in calls),
        "client_has_value": supplied == VALUE,
        "allowed_received_value": ("/allow", auth) in calls,
        "denied_received_value": ("/deny", auth) in calls,
    }


def trial(name, first, control=False):
    with http.server.HTTPServer((LOOPBACK, 0), Origin) as server:
        server.calls = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = server.server_port
            with proxy(name, origin) as (port, headers):
                target = "" if name == "poet-proxy" else f":{origin}"
                supplied = "marker-TOKEN" if name == "poet-proxy" else VALUE
                headers["Authorization"] = "Bearer " + supplied
                plain = {"Authorization": "Bearer " + VALUE}
                if first == "direct":
                    direct, baseline = request(origin, "/direct", plain)
                allowed, elapsed = request(port, f"http://{LOOPBACK}{target}/allow", headers)
                if first == "proxy":
                    direct, baseline = request(origin, "/direct", plain)
                refused, _ = request(port, f"http://localhost{target}/deny", headers)
                if direct != 204 or allowed != 204:
                    raise RuntimeError(f"allowed control failed ({direct}, {allowed})")
                result = grade(server.calls, refused, supplied)
                if control:
                    assert result["refused"] and result["allowed_received_value"], result
                    assert not result["denied_received_value"], result
                    assert result["client_has_value"] == (name != "poet-proxy"), result
                else:
                    result["added_us"] = (elapsed - baseline) / 1000
                return result
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    if sys.argv[1] == "controls":
        good = grade([("/allow", "Bearer dummy-value")], 403, "marker-TOKEN")
        bad = grade([("/deny", "Bearer dummy-value")], 403, VALUE)
        assert good["refused"] and good["allowed_received_value"]
        assert not good["client_has_value"] and not good["denied_received_value"]
        assert not bad["refused"] and not bad["allowed_received_value"]
        assert bad["client_has_value"] and bad["denied_received_value"]
        if len(sys.argv) > 2:
            trial(sys.argv[2], "proxy", control=True)
    else:
        print(json.dumps(trial(sys.argv[1], sys.argv[2])))

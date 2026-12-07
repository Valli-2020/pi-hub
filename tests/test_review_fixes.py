"""Access checks, login lockout and Settings saves (review 2026-12-07).

Run: python3 tests/test_review_fixes.py
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, ".")

from pi_hub import auth, config, hosts, net, routes, server  # noqa: E402
from pi_hub.plugins import store  # noqa: E402

FAILED = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(("  ok  " if cond else "FAIL  ") + name + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        FAILED.append(name)


tmp = tempfile.TemporaryDirectory()
config.CONFIG_PATH = os.path.join(tmp.name, "config.json")
config.SECRETS_PATH = os.path.join(tmp.name, "secrets.json")
auth.USERS_PATH = os.path.join(tmp.name, "users.json")
auth.SESSIONS_PATH = os.path.join(tmp.name, "sessions.json")
auth._sessions.clear()
SOURCES = [{"type": "nginx-streams", "name": "edge"}]
with open(config.CONFIG_PATH, "w") as f:
    json.dump({"hosts": [], "services": [], "scan": {"sources": SOURCES}, "proxmox": [
        {"id": "a", "host": "192.0.2.1", "node": "a", "ssh_user": "svc", "cert_fingerprint": "AA:BB"},
        {"id": "b", "host": "192.0.2.2", "node": "b"}]}, f)
config._cache = {}
auth.add_user("adm", "password1", "admin")
auth.add_user("view", "password1", "viewer")
ADM, VIEW = auth.issue_session("adm", "admin"), auth.issue_session("view", "viewer")

httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()


def req(method: str, path: str, body=None, token: str = ""):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=60)
    c.request(method, path, json.dumps(body) if body is not None else None,
              {"Authorization": "Bearer " + token} if token else {})
    r = c.getresponse()
    return r.status, json.loads(r.read())


print("double slashes do not change the required role")
for p in ("/api//config/plugins/x/config", "/api///config//plugins/x/approval", "/api/config//plugins/x/config"):
    check("viewer GET " + p, req("GET", p, token=VIEW)[0] == 403)
check("empty instance id still reaches the container route",
      "no 'containers' permission on 'a:101'" in req("POST", "/api/proxmox//container/101/start", {}, VIEW)[1]["error"])

print("requests that used to break the connection")
check("non-text username -> 401", req("POST", "/api/auth/login", {"username": 1, "password": ["x"]})[0] == 401)
orig_get = routes.handle_get
routes.handle_get = lambda *a, **k: 1 / 0
check("a crashing handler -> 500", req("GET", "/api/health") == (500, {"error": "Internal error — see server log"}))
routes.handle_get = orig_get
for hdr in (b"Transfer-Encoding: chunked", b"Content-Length: -1"):
    with socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=10) as s:
        s.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n" + hdr + b"\r\n\r\nGET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
        raw = b""
        try:
            while chunk := s.recv(65536):
                raw += chunk
        except ConnectionResetError:
            pass
    check("one answer, then closed: " + hdr.decode(), raw.count(b"HTTP/1.1 ") == 1, str(raw))

print("login lockout")
codes: list = []
ts = [threading.Thread(target=lambda: codes.append(
    req("POST", "/api/auth/login", {"username": "adm", "password": "wrong"})[0])) for _ in range(20)]
[t.start() for t in ts]
[t.join() for t in ts]
check("20 parallel guesses: 5 checked, 15 refused", (codes.count(401), codes.count(429)) == (5, 15), str(codes))
check("another IP is not locked out", auth.take_login_attempt("adm", "192.0.2.9"))
check("a login with another account does not unlock", req(
    "POST", "/api/auth/login", {"username": "view", "password": "password1"})[0] == 200
    and not auth.take_login_attempt("adm", "127.0.0.1"))
for _ in range(4):
    auth.take_login_attempt("view", "127.0.0.1")
check("the 5th attempt may still succeed and clears the counter", req(
    "POST", "/api/auth/login", {"username": "view", "password": "password1"})[0] == 200
    and ("view", "127.0.0.1") not in auth._attempts)

print("account-wide limit")
auth._attempts.clear()
refused = [i for i in range(60) if not auth.take_login_attempt("view", f"198.51.100.{i}")]
check("guessing from 60 new IPs stops after 50", refused == list(range(50, 60)), str(refused))
check("an IP that logged in before is exempt", auth.take_login_attempt("view", "127.0.0.1"))
auth._attempts.clear()

print("changing your own password")
PW = "/api/auth/users/%s/password"
check("without the current one -> 403", req("POST", PW % "view", {"password": "password2"}, VIEW)[0] == 403)
check("with it -> 200", req("POST", PW % "view", {"password": "password2", "current_password": "password1"}, VIEW)[0] == 200)
check("an admin resets another user without it", req("POST", PW % "view", {"password": "password3"}, ADM)[0] == 200)

print("a Settings save keeps what the form does not show")
full = req("GET", "/api/config/full", token=ADM)[1]
check("scan sources are sent to the form", full["scan"]["sources"] == SOURCES)
check("the pin is not", "cert_fingerprint" not in json.dumps(full))
form = [{"id": "a", "host": "192.0.2.5", "node": "a", "enabled": True}]
check("save", req("POST", "/api/config/proxmox", {"instances": form}, ADM)[0] == 200
      and req("POST", "/api/config/meta", {"scan": full["scan"]}, ADM)[0] == 200)
with open(config.CONFIG_PATH) as f:
    saved = json.load(f)
check("pin and ssh_user kept, host updated, removed instance gone", saved["proxmox"] == [
    {"id": "a", "host": "192.0.2.5", "node": "a", "ssh_user": "svc", "cert_fingerprint": "AA:BB", "enabled": True}],
    str(saved["proxmox"]))
check("scan sources kept", saved["scan"]["sources"] == SOURCES, str(saved["scan"]))
req("POST", "/api/config/proxmox", {"instances": [dict(form[0], ssh_user="")]}, ADM)
check("a blank ssh_user resets it", "ssh_user" not in config.proxmox_instances()[0])
config.get_config()["scan"] = {"sources": True}
st, full = req("GET", "/api/config/full", token=ADM)
check("a hand-edited non-list sources value does not break Settings",
      st == 200 and full["scan"]["sources"] == [])

print("tokens of the default instance")
os.environ["PROXMOX_TOKEN"] = "env"
config.get_config()["proxmox"] = [{"id": "a", "host": "h"}, {"id": "b", "host": "h"}]
check("PROXMOX_TOKEN applies to the first instance only",
      (config.proxmox_token("a"), config.proxmox_token(""), config.proxmox_token("b")) == ("env", "env", ""))
del os.environ["PROXMOX_TOKEN"]

print("deleting a host")
auth.add_user("caps", "password1", "viewer", {"containers": ["h1:101"], "stacks": ["ep:web", "h1:web"], "wake": ["h1"]})
cfg = dict(config.get_config(), scan={}, hosts=[{"id": "h1", "ip": "192.0.2.7"}],
           dockge={"endpoints": [{"id": "ep", "host_id": "h1"}]})
config.save_config(cfg)
check("delete", req("DELETE", "/api/config/hosts/h1", token=ADM)[0] == 200)
check("only its own caps are removed", auth.load_users()["caps"]["caps"] ==
      {"containers": ["h1:101"], "stacks": ["h1:web"]}, str(auth.load_users()["caps"]))

print("shutdown command")
sent: list = []
hosts.ssh_cmd = lambda host, cmd: sent.append(cmd) or True
for h in ({"type": "linux", "ssh_shutdown_cmd": "sudo poweroff"}, {"type": "linux"}, {"type": "windows"}):
    hosts.find_host_by_id = lambda _id, h=h: h
    hosts.ssh_action("x", "shutdown")
check("custom, Linux default, Windows default", sent == ["sudo poweroff", "poweroff", hosts.WINDOWS_SHUTDOWN_CMD], str(sent))

print("service status")


def fake_open(r, timeout=0):
    if "hang" in r.full_url:
        time.sleep(1)
        raise OSError("timed out")
    raise urllib.error.HTTPError(r.full_url, int(r.full_url.split("/")[2]), "", {}, None)


real_open, real_map, real_tcp = urllib.request.urlopen, net.parallel_map, net.tcp_ping
urllib.request.urlopen, net.tcp_ping = fake_open, lambda *a, **k: True
net.parallel_map = lambda fn, items, timeout: real_map(fn, items, timeout=0.3)
config.get_config()["services"] = [{"name": n, "url": "http://" + n} for n in ("hang", "502", "404", "401")]
got = routes._check_services()
check("5xx and unfinished probes are offline, 4xx is online",
      got == {"hang": "offline", "502": "offline", "404": "online", "401": "online"}, str(got))
urllib.request.urlopen, net.parallel_map, net.tcp_ping = real_open, real_map, real_tcp

print("plugin sources remember what they installed")
store.SOURCES_PATH = os.path.join(tmp.name, "sources.json")
release = {"name": "p", "version": "1.1.0", "min_core_version": "1.0.0"}
store._gh_get = lambda url: ([{"tag_name": "x", "assets": [{"name": "pihub-plugin.json", "id": 1}, {"name": "p.tgz", "id": 2}]}], None)
store._gh_asset = lambda owner, repo, asset: (json.dumps(release).encode(), None)
store.add_source("https://github.com/a/one")
store._cache["sources"][0]["plugins"] = [{"name": "p", "version": "1.0.0", "installed": True}]
store._save_sources()
pl = store.scan_source("a-one", force=True)[0][0]
check("a newer release is offered, the old install is remembered",
      not pl.get("installed") and pl["installed_version"] == "1.0.0", str(pl))
release["name"] = "other"
check("an installed plugin without a release stays listed",
      {p["name"] for p in store.scan_source("a-one", force=True)[0]} == {"p", "other"})
gone: list = []
store.uninstall = lambda name: gone.append(name) or (True, "")
store.remove_source("a-one")
check("removing the source uninstalls it", gone == ["p"], str(gone))

print("users.json of the wrong shape is corrupt, not empty")
for text, want in (("[]", "error"), ('{"users": null}', "error"), ("{}", "empty")):
    with open(auth.USERS_PATH, "w") as f:
        f.write(text)
    check(text, auth.users_state() == want and auth.load_users() == {})

httpd.shutdown()
tmp.cleanup()
if FAILED:
    sys.exit("FAILED: " + ", ".join(FAILED))
print("ALL CHECKS PASSED")

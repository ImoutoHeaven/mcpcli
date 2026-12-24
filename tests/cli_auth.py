import hashlib
import json
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from cli_fixture import error_value
from platform_support import WINDOWS, readline_with_timeout


def oauth_cli_login_refresh_diagnostics_and_logout(f):
    import base64
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import socketserver
    import urllib.parse
    import urllib.request

    oauth_state = {
        "dcr_calls": 0,
        "clients": {},
        "refresh_calls": 0,
        "revoked": [],
        "codes": {},
        "tokens": {},
        "refresh_tokens": {},
        "counter": 0,
    }
    lock = threading.Lock()
    slow_call_started = threading.Event()
    slow_call_finished = threading.Event()

    class OAuthMcpServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name = "127.0.0.1"
            self.server_port = self.server_address[1]

    server_ref = {}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *_):
            pass

        def send_json(self, code, payload, headers=None):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            port = server_ref["port"]
            base_url = f"http://127.0.0.1:{port}"
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/.well-known/oauth-protected-resource/mcp":
                self.send_json(200, {
                    "resource": f"{base_url}/mcp",
                    "authorization_servers": [f"{base_url}/issuer"],
                    "scopes_supported": ["mcp:read", "mcp:admin"],
                })
                return
            if parsed.path == "/.well-known/oauth-authorization-server/issuer":
                self.send_json(200, {
                    "issuer": f"{base_url}/issuer",
                    "authorization_endpoint": f"{base_url}/oauth/authorize",
                    "token_endpoint": f"{base_url}/oauth/token",
                    "registration_endpoint": f"{base_url}/oauth/register",
                    "revocation_endpoint": f"{base_url}/oauth/revoke",
                    "code_challenge_methods_supported": ["S256"],
                })
                return
            if parsed.path == "/oauth/authorize":
                qs = dict(urllib.parse.parse_qsl(parsed.query))
                assert qs.get("code_challenge_method") == "S256"
                with lock:
                    allowed_uris = oauth_state["clients"].get(qs.get("client_id", ""))
                    if not allowed_uris or qs.get("redirect_uri") not in allowed_uris:
                        self.send_json(400, {"error": "invalid_redirect_uri"})
                        return
                    oauth_state["counter"] += 1
                    code = f"code_{oauth_state['counter']}"
                    oauth_state["codes"][code] = {
                        "client_id": qs["client_id"],
                        "redirect_uri": qs["redirect_uri"],
                        "code_challenge": qs["code_challenge"],
                        "resource": qs["resource"],
                        "scope": qs.get("scope", "mcp:read"),
                    }
                cb_params = urllib.parse.urlencode({
                    "code": code,
                    "state": qs["state"],
                    "iss": f"{base_url}/issuer",
                })
                location = f"{qs['redirect_uri']}?{cb_params}"
                self.send_response(302)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if parsed.path.rstrip("/") == "/mcp":
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self):
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            port = server_ref["port"]
            base_url = f"http://127.0.0.1:{port}"
            parsed = urllib.parse.urlsplit(self.path)
            raw_body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if parsed.path == "/oauth/register":
                body = json.loads(raw_body)
                assert body["token_endpoint_auth_method"] == "none"
                assert "authorization_code" in body["grant_types"]
                assert "refresh_token" in body["grant_types"]
                assert body["response_types"] == ["code"]
                with lock:
                    oauth_state["dcr_calls"] += 1
                    cid = f"dyn_client_{oauth_state['dcr_calls']}"
                    oauth_state["clients"][cid] = set(body["redirect_uris"])
                self.send_json(201, {"client_id": cid})
                return
            if parsed.path == "/oauth/token":
                form = dict(urllib.parse.parse_qsl(raw_body.decode("utf-8")))
                grant = form.get("grant_type")
                if grant == "authorization_code":
                    with lock:
                        rec = oauth_state["codes"].pop(form.get("code", ""), None)
                        allowed_uris = set(oauth_state["clients"].get(form.get("client_id", ""), ()))
                    if (
                        not rec
                        or rec["client_id"] != form.get("client_id")
                        or rec["resource"] != form.get("resource")
                        or form.get("redirect_uri") != rec["redirect_uri"]
                        or rec["redirect_uri"] not in allowed_uris
                    ):
                        self.send_json(400, {"error": "invalid_grant"})
                        return
                    verifier = form.get("code_verifier", "").encode("ascii")
                    expected_challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode("ascii")
                    if expected_challenge != rec["code_challenge"]:
                        self.send_json(400, {"error": "invalid_grant"})
                        return
                    with lock:
                        oauth_state["counter"] += 1
                        idx = oauth_state["counter"]
                        at = f"SECRET_AT_{idx}"
                        rt = f"SECRET_RT_{idx}"
                        scopes = rec["scope"].split()
                        oauth_state["tokens"][at] = {"scopes": set(scopes), "active": True}
                        oauth_state["refresh_tokens"][rt] = {"client_id": rec["client_id"], "resource": rec["resource"], "scopes": scopes}
                    self.send_json(200, {
                        "access_token": at, "token_type": "Bearer",
                        "refresh_token": rt, "expires_in": 3600,
                        "scope": " ".join(scopes),
                    })
                    return
                if grant == "refresh_token":
                    time.sleep(0.05)
                    with lock:
                        rt_rec = oauth_state["refresh_tokens"].pop(form.get("refresh_token", ""), None)
                        if not rt_rec or rt_rec["client_id"] != form.get("client_id") or rt_rec["resource"] != form.get("resource"):
                            self.send_json(400, {"error": "invalid_grant"})
                            return
                        oauth_state["refresh_calls"] += 1
                        oauth_state["counter"] += 1
                        idx = oauth_state["counter"]
                        at = f"SECRET_AT_{idx}"
                        rt = f"SECRET_RT_{idx}"
                        oauth_state["tokens"][at] = {"scopes": set(rt_rec["scopes"]), "active": True}
                        oauth_state["refresh_tokens"][rt] = rt_rec
                    self.send_json(200, {
                        "access_token": at, "token_type": "Bearer",
                        "refresh_token": rt, "expires_in": 3600,
                        "scope": " ".join(rt_rec["scopes"]),
                    })
                    return
                self.send_json(400, {"error": "unsupported_grant_type"})
                return
            if parsed.path == "/oauth/revoke":
                form = dict(urllib.parse.parse_qsl(raw_body.decode("utf-8")))
                with lock:
                    tok = form.get("token", "")
                    oauth_state["revoked"].append(tok)
                    if tok in oauth_state["tokens"]:
                        oauth_state["tokens"][tok]["active"] = False
                    oauth_state["refresh_tokens"].pop(tok, None)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if parsed.path.rstrip("/") == "/mcp":
                auth_hdr = self.headers.get("Authorization", "")
                prm_url = f"{base_url}/.well-known/oauth-protected-resource/mcp"
                if auth_hdr == "Bearer STATIC_INLINE_OVERRIDE":
                    token_scopes = {"mcp:read", "mcp:admin"}
                else:
                    bearer = auth_hdr[7:] if auth_hdr.startswith("Bearer ") else ""
                    with lock:
                        t_info = oauth_state["tokens"].get(bearer)
                        valid = bool(t_info and t_info["active"])
                        token_scopes = set(t_info["scopes"]) if valid else set()
                    if not valid:
                        self.send_json(401, {"error": "unauthorized"}, headers={
                            "WWW-Authenticate": f'Bearer realm="hidden-realm", resource_metadata="{prm_url}", scope="mcp:read", error="invalid_token"',
                        })
                        return
                req = json.loads(raw_body)
                req_id = req.get("id", 1)
                method = req.get("method")
                if method == "server/discover":
                    self.send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "resultType": "complete", "supportedVersions": ["2026-07-28"],
                        "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                        "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "oauth-mcp", "version": "1"}},
                    }})
                    return
                if method == "tools/list":
                    self.send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "resultType": "complete", "ttlMs": 0, "cacheScope": "private",
                        "tools": [
                            {"name": "ping", "description": "Read tool", "inputSchema": {"type": "object"}},
                            {"name": "slow_ping", "description": "Slow read tool", "inputSchema": {"type": "object"}},
                            {"name": "admin_op", "description": "Admin tool", "inputSchema": {"type": "object"}},
                        ],
                    }})
                    return
                if method == "tools/call":
                    tname = req["params"]["name"]
                    if tname == "slow_ping":
                        slow_call_started.set()
                        slow_call_finished.wait(10)
                        self.close_connection = True
                        return
                    if tname == "admin_op" and "mcp:admin" not in token_scopes:
                        self.send_json(403, {"error": "insufficient_scope"}, headers={
                            "WWW-Authenticate": f'Bearer resource_metadata="{prm_url}", scope="mcp:read mcp:admin", error="insufficient_scope", error_description="admin scope required"',
                        })
                        return
                    self.send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "content": [{"type": "text", "text": f"ok:{tname}"}],
                        "isError": False,
                    }})
                    return
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_json(404, {"error": "not_found"})

    srv = OAuthMcpServer(("127.0.0.1", 0), Handler)
    server_ref["port"] = srv.server_port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_port}"
        cred_file = f.root / "state" / "isolated-creds.json"
        f.env["MCPCLI_CREDENTIALS"] = str(cred_file)
        f.env["MCPCLI_INLINE_HDR_TOK"] = "STATIC_INLINE_OVERRIDE"
        f.settings["servers"] = {
            "oauth_srv": {"transport": "http", "url": f"{base_url}/mcp"},
            "static_srv": {
                "transport": "http", "url": f"{base_url}/mcp",
                "headers": {"Authorization": "Bearer ${MCPCLI_INLINE_HDR_TOK}"},
            },
        }
        f.save_config()

        assert f.value("call", "static_srv", "admin_op")["result"]["content"][0]["text"] == "ok:admin_op"

        daemon_before = f.value("daemon", "status")
        assert f.value("auth", "status", "oauth_srv")["authenticated"] is False

        err401 = f.fail("tools", "oauth_srv", code=4)
        assert err401["kind"] == "auth_required"
        assert "run: mcpcli auth login oauth_srv" in err401["message"]
        assert "hidden-realm" not in err401["message"]
        assert err401["data"]["status"] == 401
        assert err401["data"]["resourceMetadata"] == f"{base_url}/.well-known/oauth-protected-resource/mcp"
        assert err401["data"]["requiredScopes"] == ["mcp:read"]
        assert err401["data"]["hint"] == "run: mcpcli auth login oauth_srv"

        login_proc = f.start("--json", "auth", "login", "oauth_srv", "--no-browser", timeout=15)
        hdr_line = readline_with_timeout(login_proc.stderr, 5)
        assert "Authorize oauth_srv" in hdr_line
        auth_url = readline_with_timeout(login_proc.stderr, 5).strip()
        assert auth_url.startswith(f"{base_url}/oauth/authorize?")
        with urllib.request.urlopen(auth_url, timeout=5) as resp:
            assert resp.status == 200
        login_out, login_rem_err = login_proc.communicate(timeout=5)
        assert login_proc.returncode == 0, login_rem_err
        assert "SECRET_AT_" not in login_out and "SECRET_RT_" not in login_out
        login_json = json.loads(login_out)
        assert login_json["authenticated"] is True
        assert login_json["issuer"] == f"{base_url}/issuer"
        assert login_json["scopes"] == ["mcp:read"]
        assert oauth_state["dcr_calls"] == 1
        if not WINDOWS:
            assert (cred_file.stat().st_mode & 0o777) == 0o600

        assert f.value("tools", "oauth_srv")["pages"]
        assert f.value("call", "oauth_srv", "ping")["result"]["content"][0]["text"] == "ok:ping"
        daemon_after = f.value("daemon", "status")
        assert daemon_after["pid"] == daemon_before["pid"]
        assert daemon_after["config_digest"] == daemon_before["config_digest"]

        err403 = f.fail("call", "oauth_srv", "admin_op", code=4)
        assert err403["kind"] == "insufficient_scope"
        assert err403["data"]["status"] == 403
        assert err403["data"]["requiredScopes"] == ["mcp:read", "mcp:admin"]
        assert "run: mcpcli auth login oauth_srv" in err403["message"]

        bad_proc = f.start("--json", "auth", "login", "oauth_srv", "--client-id", "dyn_client_1",
                           "--no-browser", timeout=15, open_stdin=True)
        readline_with_timeout(bad_proc.stderr, 5)
        bad_auth_url = readline_with_timeout(bad_proc.stderr, 5).strip()
        assert bad_auth_url.startswith(f"{base_url}/oauth/authorize?")
        bad_out, bad_err = bad_proc.communicate(
            input="http://127.0.0.1:9/callback?code=fake&state=wrong_state\n", timeout=5
        )
        assert bad_proc.returncode == 4 and not bad_out
        assert "state" in error_value(subprocess.CompletedProcess([], 4, bad_out, bad_err))["message"]
        assert oauth_state["dcr_calls"] == 1

        paste_proc = f.start("auth", "login", "oauth_srv", "--scope", "mcp:read",
                             "--scope", "mcp:admin", "--no-browser", timeout=15, open_stdin=True)
        readline_with_timeout(paste_proc.stderr, 5)
        step_auth_url = readline_with_timeout(paste_proc.stderr, 5).strip()
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        try:
            opener.open(step_auth_url, timeout=5)
            raise AssertionError("expected 302 redirect")
        except urllib.error.HTTPError as redirect_resp:
            assert redirect_resp.code == 302
            callback_url = redirect_resp.headers["Location"]
        paste_out, paste_err = paste_proc.communicate(input=callback_url + "\n", timeout=5)
        assert paste_proc.returncode == 0, paste_err
        assert "SECRET_" not in paste_out and "authenticated oauth_srv" in paste_out
        assert oauth_state["dcr_calls"] == 2, f"expected fresh DCR registration for new port, got {oauth_state['dcr_calls']}"
        assert f.value("call", "oauth_srv", "admin_op")["result"]["content"][0]["text"] == "ok:admin_op"

        with lock:
            for info in oauth_state["tokens"].values():
                info["active"] = False
        barrier = threading.Barrier(4)
        def concurrent_ping(_):
            barrier.wait()
            return f.value("call", "oauth_srv", "ping")["result"]["content"][0]["text"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(concurrent_ping, range(4)))
        assert results == ["ok:ping"] * 4
        assert oauth_state["refresh_calls"] == 1, f"expected singleflight refresh, got {oauth_state['refresh_calls']}"

        sessions = [f"oauth-refresh-{index}" for index in range(4)]
        for session in sessions:
            assert f.value("tools", "oauth_srv", session=session)["pages"]
        with lock:
            for info in oauth_state["tokens"].values():
                info["active"] = False
        process_barrier = threading.Barrier(len(sessions))
        def ping_from_session(session):
            process_barrier.wait()
            return f.value("call", "oauth_srv", "ping", session=session)["result"]["content"][0]["text"]
        with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
            results = list(pool.map(ping_from_session, sessions))
        assert results == ["ok:ping"] * len(sessions)
        assert oauth_state["refresh_calls"] == 2, f"expected one refresh across daemon processes, got {oauth_state['refresh_calls']}"

        st_one = f.invoke("--json", "auth", "status", "oauth_srv")
        assert "SECRET_" not in st_one.stdout
        st_json = json.loads(st_one.stdout)
        assert st_json["authenticated"] is True and st_json["scopes"] == ["mcp:read", "mcp:admin"]
        st_all = f.value("auth", "status")
        assert len(st_all["servers"]) == 2

        slow_call = f.start("--json", "call", "oauth_srv", "slow_ping")
        assert slow_call_started.wait(5), "slow call did not reach the server"
        started = time.monotonic()
        logout_res = f.value("auth", "logout", "oauth_srv", timeout=1)
        assert time.monotonic() - started < 2.5, "best-effort daemon reset exceeded the auth deadline"
        assert logout_res["loggedOut"] is True and logout_res["authenticated"] is False
        assert oauth_state["revoked"], "expected revocation endpoint to receive tokens"
        assert f.value("auth", "status", "oauth_srv")["authenticated"] is False
        slow_out, slow_err = slow_call.communicate(timeout=5)
        assert slow_call.returncode == 4 and not slow_out, slow_err
        slow_diag = error_value(subprocess.CompletedProcess([], 4, slow_out, slow_err))
        assert slow_diag["kind"] == "cancelled" and slow_diag["outcome_unknown"] is True
        slow_call_finished.set()
        f.value("reset", "--force", "oauth_srv")
        assert f.fail("tools", "oauth_srv", code=4)["kind"] == "auth_required"
    finally:
        slow_call_finished.set()
        srv.shutdown()
        srv.server_close()


def v07_auth_login_flags_and_conflicts(f):
    import http.server
    import urllib.parse
    import urllib.request

    state = {"dcr_names": [], "callback_paths": []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_port}"
            if self.path == "/.well-known/oauth-protected-resource/mcp":
                self._json(200, {"resource": f"{base}/mcp", "authorization_servers": [f"{base}/issuer"]})
            elif self.path == "/.well-known/oauth-authorization-server/issuer":
                self._json(200, {
                    "issuer": f"{base}/issuer",
                    "authorization_endpoint": f"{base}/oauth/authorize",
                    "token_endpoint": f"{base}/oauth/token",
                    "registration_endpoint": f"{base}/oauth/register",
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                })
            elif self.path.startswith("/oauth/authorize?"):
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                redirect_uri = q["redirect_uri"][0]
                state["callback_paths"].append(urllib.parse.urlparse(redirect_uri).path)
                loc = f"{redirect_uri}?code=test-code&state={q['state'][0]}"
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if self.path == "/oauth/register":
                body = json.loads(raw)
                state["dcr_names"].append(body.get("client_name"))
                self._json(201, {"client_id": "dcr-custom-1", "redirect_uris": body.get("redirect_uris", [])})
            elif self.path == "/oauth/token":
                self._json(200, {
                    "access_token": "AT_V07_1",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "mcp:read",
                })
            else:
                self.send_response(404)
                self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_port}"
        cred_file = f.root / "state" / "v07-auth-creds.json"
        f.env["MCPCLI_CREDENTIALS"] = str(cred_file)
        f.settings["servers"] = {
            "dcr_srv": {"transport": "http", "url": f"{base_url}/mcp"},
            "cid_srv": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {"client_id": "configured-cid"},
            },
        }
        f.save_config()

        # Conflict: --client-name with configured client_id fails with exit 2 (arguments);
        # --client-id + --client-name on CLI are mutually exclusive via clap (exit 2).
        assert f.fail("auth", "login", "cid_srv", "--client-name", "bad", "--no-browser", code=2)["kind"] == "arguments"
        cli_conflict = f.invoke(
            "auth", "login", "dcr_srv", "--client-id", "x", "--client-name", "bad", "--no-browser", code=2
        )
        assert "cannot be used with" in cli_conflict.stderr

        # Find a free ephemeral port for --callback-port.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            cb_port = probe.getsockname()[1]

        proc = f.start(
            "--json", "auth", "login", "dcr_srv",
            "--callback-port", str(cb_port),
            "--callback-path", "/custom/cb",
            "--client-name", "my-custom-cli",
            "--no-browser",
            timeout=15,
        )
        readline_with_timeout(proc.stderr, 5)
        auth_url = readline_with_timeout(proc.stderr, 5).strip()
        assert f"127.0.0.1%3A{cb_port}%2Fcustom%2Fcb" in auth_url
        with urllib.request.urlopen(auth_url, timeout=5) as resp:
            assert resp.status == 200
        out, err_text = proc.communicate(timeout=5)
        assert proc.returncode == 0, err_text
        assert json.loads(out)["authenticated"] is True
        assert state["dcr_names"] == ["my-custom-cli"]
        assert state["callback_paths"] == ["/custom/cb"]
    finally:
        srv.shutdown()
        srv.server_close()


def v09_oauth_cimd_and_client_credentials(f):
    import base64
    import http.server
    import urllib.parse
    import urllib.request

    state = {
        "cimd_supported": False,
        "authorize_client_ids": [],
        "dcr_calls": 0,
        "m2m_calls": [],
        "override_m2m_calls": [],
        "active_tokens": {},
        "force_401_once": set(),
    }
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _json(self, code, payload, extra_headers=None):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_port}"
            if self.path == "/.well-known/oauth-protected-resource/mcp":
                self._json(200, {"resource": f"{base}/mcp", "authorization_servers": [f"{base}/issuer"]})
            elif self.path == "/.well-known/oauth-authorization-server/issuer":
                with lock:
                    cimd_ok = state["cimd_supported"]
                self._json(200, {
                    "issuer": f"{base}/issuer",
                    "authorization_endpoint": f"{base}/oauth/authorize",
                    "token_endpoint": f"{base}/oauth/token",
                    "registration_endpoint": f"{base}/oauth/register",
                    "response_types_supported": ["code"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
                    "client_id_metadata_document_supported": cimd_ok,
                })
            elif self.path.startswith("/oauth/authorize?"):
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                with lock:
                    state["authorize_client_ids"].append(q["client_id"][0])
                loc = f"{q['redirect_uri'][0]}?code=cimd-code&state={q['state'][0]}"
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            base = f"http://127.0.0.1:{self.server.server_port}"
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if self.path == "/oauth/register":
                with lock:
                    state["dcr_calls"] += 1
                self._json(201, {"client_id": "unexpected-dcr"})
            elif self.path == "/oauth/token":
                form = urllib.parse.parse_qs(raw)
                grant = form.get("grant_type", [""])[0]
                if grant == "authorization_code":
                    self._json(200, {
                        "access_token": "CIMD_TOK_1",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "mcp:read",
                    })
                elif grant == "client_credentials":
                    auth = self.headers.get("Authorization", "")
                    if auth.startswith("Basic "):
                        decoded = base64.b64decode(auth[6:]).decode("utf-8")
                        cid, csec = decoded.split(":", 1)
                    else:
                        cid = form.get("client_id", [""])[0]
                        csec = form.get("client_secret", [""])[0]
                    scope = form.get("scope", [""])[0]
                    with lock:
                        idx = len(state["m2m_calls"]) + 1
                        state["m2m_calls"].append({"cid": cid, "csec": csec, "scope": scope})
                        tok = f"M2M_TOK_{idx}"
                        state["active_tokens"][tok] = cid
                        if cid == "cfg-cid" and idx == 2:
                            # First token for cfg-cid will trigger 401 once to prove automatic M2M renewal.
                            state["force_401_once"].add(tok)
                    self._json(200, {
                        "access_token": tok,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": scope or "api:read",
                    })
                else:
                    self._json(400, {"error": "unsupported_grant_type"})
            elif self.path == "/oauth/override-token":
                form = urllib.parse.parse_qs(raw)
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Basic "):
                    decoded = base64.b64decode(auth[6:]).decode("utf-8")
                    cid, csec = decoded.split(":", 1)
                else:
                    cid = form.get("client_id", [""])[0]
                    csec = form.get("client_secret", [""])[0]
                scope = form.get("scope", [""])[0]
                with lock:
                    idx = len(state["override_m2m_calls"]) + 1
                    state["override_m2m_calls"].append({"cid": cid, "csec": csec, "scope": scope})
                    tok = f"OVR_TOK_{idx}"
                    state["active_tokens"][tok] = cid
                self._json(200, {
                    "access_token": tok,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": scope or "api:read",
                })
            elif self.path == "/mcp":
                auth = self.headers.get("Authorization", "")
                tok = auth[7:] if auth.startswith("Bearer ") else ""
                with lock:
                    if tok in state["force_401_once"]:
                        state["force_401_once"].remove(tok)
                        state["active_tokens"].pop(tok, None)
                        tok = ""
                    valid = tok in state["active_tokens"]
                if not valid:
                    self._json(401, {"error": "unauthorized"}, extra_headers={
                        "WWW-Authenticate": f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"'
                    })
                    return
                req = json.loads(raw)
                if "id" not in req:
                    self.send_response(202)
                    self.end_headers()
                    return
                method = req.get("method")
                req_id = req["id"]
                if method == "server/discover":
                    self._json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "legacy"}})
                elif method == "initialize":
                    self._json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "m2m-mcp", "version": "1"},
                    }})
                elif method == "tools/list":
                    self._json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "tools": [{"name": "whoami", "description": "Return active token", "inputSchema": {"type": "object"}}]
                    }})
                elif method == "tools/call":
                    self._json(200, {"jsonrpc": "2.0", "id": req_id, "result": {
                        "content": [{"type": "text", "text": tok}],
                        "isError": False,
                    }})
                else:
                    self._json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown"}})
            else:
                self.send_response(404)
                self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base_url = f"http://127.0.0.1:{srv.server_port}"
        cred_file = f.root / "state" / "v09-auth-creds.json"
        f.env["MCPCLI_CREDENTIALS"] = str(cred_file)
        cimd_url = "https://client.example/meta.json"
        f.settings["servers"] = {
            "cimd_srv": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {"client_metadata_url": cimd_url, "account": "cimd"},
            },
            "m2m_stdin": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {"account": "stdin"},
            },
            "m2m_cfg": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {
                    "grant_type": "client_credentials",
                    "client_id": "cfg-cid",
                    "client_secret": "cfg-secret-do-not-persist",
                    "token_endpoint": f"{base_url}/oauth/token",
                    "scopes": ["api:read"],
                    "account": "cfg",
                },
            },
            "mixed_auth_srv": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {
                    "callback_port": 49152,
                    "callback_path": "/oauth/cb",
                    "client_metadata_url": cimd_url,
                    "account": "mixed",
                },
            },
            "override_policy_srv": {
                "transport": "http",
                "url": f"{base_url}/mcp",
                "oauth": {
                    "grant_type": "authorization_code",
                    "auth_server_metadata_url": f"{base_url}/.well-known/oauth-authorization-server/issuer",
                    "client_id": "shared-override-cid",
                    "client_secret": "cfg-static-secret-must-not-leak",
                    "scopes": ["api:read"],
                    "account": "ovr",
                },
            },
        }
        f.save_config()

        # CIMD --client-metadata-url rejects encoded separators, double-encoded '..', triple slash, and trailing dot.
        for bad_cimd in [
            "https://client.example/a%2fb.json",
            "https://client.example/a/%252e%252e/b.json",
            "https:///client.example/meta.json",
            "https://client.example./meta.json",
        ]:
            assert f.fail(
                "auth", "login", "m2m_stdin", "--client-metadata-url", bad_cimd, "--no-browser", code=2
            )["kind"] == "arguments"
        assert state["dcr_calls"] == 0

        # --client-name conflicts with configured oauth.client_metadata_url -> exit 2 (arguments).
        assert f.fail("auth", "login", "cimd_srv", "--client-name", "bad", "--no-browser", code=2)["kind"] == "arguments"

        # CIMD unsupported by AS -> fail-closed exit 4 (mcp_protocol).
        assert f.fail("auth", "login", "cimd_srv", "--no-browser", code=4)["kind"] == "mcp_protocol"
        assert state["dcr_calls"] == 0

        # CIMD supported by AS -> succeeds using CIMD URL as client_id without DCR.
        with lock:
            state["cimd_supported"] = True
        proc = f.start("--json", "auth", "login", "cimd_srv", "--no-browser", timeout=15)
        readline_with_timeout(proc.stderr, 5)
        auth_url = readline_with_timeout(proc.stderr, 5).strip()
        with urllib.request.urlopen(auth_url, timeout=5) as resp:
            assert resp.status == 200
        out, err_text = proc.communicate(timeout=5)
        assert proc.returncode == 0, err_text
        assert json.loads(out)["authenticated"] is True
        assert state["authorize_client_ids"] == [cimd_url]
        assert state["dcr_calls"] == 0

        # M2M client_credentials via --client-secret-stdin + direct --token-endpoint.
        stdin_login = f.value(
            "auth", "login", "m2m_stdin",
            "--grant", "client-credentials",
            "--client-id", "stdin-cid",
            "--client-secret-stdin",
            "--token-endpoint", f"{base_url}/oauth/token",
            "--scope", "api:write",
            input_text="stdin-secret-never-saved\n",
        )
        assert stdin_login["authenticated"] is True
        status_stdin = f.value("auth", "status", "m2m_stdin")
        assert status_stdin["grantType"] == "client_credentials"

        # M2M client_credentials via config secret; verify 401 triggers automatic renewal on tool call.
        cfg_login = f.value("auth", "login", "m2m_cfg")
        assert cfg_login["authenticated"] is True
        status_cfg = f.value("auth", "status", "m2m_cfg")
        assert status_cfg["grantType"] == "client_credentials"

        # Verify credentials.json never persists any client_secret.
        raw_creds = cred_file.read_text(encoding="utf-8")
        assert "stdin-secret-never-saved" not in raw_creds
        assert "cfg-secret-do-not-persist" not in raw_creds

        # Calling protected MCP tool triggers 401 on M2M_TOK_2 -> auto-renews to M2M_TOK_3 -> succeeds!
        call_out = f.value("call", "m2m_cfg", "whoami")
        assert call_out["result"]["content"][0]["text"] == "M2M_TOK_3"
        assert len(state["m2m_calls"]) == 3
        assert state["m2m_calls"][2]["cid"] == "cfg-cid"
        assert state["m2m_calls"][2]["csec"] == "cfg-secret-do-not-persist"

        # CLI --grant client-credentials overrides heterogeneous authorization_code fields in mcpcli.json,
        # while still rejecting explicit CLI --callback-port conflicts.
        assert f.fail(
            "auth", "login", "mixed_auth_srv",
            "--grant", "client-credentials",
            "--callback-port", "49152",
            "--client-id", "mixed-cid",
            "--client-secret-stdin",
            input_text="mixed-secret\n",
            code=2,
        )["kind"] == "arguments"
        mixed_login = f.value(
            "auth", "login", "mixed_auth_srv",
            "--grant", "client-credentials",
            "--client-id", "mixed-cid",
            "--client-secret-stdin",
            "--token-endpoint", f"{base_url}/oauth/token",
            input_text="mixed-secret\n",
        )
        assert mixed_login["authenticated"] is True
        mixed_call = f.value("call", "mixed_auth_srv", "whoami")
        assert mixed_call["result"]["content"][0]["text"] == "M2M_TOK_4"

        # Spec c.1: explicit grant_type="authorization_code" + path-bearing auth_server_metadata_url + client_secret
        # overridden via CLI --grant client-credentials --token-endpoint --client-secret-stdin:
        # 1) active session works in auth status & prepare_token (call);
        # 2) on 401/expiry, static client_secret is NEVER sent to override token_endpoint;
        # 3) editing mcpcli.json grant_type or scopes immediately invalidates even an unexpired session.
        ovr_login = f.value(
            "auth", "login", "override_policy_srv",
            "--grant", "client-credentials",
            "--token-endpoint", f"{base_url}/oauth/override-token",
            "--client-secret-stdin",
            input_text="stdin-override-secret\n",
        )
        assert ovr_login["authenticated"] is True
        ovr_status = f.value("auth", "status", "override_policy_srv")
        assert ovr_status["authenticated"] is True
        assert ovr_status["grantType"] == "client_credentials"
        ovr_call = f.value("--oneshot", "call", "override_policy_srv", "whoami")
        assert ovr_call["result"]["content"][0]["text"] == "OVR_TOK_1"
        assert len(state["override_m2m_calls"]) == 1
        assert state["override_m2m_calls"][0]["csec"] == "stdin-override-secret"

        # Expire OVR_TOK_1 on disk -> status flips false, call fails with auth_required without sending static secret.
        creds_doc = json.loads(cred_file.read_text(encoding="utf-8"))
        ovr_key = f"{base_url}/mcp#account=ovr"
        creds_doc["resources"][ovr_key]["expires_at"] = 0
        cred_file.write_text(json.dumps(creds_doc), encoding="utf-8")
        assert f.value("auth", "status", "override_policy_srv")["authenticated"] is False
        assert f.fail("--oneshot", "call", "override_policy_srv", "whoami", code=4)["kind"] == "auth_required"
        assert len(state["override_m2m_calls"]) == 1

        # Re-login with unexpired OVR_TOK_2, then edit scopes / grant_type in mcpcli.json -> immediate rejection.
        f.value(
            "auth", "login", "override_policy_srv",
            "--grant", "client-credentials",
            "--token-endpoint", f"{base_url}/oauth/override-token",
            "--client-secret-stdin",
            input_text="stdin-override-secret\n",
        )
        assert f.value("auth", "status", "override_policy_srv")["authenticated"] is True
        f.settings["servers"]["override_policy_srv"]["oauth"]["scopes"] = ["api:read", "api:admin"]
        f.save_config()
        assert f.value("auth", "status", "override_policy_srv")["authenticated"] is False
        assert f.fail("--oneshot", "call", "override_policy_srv", "whoami", code=4)["kind"] == "auth_required"
        assert len(state["override_m2m_calls"]) == 2
    finally:
        srv.shutdown()
        srv.server_close()

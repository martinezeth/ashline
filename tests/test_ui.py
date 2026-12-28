"""Local UI server: request checks, zero raw secrets, and the same effects as the CLI."""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
import respx
from typer.testing import CliRunner

from ashline import t3
from ashline.cli import app
from ashline.ui import Session, UIServer, create_server
from tests import fakes

GH = fakes.github(1)
STRIPE = fakes.stripe()
GH_NEW = fakes.github(2)
MODEL_KEY = "model-key-" + fakes.text(21)
UNDETECTED = "plain-words-nobody-flags"
SECRETS = (GH, STRIPE, GH_NEW, MODEL_KEY, UNDETECTED)
GITHUB_API = "https://api.github.com/user"
STRIPE_API = "https://api.stripe.com/v1/balance"
STRIPE_DEAD = httpx.Response(401, json={"error": {"code": "api_key_expired"}})


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)


def _encodings(secret: str) -> set[str]:
    raw = secret.encode()
    return {
        secret, secret[::-1], quote(secret, safe=""), raw.hex(), raw.hex().upper(),
        base64.b64encode(raw).decode().rstrip("="),
        base64.urlsafe_b64encode(raw).decode().rstrip("="),
        "".join(f"\\u{ord(c):04x}" for c in secret),
    }


def agreed(server: UIServer, *providers: str) -> dict[str, Any]:
    """What the page sends once the user has ticked the keys of these providers, or all keys."""
    keys = server.session.state()["check_plan"]["keys"]
    return {"agreed_keys": [k["id"] for k in keys if not providers or k["provider"] in providers]}


def assert_no_secrets(text: str) -> None:
    for secret in SECRETS:
        for form in _encodings(secret):
            assert form not in text


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    for var in ("ASHLINE_PROVIDER", "ASHLINE_BASE_URL", "ASHLINE_MODEL",
                "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "XAI_API_KEY",
                "ASHLINE_API_KEY", "T3CODE_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", MODEL_KEY)
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "T")
    _git(path, "remote", "add", "origin", "https://user:hunter2@github.com/acme/demo.git")
    (path / "app.py").write_text(f'import httpx\n\nTOKEN = "{GH}"\nx = 1\n')
    (path / "pay.py").write_text(f'STRIPE_KEY = "{STRIPE}"\n')
    (path / ".env.example").write_text(f"DB_PASSWORD={UNDETECTED}\nGITHUB_TOKEN={GH}\n")
    _git(path, "add", "-A")
    _git(path, "commit", "-m", "x")
    return path


@pytest.fixture
def server(repo: Path) -> Iterator[UIServer]:
    # A free port, found the way the CLI falls back to one.
    running = UIServer(Session(str(repo)), 0)
    thread = threading.Thread(target=running.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    yield running
    running.shutdown()
    running.server_close()


class Reply:
    def __init__(self, response: http.client.HTTPResponse) -> None:
        self.status = response.status
        self.headers = response.headers
        self.text = response.read().decode()

    @property
    def json(self) -> dict[str, Any]:
        return json.loads(self.text)


def request(
    server: UIServer, method: str, path: str, body: Any = None, token: bool = True,
    **headers: str,
) -> Reply:
    """A raw request, so that Host and Origin are exactly what the test says."""
    sent = {"Host": f"127.0.0.1:{server.server_port}"}
    if token:
        sent["X-Ashline-Token"] = server.session.token
    if method == "POST":
        sent["Content-Type"] = "application/json"
    sent.update({k.replace("_", "-"): v for k, v in headers.items()})
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    payload = json.dumps(body or {}) if method == "POST" else None
    connection.request(method, path, body=payload, headers=sent)
    reply = Reply(connection.getresponse())
    connection.close()
    assert_no_secrets(reply.text + str(reply.headers))
    return reply


POSTS = ["/api/scan", "/api/sweep/preview", "/api/sweep/apply",
         "/api/sweep/cancel", "/api/check", "/api/t3/send"]


class TestBinding:
    def test_only_loopback(self, server: UIServer) -> None:
        assert server.socket.getsockname()[0] == "127.0.0.1"
        assert server.url.startswith("http://127.0.0.1:")

    def test_busy_port(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            session = Session(str(repo))
            with pytest.raises(OSError):
                create_server(session, port)
            monkeypatch.setattr("ashline.ui.DEFAULT_PORT", port)
            fallback = create_server(session)
            assert fallback.server_port != port
            assert fallback.socket.getsockname()[0] == "127.0.0.1"
            fallback.server_close()
            result = CliRunner().invoke(app, ["ui", str(repo), "--no-open", "--port", str(port)])
            assert result.exit_code == 2 and f"127.0.0.1:{port}" in result.output

    def test_command_opens_the_browser_unless_told_not_to(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        opened: list[str] = []
        monkeypatch.setattr("webbrowser.open", opened.append)
        monkeypatch.setattr(UIServer, "serve_forever", lambda self: None)
        monkeypatch.setattr("ashline.ui.DEFAULT_PORT", 0)
        assert CliRunner().invoke(app, ["ui", str(repo), "--no-open"]).exit_code == 0
        assert opened == []
        assert CliRunner().invoke(app, ["ui", str(repo)]).exit_code == 0
        for _ in range(100):
            if not opened:
                time.sleep(0.01)
        assert len(opened) == 1 and opened[0].startswith("http://127.0.0.1:")

    def test_invalid_path(self, tmp_path: Path) -> None:
        result = CliRunner().invoke(app, ["ui", str(tmp_path / "nope"), "--no-open"])
        assert result.exit_code == 2


class TestRequestChecks:
    @pytest.mark.parametrize("path", ["/", "/static/app.js", "/api/state", "/nope"])
    @pytest.mark.parametrize("host", ["evil.test", "evil.test:{port}", "127.0.0.1", "localhost:1",
                                      "127.0.0.1:{port}.evil.test", ""])
    def test_bad_host(self, server: UIServer, path: str, host: str) -> None:
        reply = request(server, "GET", path, Host=host.format(port=server.server_port))
        assert reply.status == 403

    def test_bad_host_on_post(self, server: UIServer) -> None:
        for path in POSTS:
            assert request(server, "POST", path, Host="evil.test").status == 403

    def test_localhost_is_accepted(self, server: UIServer) -> None:
        host = f"localhost:{server.server_port}"
        assert request(server, "GET", "/api/state", Host=host).status == 200

    @pytest.mark.parametrize("path", POSTS)
    @pytest.mark.parametrize("origin", ["http://evil.test", "null", "https://127.0.0.1:{port}",
                                        "http://127.0.0.1:1", "http://localhost"])
    def test_cross_origin_post(self, server: UIServer, path: str, origin: str) -> None:
        origin = origin.format(port=server.server_port)
        assert request(server, "POST", path, Origin=origin).status == 403

    @pytest.mark.parametrize("path", POSTS)
    def test_post_needs_the_token(self, server: UIServer, path: str) -> None:
        origin = f"http://127.0.0.1:{server.server_port}"
        assert request(server, "POST", path, token=False, Origin=origin).status == 403
        assert request(server, "POST", path, X_Ashline_Token="wrong").status == 403

    def test_same_origin_post(self, server: UIServer) -> None:
        for host in ("127.0.0.1", "localhost"):
            origin = f"http://{host}:{server.server_port}"
            assert request(server, "POST", "/api/scan", Origin=origin).status == 200
        assert request(server, "POST", "/api/scan").status == 200

    def test_reads_that_run_commands_need_the_token(self, server: UIServer) -> None:
        for path in ("/api/t3/environments", "/api/t3/threads?ssh_host=evil.test&kind=custom"):
            assert request(server, "GET", path, token=False).status == 403
        assert request(server, "GET", "/api/state", Sec_Fetch_Site="cross-site").status == 403

    def test_other_bad_requests(self, server: UIServer) -> None:
        assert request(server, "PUT", "/api/scan").status == 405
        assert request(server, "POST", "/api/nope").status == 404
        assert request(server, "GET", "/static/../ui.py").status == 404
        assert request(server, "POST", "/api/scan", Content_Type="text/plain").status == 415
        assert request(server, "POST", "/api/scan", {"x": "y" * 70_000}).status == 413
        assert request(server, "POST", "/api/check", {"vault": "bogus"}).status == 400

    def test_security_headers(self, server: UIServer) -> None:
        for path in ("/", "/api/state", "/static/app.js", "/nope"):
            headers = request(server, "GET", path).headers
            csp = headers["Content-Security-Policy"]
            assert "default-src 'none'" in csp and "unsafe-inline" not in csp
            assert "http" not in csp
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert headers["Referrer-Policy"] == "no-referrer"
            assert headers["Cache-Control"] == "no-store"
            assert headers["X-Frame-Options"] == "DENY"


class TestPage:
    def test_page(self, server: UIServer) -> None:
        page = request(server, "GET", "/").text
        assert f'<meta name="ashline-token" content="{server.session.token}">' in page
        assert "http" not in page
        script = request(server, "GET", "/static/app.js").text
        assert "PR Gate" in script and "imulat" not in page + script
        assert request(server, "GET", "/static/app.css").status == 200

    @pytest.mark.parametrize(
        ("name", "kind", "start"),
        [("logo.svg", "image/svg+xml", b"<svg "), ("icon.png", "image/png", b"\x89PNG")],
    )
    def test_logo_is_a_file(self, server: UIServer, name: str, kind: str, start: bytes) -> None:
        assert f"/static/{name}" in request(server, "GET", "/").text
        url = f"http://127.0.0.1:{server.server_address[1]}/static/{name}"
        reply = httpx.get(url)
        assert reply.status_code == 200 and reply.headers["content-type"] == kind
        assert reply.content.startswith(start)

    def test_t3_is_offered_only_as_an_option(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert script.count("D.t3_installed ? t3Btn(") == script.count("t3Btn(") == 2
        assert '${promptBtn("promptOpen", f)}' in script

    def test_each_session_has_its_own_token(self, repo: Path) -> None:
        assert Session(str(repo)).token != Session(str(repo)).token


class TestFlow:
    def test_every_endpoint_through_a_whole_sweep(self, server: UIServer, repo: Path) -> None:
        """request() scans each reply for every planted value and its encodings."""
        state = request(server, "GET", "/api/state").json
        assert state["repo"] == "acme/demo" and state["gate"] == "none"
        assert {f["provider"] for f in state["findings"]} == {"github", "stripe"}
        assert all(f["fingerprint"].startswith("hmac-sha256:") for f in state["findings"])

        before = {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}
        preview = request(server, "POST", "/api/sweep/preview").json["preview"]
        assert {f["file"] for f in preview["files"]} == {"app.py", "pay.py", ".env.example"}
        rows = [r[3] for f in preview["files"] for r in f["rows"]]
        assert any('os.environ["STRIPE_API_KEY"]' in text for text in rows)
        assert {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()} == before
        assert not (repo / ".ashline").exists()

        state = request(server, "POST", "/api/sweep/apply", {"plan_id": preview["plan_id"]}).json
        assert GH not in (repo / "app.py").read_text()
        assert "STRIPE_API_KEY" in (repo / "pay.py").read_text()
        assert GH in (repo / ".env").read_text() and ".env" in (repo / ".gitignore").read_text()
        assert state["gate"] == "blocked" and state["summary"]["in_working_tree"] == 0

        env = (repo / ".env").read_text().replace(GH, GH_NEW)
        (repo / ".env").write_text(env)

        def github(sent: httpx.Request) -> httpx.Response:
            new = GH_NEW in sent.headers["authorization"]
            return httpx.Response(200 if new else 401)

        with respx.mock:
            respx.get(GITHUB_API).mock(side_effect=github)
            respx.get(STRIPE_API).mock(return_value=httpx.Response(403))
            state = request(server, "POST", "/api/check", agreed(server)).json
        by_provider = {f["provider"]: f for f in state["findings"]}
        assert by_provider["github"]["old_key_status"] == "revoked"
        assert by_provider["github"]["new_key_status"] == "live"
        assert by_provider["stripe"]["old_key_status"] == "unknown"
        assert by_provider["stripe"]["old_http_code"] == 403
        assert {(e["key"], e["http_code"]) for e in state["check_log"]} == {
            ("old", 401), ("new", 200), ("old", 403),
        }
        assert state["receipt_written"] and state["gate"] == "blocked"

        receipt = request(server, "GET", "/api/receipt").json
        assert receipt["signature"] == "valid" and receipt["gate"] == "blocked"
        assert "403 can mean" in receipt["comment"]
        on_disk = json.loads((repo / ".ashline" / "receipt.json").read_text())
        assert receipt["receipt"] == on_disk

        with respx.mock:
            respx.get(GITHUB_API).mock(side_effect=github)
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", agreed(server)).json["gate"] == "pass"
        assert request(server, "POST", "/api/scan").json["summary"]["in_working_tree"] == 0

    def test_apply_refuses_a_changed_file(self, server: UIServer, repo: Path) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        (repo / "app.py").write_text("changed = 1\n")
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 409
        assert (repo / "app.py").read_text() == "changed = 1\n" and not (repo / ".env").exists()
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": "x"}).status == 409

    def test_check_before_a_sweep_writes_no_receipt(self, server: UIServer, repo: Path) -> None:
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
            respx.get(STRIPE_API).mock(return_value=httpx.Response(200))
            state = request(server, "POST", "/api/check", agreed(server)).json
        assert state["receipt_written"] is False and not (repo / ".ashline").exists()
        assert state["summary"]["live"] == 3

    def test_diff_with_an_encoded_secret_is_withheld(self, repo: Path) -> None:
        encoded = base64.b64encode(GH.encode()).decode()
        (repo / "app.py").write_text(f'TOKEN = "{GH}"\nB = "{encoded}"\n')
        view = Session(str(repo)).preview({})["preview"]
        diff = next(f for f in view["files"] if f["file"] == "app.py")
        assert diff["withheld"] is True and diff["rows"] == []

    def test_a_reply_holding_a_secret_is_withheld(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server.session, "state", lambda: {"oops": GH})
        reply = request(server, "GET", "/api/state")
        assert reply.status == 500 and "Leak Guard" in reply.text

    def test_forged_receipt_is_not_trusted(self, server: UIServer, repo: Path) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        path = repo / ".ashline" / "receipt.json"
        path.write_text(path.read_text().replace('"unknown"', '"revoked"'))
        receipt = request(server, "GET", "/api/receipt").json
        assert receipt["signature"] == "invalid" and receipt["gate"] == "blocked"


class TestEncodedCopy:
    def test_state(self, repo: Path) -> None:
        encoded = base64.b64encode(f"user:{GH}".encode()).decode()
        (repo / "note.yaml").write_text(f"note: {encoded}\n")
        (repo / "app.py").write_text(f'TOKEN = "{GH}"\nB = "{encoded}"\n')
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")
        session = Session(str(repo))

        def encoded_files() -> set[str]:
            return {f["file_path"] for f in session.state()["findings"] if f["encoded_in_file"]}

        assert encoded_files() == {"note.yaml"}
        session.apply({"plan_id": session.preview({})["preview"]["plan_id"]})
        assert encoded_files() == {"note.yaml", "app.py"}
        assert session.state()["summary"]["in_working_tree"] == 0


class TestEnvVarNames:
    def test_stored_name_survives_a_rescan_and_a_restart(
        self, server: UIServer, repo: Path
    ) -> None:
        (repo / ".env").write_text("GITHUB_TOKEN=unrelated-value\n")
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 200
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")

        def names(state: dict[str, Any]) -> set[str]:
            return {f["env_var"] for f in state["findings"] if f["provider"] == "github"}

        assert names(request(server, "POST", "/api/scan").json) == {"GITHUB_TOKEN_2"}
        assert names(Session(str(repo)).state()) == {"GITHUB_TOKEN_2"}

    def test_value_that_was_never_stored_has_no_name(self, repo: Path) -> None:
        for name in ("app.py", "pay.py", ".env.example"):
            (repo / name).unlink()
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")
        session = Session(str(repo))
        assert {f["env_var"] for f in session.state()["findings"]} == {None}
        assert "environment variable" not in session.t3_prompt({})["prompt"].split("What to do")[0]


def _files(repo: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}


class TestTrackedVaultFile:
    """The same refusal as the CLI, before a preview is made and again before it is applied."""

    def _track(self, repo: Path) -> None:
        (repo / ".env").write_text("PORT=8080\n")
        _git(repo, "add", "-f", ".env")
        _git(repo, "commit", "-m", "env")

    def test_preview_is_refused(self, server: UIServer, repo: Path) -> None:
        self._track(repo)
        before = _files(repo)
        with respx.mock(assert_all_called=False) as router:
            anything = router.route().mock(return_value=httpx.Response(500))
            reply = request(server, "POST", "/api/sweep/preview")
            assert reply.status == 409
            assert "git rm --cached .env" in reply.json["error"]
        assert not anything.called
        assert _files(repo) == before and not (repo / ".ashline").exists()
        assert request(server, "GET", "/api/state").json["preview"] is None

        _git(repo, "rm", "--cached", ".env")
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 200
        assert GH in (repo / ".env").read_text() and GH not in (repo / "app.py").read_text()

    def test_apply_is_refused_if_tracked_since_the_preview(
        self, server: UIServer, repo: Path
    ) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        self._track(repo)
        before = _files(repo)
        reply = request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        assert reply.status == 409
        assert reply.json["error"].startswith("No code was changed. .env is tracked by git")
        assert _files(repo) == before and not (repo / ".ashline").exists()
        # The plan is kept, so it can be applied once the file is untracked.
        _git(repo, "rm", "--cached", ".env")
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 200

    def test_linked_receipt_folder_is_refused(
        self, server: UIServer, repo: Path, tmp_path: Path
    ) -> None:
        (repo / ".ashline").symlink_to(tmp_path)
        reply = request(server, "POST", "/api/sweep/preview")
        assert reply.status == 409 and ".ashline" in reply.json["error"]

    def test_symlink_is_refused(self, server: UIServer, repo: Path) -> None:
        (repo / ".env").symlink_to(".env.example")
        reply = request(server, "POST", "/api/sweep/preview")
        assert reply.status == 409 and "symbolic link" in reply.json["error"]

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
    def test_unreadable_vault_is_a_vault_error(self, server: UIServer, repo: Path) -> None:
        (repo / ".env").write_text("A=1\n")
        (repo / ".env").chmod(0)
        reply = request(server, "POST", "/api/sweep/preview")
        assert reply.status == 502 and reply.json["error"] == "Vault error: PermissionError"

    def test_other_vaults_are_unaffected(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._track(repo)
        monkeypatch.setattr(
            "ashline.vaults.onepassword._run_op",
            lambda args, stdin=None: subprocess.CompletedProcess(args, 1, b"", b""),
        )
        reply = request(server, "POST", "/api/sweep/preview", {"vault": "1password"})
        assert reply.status == 200 and reply.json["preview"]["vault"] == "1password"

    def test_state_and_check(self, server: UIServer, repo: Path) -> None:
        assert request(server, "GET", "/api/state").json["vault_file_tracked"] is False
        self._track(repo)
        assert request(server, "GET", "/api/state").json["vault_file_tracked"] is True
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", agreed(server)).status == 200
        assert (repo / ".env").read_text() == "PORT=8080\n"

    def test_page_wording(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert script.count("D.vault_file_tracked ?") == 2
        assert "return D.vault_file_tracked\n" in script
        assert "Kept in .env (Local Vault)" in script
        assert "Ashline does not rewrite .env because it is the local vault." in script


class TestStandalone:
    def test_cli_never_loads_the_t3_module(self) -> None:
        code = (
            "import sys, ashline.cli, ashline.engine; "
            "sys.exit(any(m in sys.modules for m in ('ashline.t3', 'ashline.ui')))"
        )
        assert subprocess.run([sys.executable, "-c", code]).returncode == 0

    def test_whole_ui_workflow_without_t3(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*args: Any, **kwargs: Any) -> str:
            raise AssertionError("ran a t3 or ssh command")

        monkeypatch.setattr(t3, "installed", lambda: False)
        monkeypatch.setattr(t3, "_run", refuse)
        assert request(server, "POST", "/api/scan").json["t3_installed"] is False
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        applied = request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        assert applied.status == 200 and GH not in (repo / "app.py").read_text()
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", agreed(server)).json["gate"] == "pass"
        assert request(server, "GET", "/api/receipt").json["signature"] == "valid"
        # Copy prompt and the draft link need no t3 either.
        shown = request(server, "GET", "/api/t3/prompt?handle=SEC-001").json
        assert "SEC-001" in shown["prompt"]
        assert shown["deep_link"].startswith("t3code://new?")
        found = request(server, "GET", "/api/t3/environments").json
        assert found["t3_installed"] is False and len(found["environments"]) == 1

    def test_installed_t3_is_reported(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(t3, "installed", lambda: True)
        assert request(server, "GET", "/api/state").json["t3_installed"] is True


class TestT3Endpoints:
    @pytest.fixture
    def commands(self, server: UIServer, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
        calls: list[list[str]] = []

        def run(command: list[str], guard: Any, stdin: str = "", timeout: int = 0) -> str:
            assert_no_secrets(" ".join(command) + stdin)
            calls.append([*command, stdin])
            if "list" in command:
                return '[{"threadId": "t1", "title": "One", "status": "idle"}]'
            return '{"threadId": "t1", "delivery": "started"}'

        monkeypatch.setattr(t3, "_run", run)
        monkeypatch.setattr(t3, "installed", lambda: True)
        return calls

    def test_all(self, server: UIServer, repo: Path, commands: list[list[str]]) -> None:
        environments = request(server, "GET", "/api/t3/environments").json
        assert environments["project"] == str(repo)
        threads = request(server, "GET", "/api/t3/threads").json["threads"]
        assert threads[0]["thread_id"] == "t1"
        shown = request(server, "GET", "/api/t3/prompt?handle=SEC-001").json
        assert "SEC-001" in shown["prompt"] and "SEC-002" not in shown["prompt"]
        assert shown["deep_link"].endswith("&repo=acme/demo")
        body = {"kind": "local", "handles": ["SEC-001"], "prompt": "ignored"}
        assert request(server, "POST", "/api/t3/send", body).json["sent"] is True
        assert commands[-1][:4] == ["t3", "thread", "start", str(repo)]
        assert commands[-1][-1] == shown["prompt"]
        body = {"kind": "custom", "ssh_host": "box", "project": "/srv/p", "thread_id": "t1"}
        assert request(server, "POST", "/api/t3/send", body).json["sent"] is True
        assert commands[-1][0] == "ssh"

    def test_bad_input(self, server: UIServer, commands: list[list[str]]) -> None:
        for body in ({"kind": "custom", "ssh_host": "-oProxyCommand=id"}, {"thread_id": "--x"},
                     {"handles": ["SEC-999"]}, {"handles": "SEC-001"}, {"project": 5}):
            assert request(server, "POST", "/api/t3/send", body).status in (400, 404)
        assert not commands

    def test_t3_missing(self, server: UIServer, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("ashline.t3.shutil.which", lambda name: None)
        reply = request(server, "POST", "/api/t3/send").json
        assert reply["sent"] is False and reply["prompt"]
        assert reply["deep_link"].startswith("t3code://new?")


class TestNoModel:
    """The web UI never talks to a model. Only the CLI can."""

    def test_page_and_state_offer_none(self, server: UIServer) -> None:
        shown = "".join(request(server, "GET", p).text for p in ("/", "/static/app.js"))
        for gone in ("Rewriter", "rewriter", "customProvider", "Model Request", "No Model"):
            assert gone not in shown
        state = request(server, "GET", "/api/state").json
        assert "providers" not in state and "model_catalog" not in state
        assert request(server, "POST", "/api/guard").status == 404

    def test_a_named_model_is_ignored(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ASHLINE_PROVIDER", "anthropic")
        monkeypatch.setenv("ASHLINE_BASE_URL", "http://llm.test/v1")
        body = {"provider": "openai", "model": "test-model"}
        with respx.mock(assert_all_called=False) as router:
            anything = router.route().mock(return_value=httpx.Response(500))
            preview = request(server, "POST", "/api/sweep/preview", body).json["preview"]
        assert not anything.called and "request" not in preview
        rows = [row[3] for f in preview["files"] for row in f["rows"]]
        assert any('os.environ["GITHUB_TOKEN"]' in text for text in rows)


class TestAutomaticPreview:
    def test_page_asks_for_it_only_with_the_local_vault(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        guard = 'if (S.busy || D.preview || !fixable() || S.vault !== "local") return;'
        assert guard in script
        assert '$("#cancel").hidden = !pending || D.preview.auto;' in script

    def test_state_says_who_asked_even_after_a_reload(self, server: UIServer) -> None:
        for body, auto in (({"auto": True}, True), ({}, False), ({"auto": "yes"}, False)):
            request(server, "POST", "/api/sweep/preview", body)
            assert request(server, "GET", "/api/state").json["preview"]["auto"] is auto

    def test_it_writes_nothing(self, server: UIServer, repo: Path) -> None:
        before = _files(repo)
        request(server, "POST", "/api/sweep/preview", {"auto": True})
        assert _files(repo) == before and not (repo / ".ashline").exists()

    def test_new_preview_after_a_file_changed(self, server: UIServer, repo: Path) -> None:
        plan = request(server, "POST", "/api/sweep/preview", {"auto": True}).json["preview"]
        (repo / "app.py").write_text(f'moved = 1\nTOKEN = "{GH}"\n')
        refused = request(server, "POST", "/api/sweep/apply", {"plan_id": plan["plan_id"]})
        assert refused.status == 409 and "new preview" in refused.json["error"]
        assert request(server, "GET", "/api/state").json["preview"] is None
        plan = request(server, "POST", "/api/sweep/preview", {"auto": True}).json["preview"]
        body = {"plan_id": plan["plan_id"]}
        assert request(server, "POST", "/api/sweep/apply", body).status == 200
        assert "moved = 1" in (repo / "app.py").read_text()


class TestPromptFollowsTheState:
    def _prompt(self, server: UIServer, query: str = "") -> str:
        text: str = request(server, "GET", f"/api/t3/prompt?{query}").json["prompt"]
        assert "ashline verify" in text
        return text

    def test_before_and_after_the_fix(self, server: UIServer) -> None:
        before = self._prompt(server)
        assert "Nothing has been fixed yet." in before
        assert "until step 3 succeeds" in before.split("1. ")[1].split("2. ")[0]
        assert "ashline sweep --dry-run --no-llm --vault local --json" in before
        assert "3. Only when I agree, apply it:\n   ashline sweep --no-verify" in before
        assert "list more files" not in before
        assert "list more files" in self._prompt(server, "handle=SEC-001")
        assert "--vault aws" in self._prompt(server, "vault=aws")

        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        after = self._prompt(server)
        assert "moved these leaked keys out of the code" in after
        assert "ashline sweep" not in after and "Do not open the files" not in after

    def _fix_and_check(self, server: UIServer, github: int, *new_works: int) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        if new_works:
            env = server.session.scan.root / ".env"
            env.write_text(env.read_text().replace(GH, GH_NEW))

        def answer(sent: httpx.Request) -> httpx.Response:
            is_new = GH_NEW in sent.headers["authorization"]
            return httpx.Response(200 if is_new else github)

        with respx.mock:
            respx.get(GITHUB_API).mock(side_effect=answer)
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", agreed(server)).status == 200

    def test_revoked_keys_are_not_to_be_revoked_again(self, server: UIServer) -> None:
        self._fix_and_check(server, 401)
        text = self._prompt(server)
        assert "moved these leaked keys out of the code, and the old keys are revoked." in text
        assert "old key status: revoked (HTTP 401)" in text
        for wrong in ("Ask me to revoke", "revoke at http", "After I revoke", "Check Keys"):
            assert wrong not in text
        assert "put it in .env" in text and "commit" in text

    def test_new_key_that_works_is_not_asked_for(self, server: UIServer) -> None:
        self._fix_and_check(server, 401, 1)
        handle = next(f["handle"] for f in server.session.state()["findings"]
                      if f["provider"] == "github")
        text = self._prompt(server, f"handle={handle}")
        assert "new key status: works" in text and "put it in" not in text
        assert "put it in .env" in self._prompt(server)

    def test_only_the_key_that_still_works_is_to_be_revoked(self, server: UIServer) -> None:
        self._fix_and_check(server, 200)
        text = self._prompt(server)
        assert "Ask me to revoke each old key that is not listed as revoked" in text
        assert "revoke at https://github.com" in text
        assert "revoke at https://dashboard.stripe.com" not in text
        assert "ask me to click Check Keys" in text

    def test_revoked_but_still_in_the_code(self, server: UIServer) -> None:
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            request(server, "POST", "/api/check", agreed(server))
        text = self._prompt(server)
        assert "ashline sweep --dry-run" in text and "Ask me to revoke" not in text
        # The sweep signs a new receipt without results, so the check has to run once more.
        assert text.index("ashline sweep --no-verify") < text.index("click Check Keys")

    def test_unknown_vault(self, server: UIServer) -> None:
        assert request(server, "GET", "/api/t3/prompt?vault=x").status == 400

    def test_key_to_fix_by_hand(self, server: UIServer, repo: Path) -> None:
        encoded = base64.b64encode(f"user:{GH}".encode()).decode()
        (repo / "app.py").write_text(f'TOKEN = "{GH}"\nB = "{encoded}"\n')
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        text = self._prompt(server)
        assert "2 already out of the code, 1 to fix by hand." in text
        by_hand = text.split("Fix by hand:")[1].split("Already out of the code:")[0]
        assert "app.py" in by_hand and "pay.py" not in by_hand
        assert 'Do not open the files under "Fix by hand".' in text


class TestAgreement:
    """No key leaves the computer before the user has seen where it goes and agreed."""

    @pytest.mark.parametrize(
        "body",
        [{}, {"agreed_keys": []}, {"agreed_keys": True}, {"agreed_keys": "SEC-001"},
         {"agreed_keys": ["SEC-001", ["SEC-002"], None]},
         {"agreed_hosts": ["api.github.com", "api.stripe.com"]}],
    )
    def test_check_without_it_sends_nothing(
        self, server: UIServer, repo: Path, body: dict[str, Any]
    ) -> None:
        # Any request fails here, because no route is set.
        with respx.mock:
            reply = request(server, "POST", "/api/check", body)
            assert respx.calls.call_count == 0
        assert reply.status == 409 and "No key was sent" in reply.json["error"]
        assert not (repo / ".ashline").exists()

    def test_only_the_ticked_key_is_sent(self, server: UIServer) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        with respx.mock:
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            state = request(server, "POST", "/api/check", agreed(server, "stripe")).json
            assert respx.calls.call_count == 1
        by = {f["provider"]: f["old_key_status"] for f in state["findings"]}
        assert by == {"github": None, "stripe": "revoked"}
        # A key that was held back is not proven revoked, so the gate stays shut.
        assert state["gate"] == "blocked"
        receipt = request(server, "GET", "/api/receipt").json["receipt"]
        statuses = {f["provider"]: f["old_key_status"] for f in receipt["findings"]}
        assert statuses == {"github": "unknown", "stripe": "revoked"}

    def test_agreement_does_not_cover_a_key_found_later(
        self, server: UIServer, repo: Path
    ) -> None:
        before = agreed(server)
        # Sorts first, so the handles of the other keys move.
        (repo / "aaa.py").write_text(f'TOKEN = "{GH_NEW}"\n')
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "y")
        keys = request(server, "POST", "/api/scan").json["check_plan"]["keys"]
        # The page asks again, because one of the keys is not among those agreed to.
        assert len(keys) == 3
        assert {k["id"] for k in keys} > set(before["agreed_keys"])
        with respx.mock:
            github = respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", before).status == 200
            sent = {call.request.headers["authorization"] for call in github.calls}
        assert len(sent) == 1 and GH in sent.pop()

    def test_state_lists_every_key_and_its_address(self, server: UIServer) -> None:
        state = request(server, "GET", "/api/state").json
        keys = state["check_plan"]["keys"]
        assert [(k["provider"], k["hosts"]) for k in keys] == [
            ("github", ["api.github.com"]), ("stripe", ["api.stripe.com"]),
        ]
        # One key in two files is one entry.
        assert sorted(h for k in keys for h in k["handles"]) == [
            f["handle"] for f in state["findings"]
        ]
        assert len(keys[0]["handles"]) == 2

    def test_nothing_else_sends_a_key(self, server: UIServer) -> None:
        with respx.mock:
            plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
            assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 200
            for path in ("/api/scan", "/api/sweep/cancel"):
                assert request(server, "POST", path).status == 200
            for path in ("/api/state", "/api/receipt", "/api/code?handle=SEC-001"):
                assert request(server, "GET", path).status == 200
            assert respx.calls.call_count == 0

    def test_state_says_what_would_be_sent(self, server: UIServer) -> None:
        plan = request(server, "GET", "/api/state").json["check_plan"]
        assert plan["hosts"] == ["api.github.com", "api.stripe.com"]
        assert plan["summary"] == (
            "Sends 2 keys over HTTPS to api.github.com and api.stripe.com to check if they still "
            "work."
        )
        assert "never to an Ashline server" in plan["details"][0]

    def test_key_of_an_unclear_issuer_is_never_sent(self, server: UIServer, repo: Path) -> None:
        ticked = agreed(server)
        _git(repo, "remote", "set-url", "origin", "https://git.example.com/acme/demo.git")
        with respx.mock:
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            state = request(server, "POST", "/api/check", ticked).json
        github = [f for f in state["findings"] if f["provider"] == "github"]
        assert {f["check_skipped"] for f in github} == {"issuer"}
        assert {f["console_url"] for f in github} == {None}
        assert state["check_plan"]["hosts"] == ["api.stripe.com"]

    def test_first_click_asks(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert "if (!agreed()) { askToSend(); return; }" in script
        assert "will leave your computer" in script

    def test_empty_page_does_not_promise_there_is_no_key(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert "No Known Key Patterns Found" in script and "does not prove" in script
        assert "No Leaked Secrets Found" not in script


class TestCurrentCode:
    """What the page shows for a fixed key when there is no before and after any more."""

    def _fix(self, server: UIServer) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 200

    def _code(self, server: UIServer, file: str) -> dict[str, Any]:
        found = server.session.state()["findings"]
        handle = next(f["handle"] for f in found if f["file_path"] == file)
        return request(server, "GET", f"/api/code?handle={handle}").json

    def test_line_that_reads_the_variable_after_a_rescan(
        self, server: UIServer, repo: Path
    ) -> None:
        self._fix(server)
        assert request(server, "POST", "/api/scan").json["preview"] is None
        code = self._code(server, "app.py")
        assert code["problem"] is None
        text = (repo / "app.py").read_text().splitlines()
        marked = [row for row in code["rows"] if row[0] == "+"]
        assert [row[3] for row in marked] == ['TOKEN = os.environ["GITHUB_TOKEN"]']
        assert text[marked[0][2] - 1] == marked[0][3]
        assert [row[3] for row in code["rows"]] == text

    def test_file_is_read_again_each_time(self, server: UIServer, repo: Path) -> None:
        self._fix(server)
        source = (repo / "app.py").read_text()
        (repo / "app.py").write_text("# new line\n" + source)
        assert self._code(server, "app.py")["rows"][0][3] == "# new line"
        (repo / "app.py").write_text("print('no lookup')\n")
        assert self._code(server, "app.py") == {"rows": [], "problem": "not_found"}
        (repo / "app.py").unlink()
        assert self._code(server, "app.py") == {"rows": [], "problem": "gone"}

    def test_values_in_a_dotenv_file_stay_hidden(self, server: UIServer) -> None:
        self._fix(server)
        # request() checks that UNDETECTED is not in the reply.
        rows = self._code(server, ".env.example")["rows"]
        assert [r[3] for r in rows if r[0] == "+"] == ["GITHUB_TOKEN=${GITHUB_TOKEN}"]

    def test_key_put_back_is_hidden(self, server: UIServer, repo: Path) -> None:
        self._fix(server)
        with (repo / "app.py").open("a") as file:
            file.write(f'OLD = "{GH}"\n')
        assert self._code(server, "app.py")["rows"][-1][3] == 'OLD = "SEC-001"'
        encoded = base64.b64encode(GH.encode()).decode()
        (repo / "app.py").write_text(f'T = os.environ["GITHUB_TOKEN"]\nX = "{encoded}"\n')
        assert self._code(server, "app.py") == {"rows": [], "problem": "withheld"}

    def test_link_out_of_the_repository_is_not_followed(
        self, server: UIServer, repo: Path
    ) -> None:
        self._fix(server)
        outside = repo.parent / "outside.py"
        outside.write_text('T = os.environ["GITHUB_TOKEN"]\n')
        (repo / "app.py").unlink()
        (repo / "app.py").symlink_to(outside)
        assert self._code(server, "app.py") == {"rows": [], "problem": "unreadable"}

    def test_unknown_finding(self, server: UIServer) -> None:
        assert request(server, "GET", "/api/code?handle=SEC-999").status == 404
        assert request(server, "GET", "/api/code").status == 404


class TestWording:
    def test_old_names_are_gone(self, server: UIServer) -> None:
        shown = "".join(request(server, "GET", p).text for p in ("/", "/static/app.js"))
        for old in ("Blind Sweep", "Check Old Keys", "Run Deterministic Check"):
            assert old not in shown
        for new in ("Preview Fix", "Apply Fix", "Check Keys", "What the Results Mean"):
            assert new in shown


class TestCancel:
    def test_cancel_drops_the_preview(self, server: UIServer, repo: Path) -> None:
        before = _files(repo)
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        assert request(server, "POST", "/api/sweep/cancel").json["preview"] is None
        assert request(server, "GET", "/api/state").json["preview"] is None
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 409
        assert _files(repo) == before


class TestStateFollowsTheRepository:
    def _commit(self, repo: Path) -> None:
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")

    def test_commit_shown_is_the_scanned_one(self, server: UIServer, repo: Path) -> None:
        scanned = request(server, "GET", "/api/state").json["commit"]
        (repo / "new.py").write_text("x = 1\n")
        self._commit(repo)
        assert request(server, "GET", "/api/state").json["commit"] == scanned
        assert request(server, "POST", "/api/scan").json["commit"] != scanned

    def test_line_is_the_current_one(self, server: UIServer, repo: Path) -> None:
        (repo / "app.py").write_text("#\n" * 10 + (repo / "app.py").read_text())
        state = request(server, "POST", "/api/scan").json
        finding = next(f for f in state["findings"] if f["file_path"] == "app.py")
        assert finding["line"] == 13
        shown = request(server, "GET", f"/api/t3/prompt?handle={finding['handle']}").json
        assert "app.py:13" in shown["prompt"]

    def test_file_renamed_after_the_scan(self, server: UIServer, repo: Path) -> None:
        _git(repo, "mv", "app.py", "moved.py")
        reply = request(server, "POST", "/api/sweep/preview")
        assert reply.status == 200
        assert "moved.py" in {f["file"] for f in reply.json["preview"]["files"]}

    def test_check_notices_a_file_fixed_by_hand(self, server: UIServer, repo: Path) -> None:
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
            respx.get(STRIPE_API).mock(return_value=httpx.Response(200))
            state = request(server, "POST", "/api/check", agreed(server)).json
        assert state["receipt_written"] is False
        for name in ("app.py", "pay.py", ".env.example"):
            (repo / name).write_text("x = 1\n")
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            state = request(server, "POST", "/api/check", agreed(server)).json
        assert state["summary"]["in_working_tree"] == 0 and state["receipt_written"] is True
        # Ashline never stored these keys, so it must not name an entry for them.
        assert {f["env_var"] for f in state["findings"]} == {None}

    def test_pending_names_win_after_a_check(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (repo / ".env").write_text("GITHUB_TOKEN=unrelated-value\n")
        request(server, "POST", "/api/sweep/preview")
        monkeypatch.setattr("ashline.ui.get_vault", lambda name, root: _MemoryVault())
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
            respx.get(STRIPE_API).mock(return_value=httpx.Response(200))
            state = request(server, "POST", "/api/check", {"vault": "aws", **agreed(server)}).json
        names = {f["env_var"] for f in state["findings"] if f["provider"] == "github"}
        assert names == {"GITHUB_TOKEN_2"}

    def test_vault_in_use_survives_a_reload(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert request(server, "GET", "/api/state").json["vault"] == "local"
        monkeypatch.setattr("ashline.ui.get_vault", lambda name, root: _MemoryVault())
        request(server, "POST", "/api/sweep/preview", {"vault": "aws"})
        assert request(server, "GET", "/api/state").json["vault"] == "aws"

    @pytest.mark.parametrize("vault", ["1password", "aws"])
    def test_check_after_a_rescan_uses_the_vault_of_the_fix(
        self, server: UIServer, repo: Path, vault: str
    ) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        applied = request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).json
        names = [f["env_var"] for f in applied["findings"]]
        assert None not in names
        request(server, "POST", "/api/scan")
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            state = request(server, "POST", "/api/check", {"vault": vault, **agreed(server)}).json
        assert state["vault"] == "local"
        assert [f["env_var"] for f in state["findings"]] == names

    def test_new_session_finds_the_vault_of_the_fix(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = _MemoryVault()
        monkeypatch.setattr("ashline.ui.get_vault", lambda name, root: vault)
        body = {"vault": "aws"}
        plan = request(server, "POST", "/api/sweep/preview", body).json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        state = Session(str(repo)).state()
        assert state["vault"] == "aws"
        assert None not in [f["env_var"] for f in state["findings"]]

    def test_edit_made_while_the_vault_answers_is_kept(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        job = server.session.plan.job
        store = job.store

        def slow() -> None:
            store()
            (repo / "app.py").write_text("mine = 1\n")

        monkeypatch.setattr(job, "store", slow)
        assert request(server, "POST", "/api/sweep/apply", {"plan_id": plan}).status == 409
        assert (repo / "app.py").read_text() == "mine = 1\n"
        assert STRIPE in (repo / "pay.py").read_text()

    def test_state_while_a_preview_is_planned(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import ashline.ui

        seen: list[Any] = []

        def rows(*args: Any) -> list[Any]:
            seen.append(dict(server.session.state()["preview"] or {"files": None}))
            return []

        monkeypatch.setattr(ashline.ui, "redacted_rows", rows)
        request(server, "POST", "/api/sweep/preview")
        assert seen and all("files" in view for view in seen)


class _MemoryVault:
    name = "aws"

    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    def exists(self, key: str) -> bool:
        return key in self.data

    def get(self, key: str) -> str | None:
        return self.data.get(key)

    def put(self, key: str, value: str) -> None:
        self.data[key] = value


class TestNeverStuck:
    """Leak Guard may hide a part of the page. It must not block the whole page."""

    def test_file_named_after_its_key(self, repo: Path) -> None:
        (repo / f"{GH}.py").write_text(f'T = "{GH}"\n')
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "x")
        session = Session(str(repo))
        assert not session.outbound.contains_secret(json.dumps(session.state()))
        assert not session.outbound.contains_secret(json.dumps(session.preview({})))
        assert "SEC-" in session.t3_prompt({})["prompt"]

    def test_allowlisted_value_is_no_longer_a_secret(self, server: UIServer, repo: Path) -> None:
        (repo / "pay.py").write_text(f'KEY = "{STRIPE}"  # gitleaks:allow\n')
        _git(repo, "add", "-A")
        _git(repo, "commit", "--amend", "-m", "x")
        request(server, "POST", "/api/scan")
        assert not server.session.outbound.contains_secret(STRIPE)
        assert server.session.outbound.contains_secret(GH)
        assert server.session.outbound.contains_secret(MODEL_KEY)

    @pytest.mark.parametrize("placeholder", ["import httpx", "GITHUB_TOKEN", "acme/demo"])
    def test_placeholder_in_the_vault(
        self, server: UIServer, repo: Path, placeholder: str
    ) -> None:
        plan = request(server, "POST", "/api/sweep/preview").json["preview"]["plan_id"]
        request(server, "POST", "/api/sweep/apply", {"plan_id": plan})
        (repo / ".env").write_text((repo / ".env").read_text().replace(GH, placeholder))
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            assert request(server, "POST", "/api/check", agreed(server)).status == 200
        assert request(server, "GET", "/api/state").status == 200

    def test_rescan_says_why_it_failed(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(path: str) -> None:
            raise RuntimeError("gitleaks is not installed")

        monkeypatch.setattr("ashline.engine.run_gitleaks", fail)
        assert "not installed" in request(server, "POST", "/api/scan").json["error"]


class TestPorts:
    def test_port_80_has_no_port_in_its_host(self, repo: Path) -> None:
        server = UIServer(Session(str(repo)), 0)
        real = server.server_port
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            server.server_port = 80
            connection = http.client.HTTPConnection("127.0.0.1", real, timeout=10)
            connection.request("GET", "/", headers={"Host": "127.0.0.1"})
            assert connection.getresponse().status == 200
        finally:
            server.shutdown()
            server.server_close()

    def test_port_used_on_all_interfaces(self, repo: Path) -> None:
        with socket.socket() as busy:
            busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            busy.bind(("0.0.0.0", 0))
            busy.listen()
            with pytest.raises(OSError):
                create_server(Session(str(repo)), busy.getsockname()[1]).server_close()

    def test_browser_in_the_foreground_does_not_block_the_server(
        self, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        served = threading.Event()
        monkeypatch.setattr("webbrowser.open", lambda url: served.wait(5))
        monkeypatch.setattr(UIServer, "serve_forever", lambda self: served.set())
        monkeypatch.setattr("ashline.ui.DEFAULT_PORT", 0)
        started = time.perf_counter()
        assert CliRunner().invoke(app, ["ui", str(repo)]).exit_code == 0
        assert time.perf_counter() - started < 4


class TestThreadStartsWaiting:
    def test_prompt_is_not_sent_as_an_answer(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sent: list[list[str]] = []

        def run(command: list[str], guard: Any, stdin: str = "", timeout: int = 0) -> str:
            if "list" in command:
                return '[{"threadId": "t1", "title": "One", "waitingForInput": true}]'
            sent.append(command)
            return "{}"

        monkeypatch.setattr(t3, "_run", run)
        reply = request(server, "POST", "/api/t3/send", {"thread_id": "t1"})
        assert reply.status == 409 and "waiting" in reply.json["error"] and not sent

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
LLM_URL = "https://api.openai.com/v1/chat/completions"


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
    (path / "pay.py").write_text(f'KEY = "{STRIPE}"\n')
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


POSTS = ["/api/scan", "/api/guard", "/api/sweep/preview", "/api/sweep/apply",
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
        assert page.count("M0 8h6v2H0zM7 4h8v6H7zM16 8h2v2h-2zM0 13h18v2H0z") == 2
        assert "http" not in page.replace("http://www.w3.org/2000/svg", "").replace(
            "http://localhost:11434/v1", ""
        )
        script = request(server, "GET", "/static/app.js").text
        assert "PR Gate" in script and "imulat" not in page + script
        assert request(server, "GET", "/static/app.css").status == 200

    def test_rewriter_starts_deterministic(self, server: UIServer) -> None:
        page = request(server, "GET", "/").text
        script = request(server, "GET", "/static/app.js").text
        assert "Rewriter</span>" in page and "BYO Model" not in page
        assert 'const DETERMINISTIC = "Deterministic (No LLM)";' in script
        assert '<option value="">Deterministic (No LLM)</option>' in page
        assert 'id="rewriter"' in page and "btnModel" not in page
        # The starting state is the built-in rewrite, and only the user's menu choice changes it.
        assert 'vault: null, provider: "",' in script
        assert 'provider: "", model: "", custom: false' in script
        assert "default_provider" not in script

    def test_t3_is_offered_only_as_an_option(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert script.count("D.t3_installed ? t3Btn(") == script.count("t3Btn(") == 2
        assert '${promptBtn("promptOpen", f)}' in script

    def test_each_session_has_its_own_token(self, repo: Path) -> None:
        assert Session(str(repo)).token != Session(str(repo)).token


def _model(edits: list[dict[str, str]]) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(edits)}}]})


class TestFlow:
    def test_every_endpoint_through_a_whole_sweep(self, server: UIServer, repo: Path) -> None:
        """request() scans each reply for every planted value and its encodings."""
        state = request(server, "GET", "/api/state").json
        assert state["repo"] == "acme/demo" and state["gate"] == "none"
        assert {f["provider"] for f in state["findings"]} == {"github", "stripe"}
        assert all(f["fingerprint"].startswith("hmac-sha256:") for f in state["findings"])
        openai = next(p for p in state["providers"] if p["id"] == "openai")
        assert openai["model"] == ""

        before = {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}
        body = {"provider": "openai", "model": "test-model"}
        inspected = request(server, "POST", "/api/guard", body).json["request"]
        assert inspected["sent"] is False and inspected["host"] == "api.openai.com"

        pay = next(f for f in state["findings"] if f["file_path"] == "pay.py")["handle"]
        edits = [{"handle": pay, "env_var": "PAY_KEY", "snippet": 'os.environ["PAY_KEY"]'}]
        with respx.mock:
            llm = respx.post(LLM_URL).mock(return_value=_model(edits))
            state = request(server, "POST", "/api/sweep/preview", body).json
        preview = state["preview"]
        assert json.loads(llm.calls[0].request.content) == preview["request"]["body"]
        assert preview["request"]["sent"] and not preview["request"]["blocked"]
        assert {f["file"] for f in preview["files"]} == {"app.py", "pay.py", ".env.example"}
        assert any('os.environ["PAY_KEY"]' in r[3] for f in preview["files"] for r in f["rows"])
        assert {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()} == before
        assert not (repo / ".ashline").exists()

        state = request(server, "POST", "/api/sweep/apply", {"plan_id": preview["plan_id"]}).json
        assert GH not in (repo / "app.py").read_text()
        assert "PAY_KEY" in (repo / "pay.py").read_text()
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
            state = request(server, "POST", "/api/check").json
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
            assert request(server, "POST", "/api/check").json["gate"] == "pass"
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
            state = request(server, "POST", "/api/check").json
        assert state["receipt_written"] is False and not (repo / ".ashline").exists()
        assert state["summary"]["live"] == 3

    def test_model_failure_falls_back(self, server: UIServer) -> None:
        with respx.mock:
            respx.post(LLM_URL).mock(return_value=httpx.Response(500, text=GH))
            body = {"provider": "openai", "model": "test-model"}
            preview = request(server, "POST", "/api/sweep/preview", body).json["preview"]
        assert "HTTP 500" in preview["model_error"] and preview["files"]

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
            for body in ({}, {"provider": "openai", "model": "test-model"}):
                reply = request(server, "POST", "/api/sweep/preview", body)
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
            assert request(server, "POST", "/api/check").status == 200
        assert (repo / ".env").read_text() == "PORT=8080\n"

    def test_page_wording(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert script.count("D.vault_file_tracked ?") == 4
        assert "Kept in .env (Local Vault)" in script
        assert "Ashline does not rewrite .env because it is the local vault." in script


class TestDeterministicDefault:
    def test_environment_never_selects_a_model(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY", "ASHLINE_API_KEY"):
            monkeypatch.setenv(name, MODEL_KEY)
        monkeypatch.setenv("ASHLINE_PROVIDER", "anthropic")
        monkeypatch.setenv("ASHLINE_BASE_URL", "http://llm.test/v1")
        state = request(server, "GET", "/api/state").json
        assert "default_provider" not in state
        assert [p["id"] for p in state["providers"]] == [
            "openai", "anthropic", "gemini", "xai", "openai-compatible",
        ]
        assert "Ollama" in state["providers"][-1]["label"]
        # What the page sends while the picker is on its default: no provider at all.
        assert request(server, "POST", "/api/guard").json["request"] is None
        with respx.mock(assert_all_called=False) as router:
            anything = router.route().mock(return_value=httpx.Response(500))
            preview = request(server, "POST", "/api/sweep/preview").json["preview"]
        assert not anything.called
        assert preview["request"] is None and preview["model_error"] is None
        rows = [row[3] for f in preview["files"] for row in f["rows"]]
        assert any('os.environ["GITHUB_TOKEN"]' in text for text in rows)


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
            assert request(server, "POST", "/api/check").json["gate"] == "pass"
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


class TestModelRequired:
    @pytest.mark.parametrize(
        "body", [{"provider": "openai"}, {"provider": "openai", "model": "  "}]
    )
    def test_provider_without_model_is_refused(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch, body: dict[str, str]
    ) -> None:
        monkeypatch.delenv("ASHLINE_MODEL", raising=False)
        before = {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}
        for path in ("/api/guard", "/api/sweep/preview"):
            reply = request(server, "POST", path, body)
            assert reply.status == 400
            assert "--model (or ASHLINE_MODEL) is required" in reply.json["error"]
        assert {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()} == before

    def test_provider_list_carries_no_default_model(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ASHLINE_MODEL", raising=False)
        state = request(server, "GET", "/api/state").json
        assert all(p["model"] == "" for p in state["providers"])
        script = request(server, "GET", "/static/app.js").text
        # Only the Custom / Local choice shows a model ID field.
        assert '"#modelId").hidden = !S.custom;' in script


class TestModelCatalog:
    """The Rewriter dropdown lists common models per provider; nothing is preselected."""

    def test_catalog_groups_verified_models_by_provider(self, server: UIServer) -> None:
        catalog = request(server, "GET", "/api/state").json["model_catalog"]
        assert [g["label"] for g in catalog] == ["OpenAI", "Anthropic", "Google Gemini", "xAI"]
        by_provider = {g["id"]: [m["id"] for m in g["models"]] for g in catalog}
        assert by_provider == {
            "openai": ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"],
            "anthropic": ["claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"],
            "gemini": ["gemini-4-carbon", "gemini-4-neon", "gemini-helium"],
            "xai": ["grok-4.7", "grok-4.6", "grok-4.5"],
        }
        assert all(m["label"] for g in catalog for m in g["models"])
        # The catalog is a menu, not a default: no provider reports a chosen model.
        state = request(server, "GET", "/api/state").json
        assert all(p["model"] == "" for p in state["providers"])

    def test_dropdown_renders_one_optgroup_per_provider(self, server: UIServer) -> None:
        script = request(server, "GET", "/static/app.js").text
        assert "'<optgroup label=\"' + esc(g.label)" in script
        assert "'<optgroup label=\"Custom / Local\">'" in script
        assert "Custom Model ID (OpenAI-Compatible / Ollama / Other)..." in script
        assert '"#rewriter").value = "";' in script

    @pytest.mark.parametrize(
        ("provider", "model", "host"),
        [
            ("openai", "gpt-6.2-sol", "api.openai.com"),
            ("anthropic", "claude-sonnet-5-6", "api.anthropic.com"),
            ("gemini", "gemini-4-neon", "generativelanguage.googleapis.com"),
            ("xai", "grok-4.7", "api.x.ai"),
        ],
    )
    def test_picking_a_listed_model_needs_no_typing(
        self,
        server: UIServer,
        monkeypatch: pytest.MonkeyPatch,
        provider: str,
        model: str,
        host: str,
    ) -> None:
        monkeypatch.delenv("ASHLINE_MODEL", raising=False)
        # What the page sends after one dropdown pick: the option's provider and model ID.
        body = {"provider": provider, "model": model, "base_url": None}
        reply = request(server, "POST", "/api/guard", body)
        assert reply.status == 200
        shown = reply.json["request"]
        assert shown["host"] == host and shown["model"] == model
        assert shown["sent"] is False

    def test_custom_model_fallback(
        self, server: UIServer, repo: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ASHLINE_MODEL", raising=False)
        local = {
            "provider": "openai-compatible",
            "model": "my-local-model",
            "base_url": "http://localhost:11434/v1",
        }
        shown = request(server, "POST", "/api/guard", local).json["request"]
        assert shown["host"] == "localhost:11434" and shown["model"] == "my-local-model"
        # A listed provider with a model ID that is not in the catalog still works.
        newer = {"provider": "openai", "model": "some-newer-model"}
        assert request(server, "POST", "/api/guard", newer).json["request"]["model"] == (
            "some-newer-model"
        )
        # Custom without a model ID is refused, and no file changes.
        before = {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()}
        reply = request(server, "POST", "/api/sweep/preview", {**local, "model": ""})
        assert reply.status == 400
        assert {p.name: p.read_bytes() for p in repo.iterdir() if p.is_file()} == before


class TestWording:
    def test_old_names_are_gone(self, server: UIServer) -> None:
        shown = "".join(request(server, "GET", p).text for p in ("/", "/static/app.js"))
        for old in ("Blind Sweep", "Run Deterministic Check", "How the result is decided"):
            assert old not in shown
        for new in ("Preview Fix", "Apply Fix", "Check Old Keys", "What the Results Mean"):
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
            assert request(server, "POST", "/api/check").json["receipt_written"] is False
        for name in ("app.py", "pay.py", ".env.example"):
            (repo / name).write_text("x = 1\n")
        with respx.mock:
            respx.get(GITHUB_API).mock(return_value=httpx.Response(401))
            respx.get(STRIPE_API).mock(return_value=STRIPE_DEAD)
            state = request(server, "POST", "/api/check").json
        assert state["summary"]["in_working_tree"] == 0 and state["receipt_written"] is True
        # Ashline never stored these keys, so it must not name an entry for them.
        assert {f["env_var"] for f in state["findings"]} == {None}

    def test_pending_names_win_after_a_check(self, server: UIServer, repo: Path) -> None:
        body = {"provider": "openai", "model": "m"}
        handles = [f["handle"] for f in request(server, "GET", "/api/state").json["findings"]]
        edits = [{"handle": h, "env_var": "NAMED_BY_AI", "snippet": "x"} for h in handles]
        with respx.mock:
            respx.post(LLM_URL).mock(return_value=_model(edits))
            respx.get(GITHUB_API).mock(return_value=httpx.Response(200))
            respx.get(STRIPE_API).mock(return_value=httpx.Response(200))
            request(server, "POST", "/api/sweep/preview", body)
            state = request(server, "POST", "/api/check").json
        assert all(f["env_var"].startswith("NAMED_BY_AI") for f in state["findings"])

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
            state = request(server, "POST", "/api/check", {"vault": vault}).json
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
            assert request(server, "POST", "/api/check").status == 200
        assert request(server, "GET", "/api/state").status == 200

    def test_rescan_says_why_it_failed(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(path: str) -> None:
            raise RuntimeError("gitleaks is not installed")

        monkeypatch.setattr("ashline.engine.run_gitleaks", fail)
        assert "not installed" in request(server, "POST", "/api/scan").json["error"]

    def test_model_request_blocked_by_a_header(
        self, server: UIServer, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("OPENAI_API_KEY", GH)
        body = {"provider": "openai", "model": "m"}
        with respx.mock(assert_all_called=False):
            llm = respx.post(LLM_URL)
            shown = request(server, "POST", "/api/sweep/preview", body).json["preview"]["request"]
        assert not llm.called and shown["blocked"] is True and shown["sent"] is False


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

"""Engine rules that need no gitleaks run."""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from ashline.engine import find_aws_pair, issued_by_stripe, on_github
from ashline.scanner import Finding
from ashline.verifiers import get_verifier
from tests import fakes

ID, ID2 = fakes.aws_key_id(1), fakes.aws_key_id(2)
KEY, KEY2 = fakes.aws_secret(3), fakes.aws_secret(4)


def _findings(*rows: tuple[str, int, str, str]) -> list[Finding]:
    return [
        Finding(
            handle=f"SEC-{i:03d}", provider="aws", file_path=path, line=line, fingerprint="",
            raw_value=value, commit=commit,
        )
        for i, (path, line, commit, value) in enumerate(rows, 1)
    ]


def _pairs(*rows: tuple[str, int, str, str]) -> list[tuple[str, str] | None]:
    findings = _findings(*rows)
    pairs = [find_aws_pair(findings, f) for f in findings]
    return [(p[0]._raw_value, p[1]._raw_value) if p else None for p in pairs]


class TestAwsPairs:
    def test_same_file_and_commit(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("a", 9, "c1", KEY)) == [(ID, KEY)] * 2

    def test_never_across_files(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("b", 1, "c1", KEY)) == [None, None]

    def test_never_across_commits(self) -> None:
        assert _pairs(("a", 1, "c1", ID), ("a", 2, "c2", KEY)) == [None, None]

    def test_pair_rotated_on_the_same_lines(self) -> None:
        rows = [("a", 1, "c1", ID), ("a", 1, "c2", ID2), ("a", 2, "c1", KEY), ("a", 2, "c2", KEY2)]
        old, new = (ID, KEY), (ID2, KEY2)
        assert _pairs(*rows) == [old, new, old, new]
        assert _pairs(*rows[::-1]) == [new, old, new, old]

    def test_two_pairs_apart(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 9, "c", ID2), ("a", 10, "c", KEY2)]
        assert _pairs(*rows) == [(ID, KEY)] * 2 + [(ID2, KEY2)] * 2

    def test_equally_close_candidates(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 3, "c", ID2)]
        assert _pairs(*rows) == [None, None, None]

    def test_closest_must_be_mutual(self) -> None:
        # The first secret is closest to the ID; the second has no ID of its own.
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 9, "c", KEY2)]
        assert _pairs(*rows) == [(ID, KEY), (ID, KEY), None]

    def test_same_value_reported_by_two_rules(self) -> None:
        rows = [("a", 1, "c", ID), ("a", 2, "c", KEY), ("a", 2, "c", KEY)]
        assert _pairs(*rows) == [(ID, KEY)] * 3


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/o/r.git", True),
        ("https://user:pw@GitHub.com/o/r", True),
        ("git@github.com:o/r.git", True),
        ("git@github.com-work:o/r.git", True),
        ("ssh://git@github.com:22/o/r", True),
        ("ssh://git@ssh.github.com:443/o/r", True),
        ("https://github.example.org/o/r", False),
        ("https://github.com.example.org/o/r", False),
        ("https://notgithub.com/o/r", False),
        ("https://gitlab.com/github.com/r", False),
        ("https://github.com@example.org/o/r", False),
        ("/srv/github.com/o/r", False),
        ("", False),
    ],
)
def test_on_github(url: str, expected: bool) -> None:
    assert on_github(url) is expected


STRIPE = fakes.stripe()


@pytest.mark.parametrize(
    ("name", "text", "sure"),
    [
        ("a.py", "STRIPE_KEY = '{}'", True),
        ("a.js", "import Stripe from 'x'\nnew Client('{}')", True),
        ("stripe/pay.py", "KEY = '{}'", True),
        ("a.js", "const myStripeKey = '{}'", True),
        (".env.example", "STRIPE_KEY={}\nCLERK_SECRET_KEY=x", True),
        (".env.example", "STRIPE_KEY=x\nCLERK_SECRET_KEY={}", False),
        (".env.example", "STRIPE_KEY=x\nPAYSTACK_KEY=y\nKEY={}", False),
        ("a.py", "KEY = '{}'", False),
        ("a.py", "# rows are striped, with stripes\nKEY = '{}'", False),
        ("a.py", "paystack.key = '{}'", False),
    ],
)
def test_stripe_key_needs_code_that_says_so(
    tmp_path: Path, name: str, text: str, sure: bool
) -> None:
    def git(*args: str) -> str:
        command = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@e.com"]
        return subprocess.run([*command, *args], capture_output=True, check=True, text=True).stdout

    git("init")
    path = tmp_path / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text.format(STRIPE))
    git("add", "-A")
    git("commit", "-m", "x")
    # What a rewrite leaves behind proves nothing, so only the commit counts.
    path.write_text("KEY = os.environ['STRIPE_API_KEY']")
    leak = Finding(
        handle="SEC-001", provider="stripe", file_path=str(path), line=1, fingerprint="x",
        raw_value=STRIPE, commit=git("rev-parse", "HEAD").strip(),
    )
    assert issued_by_stripe(tmp_path, [leak], STRIPE) is sure
    leak.commit = ""
    assert issued_by_stripe(tmp_path, [leak], STRIPE) is False


def test_every_host_is_declared_and_documented() -> None:
    keys = {
        "github": fakes.github(), "stripe": STRIPE, "openai": fakes.openai(),
        "anthropic": fakes.anthropic(), "slack": fakes.slack(),
        "aws": f"{fakes.aws_key_id()}:{fakes.aws_secret()}",
    }
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    for provider, key in keys.items():
        asked: list[str] = []

        def reply(request: httpx.Request, asked: list[str] = asked) -> httpx.Response:
            assert request.url.scheme == "https"
            asked.append(request.url.host)
            return httpx.Response(403, text="InvalidClientTokenId")

        verifier = get_verifier(provider)
        assert verifier is not None
        verifier.verify(key, http_client=httpx.Client(transport=httpx.MockTransport(reply)))
        assert tuple(asked) == verifier.hosts
        # AWS has more hosts. The UI and the CLI show them all before a key is sent.
        assert f"`{verifier.hosts[0]}`" in readme

"""Leak Guard: outbound HTTP hook that blocks requests containing a registered secret."""

from __future__ import annotations

import base64
import html
import re
import urllib.parse

import httpx

# Rounds of URL, JSON, HTML, base64 and hex decoding applied to outbound text before matching.
_DECODE_ROUNDS = 3
# Whitespace-insensitive and partial base64 matches need this many characters to be meaningful.
_MIN_FUZZY_LEN = 8
# Raw secrets at least this long are also matched regardless of case.
_MIN_CASELESS_LEN = 16
# Lines of a multi-line secret at least this long are secrets of their own.
_MIN_LINE_LEN = 20

# Text that could be base64 or hex, and the readable parts of what it decodes to.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")
_READABLE_RE = re.compile(rb"[\t\n\r -~]{12,}")

_ESCAPE_RE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrtbf\"'\\/]))")
_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}


class WireLeakError(Exception):
    """Raised when a registered secret is detected in an outbound request."""


def _unescape(text: str) -> str:
    """Decode JSON/JS style backslash escapes."""

    def repl(m: re.Match[str]) -> str:
        code = m.group(1) or m.group(2)
        if code:
            return chr(int(code, 16))
        return _SIMPLE_ESCAPES.get(m.group(3), m.group(3))

    if "\\" not in text:
        return text
    # An emoji is written as two escapes, which only mean something together.
    decoded = _ESCAPE_RE.sub(repl, text)
    return decoded.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _compact(text: str) -> str:
    return "".join(text.split())


def _decode_runs(text: str) -> set[str]:
    """What the base64 and hex in text decodes to, wherever it starts within a longer run.

    One layer is found by the search strings of each secret, which also cover binary data. This
    is for text that was encoded more than once.
    """
    views: set[str] = set()
    for source in {text, _compact(text)}:
        runs = [r.replace("-", "+").replace("_", "/") for r in _BASE64_RE.findall(source)]
        for offset in range(4):
            readable: list[bytes] = []
            for run in runs:
                part = run[offset:]
                # A last group of one character holds no whole byte.
                part = part[:-1] if len(part) % 4 == 1 else part
                decoded = base64.b64decode(part + "=" * (-len(part) % 4))
                readable += _READABLE_RE.findall(decoded)
            views.add(b"\n".join(readable).decode())
        for offset in range(2):
            readable = []
            for run in _HEX_RE.findall(source):
                part = run[offset:]
                readable += _READABLE_RE.findall(bytes.fromhex(part[: len(part) // 2 * 2]))
            views.add(b"\n".join(readable).decode())
    return views - {""}


def _decoded_views(text: str) -> set[str]:
    """Return the text plus everything reachable by a few rounds of decoding."""
    seen = {text}
    frontier = {text}
    for _ in range(_DECODE_ROUNDS):
        decoded: set[str] = set()
        for view in frontier:
            decoded.add(_unescape(view))
            decoded.add(html.unescape(view))
            decoded |= _decode_runs(view)
            if "%" in view or "+" in view:
                decoded.add(urllib.parse.unquote(view))
                decoded.add(urllib.parse.unquote_plus(view))
        frontier = decoded - seen
        if not frontier:
            break
        seen |= frontier
    return seen


def _base64_forms(data: bytes) -> set[str]:
    """Base64 forms of data, including when it sits at any offset in a larger payload."""
    forms: set[str] = set()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        forms.add(encode(data).decode().rstrip("="))
        for pad in range(3):
            # Keep only the characters fully determined by data, not by its neighbours.
            start = (pad * 8 + 5) // 6
            end = (pad + len(data)) * 8 // 6
            core = encode(b"\0" * pad + data).decode()[start:end]
            if len(core) >= _MIN_FUZZY_LEN:
                forms.add(core)
    return forms


class _Needles:
    """Precomputed search strings for one secret."""

    __slots__ = ("exact", "compact", "caseless")

    def __init__(self, secret: str) -> None:
        raw_forms = {secret, _unescape(secret)}
        self.exact: set[str] = set(raw_forms)
        self.caseless: set[str] = set()
        for raw in raw_forms:
            for form in (raw, urllib.parse.quote(raw, safe=""), urllib.parse.quote_plus(raw)):
                data = form.encode("utf-8", "surrogatepass")
                self.exact |= _base64_forms(data)
                self.caseless.add(data.hex())
            if len(_compact(raw)) >= _MIN_CASELESS_LEN:
                self.caseless.add(_compact(raw).lower())
        self.compact = {c for n in self.exact if len(c := _compact(n)) >= _MIN_FUZZY_LEN}
        self.caseless = {n for n in self.caseless if len(n) >= _MIN_FUZZY_LEN}


class LeakGuard:
    """httpx event hook that scans outbound requests for registered secrets.

    Matches raw values and URL, JSON/unicode-escape, HTML, base64 and hex
    encodings, including up to four nested layers and line-wrapped base64.
    Streaming bodies are buffered so they can be inspected. Hard-aborts before
    the request reaches the transport if a match is found.
    """

    def __init__(self) -> None:
        self._secrets: dict[str, _Needles] = {}
        self._wire_secrets_sent: int = 0

    @property
    def wire_secrets_sent(self) -> int:
        return self._wire_secrets_sent

    def register(self, secret: str) -> None:
        """Block secret and, if it has several lines such as a private key, each long line."""
        if not secret:
            return
        self._secrets[secret] = _Needles(secret)
        lines = [line.strip() for line in _unescape(secret).splitlines()]
        for line in lines if len(lines) > 1 else ():
            if len(line) >= _MIN_LINE_LEN and not line.startswith(("-----BEGIN", "-----END")):
                self._secrets[line] = _Needles(line)

    def contains_secret(self, text: str) -> bool:
        """Whether text holds a registered secret in any recognised encoding."""
        if not self._secrets:
            return False
        for view in _decoded_views(text):
            compact = _compact(view)
            lowered = compact.lower()
            for needles in self._secrets.values():
                if (
                    any(n in view for n in needles.exact)
                    or any(n in compact for n in needles.compact)
                    or any(n in lowered for n in needles.caseless)
                ):
                    return True
        return False

    def _check(self, text: str, location: str) -> None:
        if self.contains_secret(text):
            self._wire_secrets_sent += 1
            raise WireLeakError(
                f"Outbound request blocked: registered secret detected in {location}"
            )

    def _scan_request(self, request: httpx.Request, body: bytes) -> None:
        if not self._secrets:
            return
        self._check(str(request.url), "url")

        for name, value in request.headers.raw:
            self._check(f"{name.decode('latin-1')}: {value.decode('latin-1')}", "headers")

        if body:
            if request.headers.get("content-encoding", "identity").lower() != "identity":
                raise WireLeakError("Outbound request blocked: compressed body cannot be inspected")
            self._check(body.decode("utf-8", errors="replace"), "body")

    def request_hook(self, request: httpx.Request) -> None:
        self._scan_request(request, request.read())

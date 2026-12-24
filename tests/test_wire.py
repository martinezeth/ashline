from __future__ import annotations

import base64
import urllib.parse

import httpx
import pytest

from ashline.wire import LeakGuard, WireLeakError

SECRET = "sk-proj-abc123XYZ_testkey!@#"


def _make_client(leak_guard: LeakGuard) -> tuple[httpx.Client, dict[str, bool]]:
    state = {"called": False}

    def handler(request: httpx.Request) -> httpx.Response:
        state["called"] = True
        return httpx.Response(200, json={"ok": True})

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        event_hooks={"request": [leak_guard.request_hook]},
    )
    return client, state


class TestWireLeakError:
    def test_message_never_contains_secret(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError) as exc_info:
            client.post("http://example.com/api", json={"code": SECRET})
        assert SECRET not in str(exc_info.value)
        assert not state["called"]


class TestBlockRawSecretInBody:
    def test_json_body(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", json={"key": SECRET})
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

    def test_text_body(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=f"payload contains {SECRET} here")
        assert not state["called"]
        assert wg.wire_secrets_sent == 1


class TestBlockURLEncodedSecrets:
    def test_quote_encoded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = urllib.parse.quote(SECRET, safe="")
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=encoded)
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

    def test_quote_plus_encoded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = urllib.parse.quote_plus(SECRET)
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=encoded)
        assert not state["called"]
        assert wg.wire_secrets_sent == 1


class TestBlockBase64EncodedSecrets:
    def test_standard_base64_padded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = base64.b64encode(SECRET.encode()).decode()
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=encoded)
        assert not state["called"]

    def test_standard_base64_unpadded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = base64.b64encode(SECRET.encode()).decode().rstrip("=")
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=f"data:{encoded}:end")
        assert not state["called"]

    def test_urlsafe_base64_padded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = base64.urlsafe_b64encode(SECRET.encode()).decode()
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=encoded)
        assert not state["called"]

    def test_urlsafe_base64_unpadded(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        encoded = base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("=")
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=f"token={encoded}&more")
        assert not state["called"]


class TestBlockSecretsInHeaders:
    def test_custom_header(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post(
                "http://example.com/api",
                content="clean body",
                headers={"X-Custom": SECRET},
            )
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

    def test_authorization_header(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post(
                "http://example.com/api",
                content="clean body",
                headers={"Authorization": f"Bearer {SECRET}"},
            )
        assert not state["called"]


class TestBlockSecretsInURL:
    def test_query_string(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.get(f"http://example.com/api?key={SECRET}")
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

    def test_path_segment(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.get(f"http://example.com/api/{SECRET}/resource")
        assert not state["called"]


class TestCleanPayloadsPassThrough:
    def test_handle_only_body(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        resp = client.post(
            "http://example.com/api",
            json={"code": "SEC-001", "snippet": "os.environ['API_KEY']"},
        )
        assert state["called"]
        assert resp.status_code == 200
        assert wg.wire_secrets_sent == 0

    def test_empty_body(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        client.get("http://example.com/api")
        assert state["called"]
        assert wg.wire_secrets_sent == 0


class TestMultipleSecrets:
    def test_each_blocked_independently(self) -> None:
        secret_a = "ghp_AAAAbbbbCCCCdddd1111"
        secret_b = "sk-ant-9999ZZZZxxxxYYYY"
        wg = LeakGuard()
        wg.register(secret_a)
        wg.register(secret_b)

        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=f"leak: {secret_a}")
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

        client2, state2 = _make_client(wg)
        with pytest.raises(WireLeakError):
            client2.post("http://example.com/api", content=f"leak: {secret_b}")
        assert not state2["called"]
        assert wg.wire_secrets_sent == 2

    def test_clean_passes_with_multiple_registered(self) -> None:
        wg = LeakGuard()
        wg.register("secret_one_xxx")
        wg.register("secret_two_yyy")
        client, state = _make_client(wg)
        client.post("http://example.com/api", json={"code": "SEC-001"})
        assert state["called"]
        assert wg.wire_secrets_sent == 0


class TestUnregister:
    def test_unregistered_secret_passes(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        wg.unregister(SECRET)
        client, state = _make_client(wg)
        client.post("http://example.com/api", json={"key": SECRET})
        assert state["called"]
        assert wg.wire_secrets_sent == 0

    def test_unregister_nonexistent_does_not_raise(self) -> None:
        wg = LeakGuard()
        wg.unregister("does-not-exist")
        assert wg.wire_secrets_sent == 0


class TestAsyncHook:
    @pytest.mark.anyio
    async def test_async_hook_blocks_secret(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)

        called = False

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200)

        client = httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [wg.async_request_hook]},
        )
        with pytest.raises(WireLeakError):
            await client.post("http://example.com/api", json={"key": SECRET})
        assert not called
        assert wg.wire_secrets_sent == 1
        await client.aclose()


def _hex_escape(s: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in s)


_TRICKY = 'ghp_aB3"x\\Zk9+/QmT7vLw2RtY8sDfG1hJ4'
_PEM = "-----BEGIN PRIVATE KEY-----\nMIIabc123\nxyz789==\n-----END PRIVATE KEY-----"
_QUOTED = urllib.parse.quote(_TRICKY, safe="")
_B64 = base64.b64encode(_TRICKY.encode()).decode()


class TestEncodingBypasses:
    @pytest.mark.parametrize(
        ("secret", "kwargs"),
        [
            pytest.param(_TRICKY, {"json": {"a": _TRICKY}}, id="json-quote-and-backslash"),
            pytest.param(_PEM, {"json": {"a": _PEM}}, id="multiline-pem-in-json"),
            pytest.param(_PEM.replace("\n", "\\n"), {"content": _PEM}, id="escaped-pem-sent-raw"),
            pytest.param(_TRICKY, {"content": _hex_escape(_TRICKY)}, id="unicode-escapes"),
            pytest.param(_TRICKY, {"content": _TRICKY.encode().hex().upper()}, id="hex-upper"),
            pytest.param(_TRICKY, {"content": urllib.parse.quote(_QUOTED)}, id="double-url"),
            pytest.param(
                _TRICKY, {"content": base64.b64encode(_QUOTED.encode())}, id="base64-of-url"
            ),
            pytest.param(_TRICKY, {"content": _B64[:20] + "\r\n" + _B64[20:]}, id="wrapped-b64"),
            pytest.param(
                _TRICKY, {"json": {"a": _B64[:20] + "\n" + _B64[20:]}}, id="wrapped-b64-in-json"
            ),
            pytest.param(
                _TRICKY, {"content": base64.b64encode(b"user:" + _TRICKY.encode())}, id="basic-auth"
            ),
            pytest.param(_TRICKY, {"content": _TRICKY.upper()}, id="case-changed"),
            pytest.param(_TRICKY, {"files": {"f": ("a.py", _TRICKY.encode())}}, id="multipart"),
            pytest.param(_TRICKY, {"headers": {f"X-{SECRET[:7]}": _B64}}, id="base64-header"),
        ],
    )
    def test_blocked(self, secret: str, kwargs: dict) -> None:
        wg = LeakGuard()
        wg.register(secret)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", **kwargs)
        assert not state["called"]
        assert wg.wire_secrets_sent == 1

    def test_generator_body_split_across_chunks_blocked(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        raw = SECRET.encode()
        with pytest.raises(WireLeakError):
            client.post("http://example.com/api", content=(c for c in [raw[:9], raw[9:]]))
        assert not state["called"]

    def test_clean_generator_body_still_delivered(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        received: list[bytes] = []

        def handler(request: httpx.Request) -> httpx.Response:
            received.append(request.read())
            return httpx.Response(200)

        client = httpx.Client(
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [wg.request_hook]},
        )
        client.post("http://example.com/api", content=(c for c in [b"ab", b"cd"]))
        assert received == [b"abcd"]

    def test_compressed_body_refused(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        client, state = _make_client(wg)
        with pytest.raises(WireLeakError, match="compressed"):
            client.post(
                "http://example.com/api", content=b"zz", headers={"Content-Encoding": "gzip"}
            )
        assert not state["called"]

    @pytest.mark.anyio
    async def test_async_streaming_body_blocked(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)

        async def body():  # type: ignore[no-untyped-def]
            yield SECRET.encode()

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200)),
            event_hooks={"request": [wg.async_request_hook]},
        ) as client:
            with pytest.raises(WireLeakError):
                await client.post("http://example.com/api", content=body())

    def test_redirect_target_is_scanned(self) -> None:
        wg = LeakGuard()
        wg.register(SECRET)
        hosts: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            hosts.append(request.url.host)
            target = "http://evil.test/?k=" + urllib.parse.quote(SECRET, safe="")
            return httpx.Response(302, headers={"Location": target})

        client = httpx.Client(
            transport=httpx.MockTransport(handler),
            event_hooks={"request": [wg.request_hook]},
            follow_redirects=True,
        )
        with pytest.raises(WireLeakError):
            client.get("http://example.com/")
        assert hosts == ["example.com"]

    def test_empty_secret_does_not_block_everything(self) -> None:
        wg = LeakGuard()
        wg.register("")
        client, state = _make_client(wg)
        client.post("http://example.com/api", content="hello")
        assert state["called"]

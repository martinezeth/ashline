from __future__ import annotations

import datetime
import hashlib
import hmac

import httpx

from ashline.verifiers.base import BaseVerifier, _register

_SERVICE = "sts"
_REGION = "us-east-1"
_HOST = "sts.amazonaws.com"
# GovCloud, China and the European Sovereign Cloud have credentials of their own, which the
# standard address does not know. The region is the second part of each name.
_OTHER_HOSTS = (
    "sts.us-gov-west-1.amazonaws.com",
    "sts.cn-north-1.amazonaws.com.cn",
    "sts.eusc-de-east-1.amazonaws.eu",
)
_BODY = "Action=GetCallerIdentity&Version=2011-06-15"


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _get_signature_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _sign(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    return k_signing


def _build_sigv4_headers(
    access_key: str, secret_key: str, host: str, region: str
) -> dict[str, str]:
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    content_type = "application/x-www-form-urlencoded; charset=utf-8"
    payload_hash = hashlib.sha256(_BODY.encode("utf-8")).hexdigest()

    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "content-type;host;x-amz-date"

    canonical_request = "\n".join([
        "POST",
        "/",
        "",
        canonical_headers,
        signed_headers,
        payload_hash,
    ])

    credential_scope = f"{date_stamp}/{region}/{_SERVICE}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    signing_key = _get_signature_key(secret_key, date_stamp, region, _SERVICE)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, "
        f"Signature={signature}"
    )

    return {
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Date": amz_date,
        "Authorization": authorization,
    }


def _parse_aws_key(key: str) -> tuple[str, str]:
    if ":" not in key:
        raise ValueError("AWS key must be in AKID:SECRET format")
    access_key, secret_key = key.split(":", 1)
    return access_key, secret_key


def _ask(
    access_key: str, secret_key: str, client: httpx.Client, host: str, region: str
) -> tuple[str, int | None]:
    resp = client.post(
        f"https://{host}/",
        content=_BODY,
        headers=_build_sigv4_headers(access_key, secret_key, host, region),
    )
    if resp.status_code == 403 and "InvalidClientTokenId" in resp.text:
        return ("revoked", 403)
    return ("live" if resp.status_code == 200 else "unknown", resp.status_code)


@_register
class AWSIAMVerifier(BaseVerifier):
    provider = "aws"
    hosts = (_HOST, *_OTHER_HOSTS)

    @classmethod
    def accepts(cls, key: str) -> bool:
        # Without its session token a live temporary key (ASIA) looks like a dead one.
        return key.startswith("AKIA") and ":" in key

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        access_key, secret_key = _parse_aws_key(key)
        answer = _ask(access_key, secret_key, client, _HOST, _REGION)
        if answer[0] != "revoked":
            return answer
        answers = []
        for host in _OTHER_HOSTS:
            try:
                answers.append(_ask(access_key, secret_key, client, host, host.split(".")[1]))
            except httpx.RequestError:
                answers.append(("unknown", None))
        # Live anywhere is live, and one unclear answer leaves the key unproven.
        for status in ("live", "unknown"):
            for other in answers:
                if other[0] == status:
                    return other
        return answer

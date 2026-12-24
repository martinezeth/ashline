from __future__ import annotations

import datetime
import hashlib
import hmac

import httpx

from ashline.verifiers.base import BaseVerifier, _register

_SERVICE = "sts"
_REGION = "us-east-1"
_HOST = "sts.amazonaws.com"
_ENDPOINT = "https://sts.amazonaws.com/"
_BODY = "Action=GetCallerIdentity&Version=2011-06-15"


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _get_signature_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _sign(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    return k_signing


def _build_sigv4_headers(access_key: str, secret_key: str) -> dict[str, str]:
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    content_type = "application/x-www-form-urlencoded; charset=utf-8"
    payload_hash = hashlib.sha256(_BODY.encode("utf-8")).hexdigest()

    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{_HOST}\n"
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

    credential_scope = f"{date_stamp}/{_REGION}/{_SERVICE}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    signing_key = _get_signature_key(secret_key, date_stamp, _REGION, _SERVICE)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, "
        f"Signature={signature}"
    )

    return {
        "Content-Type": content_type,
        "Host": _HOST,
        "X-Amz-Date": amz_date,
        "Authorization": authorization,
    }


def _parse_aws_key(key: str) -> tuple[str, str]:
    if ":" not in key:
        raise ValueError("AWS key must be in AKID:SECRET format")
    access_key, secret_key = key.split(":", 1)
    return access_key, secret_key


@_register
class AWSIAMVerifier(BaseVerifier):
    provider = "aws"

    @classmethod
    def _check_key(cls, key: str, client: httpx.Client) -> tuple[str, int | None]:
        access_key, secret_key = _parse_aws_key(key)
        if access_key.startswith("ASIA"):
            # Without its session token a live temporary key also gets InvalidClientTokenId.
            return ("unknown", None)
        headers = _build_sigv4_headers(access_key, secret_key)

        resp = client.post(
            _ENDPOINT,
            content=_BODY,
            headers=headers,
        )
        if resp.status_code == 403:
            body_text = resp.text
            if "InvalidClientTokenId" in body_text:
                return ("revoked", 403)
            return ("unknown", 403)
        if resp.status_code == 200:
            return ("live", 200)
        return ("unknown", resp.status_code)

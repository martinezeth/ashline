from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from ashline.scanner import (
    Finding,
    default_env_var,
    env_var_for,
    generate_fingerprint,
    parse_gitleaks_json,
    run_gitleaks,
    sanitize_env_var,
)

RAW_SECRET = "AKIAIOSFODNN7EXAMPLE"
RAW_SECRET_2 = "sk-1234567890abcdef"

SAMPLE_GITLEAKS_JSON = json.dumps([
    {
        "RuleID": "aws-access-key",
        "File": "config.py",
        "StartLine": 10,
        "Secret": RAW_SECRET,
        "Fingerprint": "config.py:aws-access-key:10",
        "Match": f"aws_access_key = '{RAW_SECRET}'",
    },
    {
        "RuleID": "generic-api-key",
        "File": "app.py",
        "StartLine": 5,
        "Secret": RAW_SECRET_2,
        "Fingerprint": "app.py:generic-api-key:5",
        "Match": f"api_key = '{RAW_SECRET_2}'",
    },
])

SALT = b"test-salt-value-1234567890abcdef"


class TestFindingSecretIsolation:
    def _make_finding(self) -> Finding:
        return Finding(
            handle="SEC-001",
            provider="aws",
            file_path="config.py",
            line=10,
            fingerprint="hmac-sha256:abc123",
            raw_value=RAW_SECRET,
        )

    def test_repr_excludes_raw_value(self) -> None:
        f = self._make_finding()
        assert RAW_SECRET not in repr(f)

    def test_str_excludes_raw_value(self) -> None:
        f = self._make_finding()
        assert RAW_SECRET not in str(f)

    def test_to_public_dict_excludes_raw_value(self) -> None:
        f = self._make_finding()
        d = f.to_public_dict()
        assert RAW_SECRET not in json.dumps(d)
        assert "_raw_value" not in d
        assert "raw_value" not in d

    def test_to_public_dict_includes_public_fields(self) -> None:
        f = self._make_finding()
        d = f.to_public_dict()
        assert d["handle"] == "SEC-001"
        assert d["provider"] == "aws"
        assert d["file_path"] == "config.py"
        assert d["line"] == 10
        assert d["fingerprint"] == "hmac-sha256:abc123"

    def test_raw_value_accessible_internally(self) -> None:
        f = self._make_finding()
        assert f._raw_value == RAW_SECRET


class TestFingerprint:
    def test_prefix(self) -> None:
        fp = generate_fingerprint(SALT, "some-secret")
        assert fp.startswith("hmac-sha256:")

    def test_hex_suffix(self) -> None:
        fp = generate_fingerprint(SALT, "some-secret")
        hex_part = fp.split(":", 1)[1]
        assert len(hex_part) == 64
        int(hex_part, 16)

    def test_stable_within_run(self) -> None:
        fp1 = generate_fingerprint(SALT, RAW_SECRET)
        fp2 = generate_fingerprint(SALT, RAW_SECRET)
        assert fp1 == fp2

    def test_differs_across_salts(self) -> None:
        salt2 = b"different-salt-value-9876543210ab"
        fp1 = generate_fingerprint(SALT, RAW_SECRET)
        fp2 = generate_fingerprint(salt2, RAW_SECRET)
        assert fp1 != fp2

    def test_differs_across_values(self) -> None:
        fp1 = generate_fingerprint(SALT, "secret-a")
        fp2 = generate_fingerprint(SALT, "secret-b")
        assert fp1 != fp2


class TestParseGitleaksJson:
    def test_parse_from_string(self) -> None:
        findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        assert len(findings) == 2

    def test_parse_from_list(self) -> None:
        data = json.loads(SAMPLE_GITLEAKS_JSON)
        findings = parse_gitleaks_json(data, salt=SALT)
        assert len(findings) == 2

    def test_handle_assignment(self) -> None:
        findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        assert findings[0].handle == "SEC-001"
        assert findings[1].handle == "SEC-002"

    def test_provider_derivation_strips_suffix(self) -> None:
        findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        by_file = {f.file_path: f for f in findings}
        assert by_file["config.py"].provider == "aws"
        assert by_file["app.py"].provider == "openai"

    def test_provider_derivation_various_suffixes(self) -> None:
        entries = [
            {"RuleID": "github-api-token", "File": "a.py", "StartLine": 1, "Secret": "ghp_xxx"},
            {"RuleID": "stripe-secret-key", "File": "b.py", "StartLine": 2, "Secret": "sk_xxx"},
            {"RuleID": "slack-token", "File": "c.py", "StartLine": 3, "Secret": "xoxb-xxx"},
            {"RuleID": "plain-rule", "File": "d.py", "StartLine": 4, "Secret": "val"},
        ]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "github"
        assert findings[1].provider == "stripe"
        assert findings[2].provider == "slack"
        assert findings[3].provider == "plain-rule"

    def test_custom_salt_determinism(self) -> None:
        findings1 = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        findings2 = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        assert findings1[0].fingerprint == findings2[0].fingerprint
        assert findings1[1].fingerprint == findings2[1].fingerprint

    def test_auto_salt_differs(self) -> None:
        findings1 = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON)
        findings2 = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON)
        assert findings1[0].fingerprint != findings2[0].fingerprint

    def test_raw_value_populated(self) -> None:
        findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        by_file = {f.file_path: f for f in findings}
        assert by_file["config.py"]._raw_value == RAW_SECRET
        assert by_file["app.py"]._raw_value == RAW_SECRET_2

    def test_file_path_and_line(self) -> None:
        findings = parse_gitleaks_json(SAMPLE_GITLEAKS_JSON, salt=SALT)
        assert findings[0].file_path == "app.py"
        assert findings[0].line == 5
        assert findings[1].file_path == "config.py"
        assert findings[1].line == 10

    def test_empty_input(self) -> None:
        assert parse_gitleaks_json("[]", salt=SALT) == []
        assert parse_gitleaks_json([], salt=SALT) == []


class TestProviderFromPrefix:
    def test_github_ghp(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef12"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "github"

    def test_stripe_sk_live(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "sk_live_51H8xYzAbCdEfGhIjKlMnOpQr"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "stripe"

    def test_anthropic_sk_ant(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "sk-ant-api03-abcdef1234567890"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "anthropic"

    def test_openai_sk(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "sk-proj-abc123def456"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "openai"

    def test_slack_xoxb(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "xoxb-123-456-abcdef"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "slack"

    def test_aws_akia(self) -> None:
        entries = [{"RuleID": "generic-api-key", "File": "a.py", "StartLine": 1,
                     "Secret": "AKIAIOSFODNN7EXAMPLE"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "aws"

    def test_stripe_rule_id_maps(self) -> None:
        entries = [{"RuleID": "stripe-access-token", "File": "a.py", "StartLine": 1,
                     "Secret": "sk_live_xyz"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "stripe"

    def test_github_rule_id_maps(self) -> None:
        entries = [{"RuleID": "github-pat", "File": "a.py", "StartLine": 1,
                     "Secret": "ghp_xyz"}]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].provider == "github"


class TestStableHandleOrdering:
    def test_sorted_by_file_then_line(self) -> None:
        entries = [
            {"RuleID": "generic-api-key", "File": "z.py", "StartLine": 5, "Secret": "s1"},
            {"RuleID": "generic-api-key", "File": "a.py", "StartLine": 10, "Secret": "s2"},
            {"RuleID": "generic-api-key", "File": "a.py", "StartLine": 3, "Secret": "s3"},
        ]
        findings = parse_gitleaks_json(entries, salt=SALT)
        assert findings[0].handle == "SEC-001"
        assert findings[0].file_path == "a.py"
        assert findings[0].line == 3
        assert findings[1].handle == "SEC-002"
        assert findings[1].file_path == "a.py"
        assert findings[1].line == 10
        assert findings[2].handle == "SEC-003"
        assert findings[2].file_path == "z.py"
        assert findings[2].line == 5


class TestEnvVarGeneration:
    def test_known_providers(self) -> None:
        assert default_env_var("github") == "GITHUB_TOKEN"
        assert default_env_var("stripe") == "STRIPE_API_KEY"
        assert default_env_var("openai") == "OPENAI_API_KEY"
        assert default_env_var("anthropic") == "ANTHROPIC_API_KEY"
        assert default_env_var("slack") == "SLACK_TOKEN"
        assert default_env_var("aws") == "AWS_SECRET_ACCESS_KEY"

    def test_unknown_provider(self) -> None:
        result = default_env_var("twilio")
        assert result == "TWILIO_API_KEY"

    def test_sanitize_removes_hyphens(self) -> None:
        assert sanitize_env_var("stripe-access_API_KEY") == "STRIPE_ACCESS_API_KEY"

    def test_sanitize_valid_identifier(self) -> None:
        result = sanitize_env_var("my-var!")
        assert result.isidentifier() or (result.replace("_", "a").isalnum() and result[0] != "0")
        assert result == "MY_VAR_"


@pytest.mark.skipif(
    shutil.which("gitleaks") is None
    and not os.path.isfile(os.path.expanduser("~/.local/bin/gitleaks")),
    reason="gitleaks not installed",
)
class TestGitleaksIntegration:
    def test_scan_repo_with_secret(self, tmp_path: pytest.TempPathFactory) -> None:
        repo = tmp_path / "repo"  # type: ignore[operator]
        repo.mkdir()

        subprocess.run(["git", "init", str(repo)], capture_output=True, check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "test@test.com"],
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Test"],
            capture_output=True,
            check=True,
        )

        secret_file = repo / "credentials.py"
        secret_file.write_text(
            'aws_secret_access_key = "wJalrXUtnFEMIKK7MDENGbPxRfiCYzpTCg3lkqUN"\n'
        )

        subprocess.run(
            ["git", "-C", str(repo), "add", "."], capture_output=True, check=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-m", "init"],
            capture_output=True,
            check=True,
        )

        findings = run_gitleaks(str(repo))
        assert len(findings) >= 1
        found = False
        for f in findings:
            if "wJalrXUtnFEMIKK7MDENGbPxRfiCYzpTCg3lkqUN" in f._raw_value:
                found = True
                assert f.handle.startswith("SEC-")
                assert f.fingerprint.startswith("hmac-sha256:")
                assert "wJalrXUtnFEMIKK7MDENGbPxRfiCYzpTCg3lkqUN" not in repr(f)
        assert found

    def test_scan_clean_repo(self, tmp_path: pytest.TempPathFactory) -> None:
        repo = tmp_path / "clean-repo"  # type: ignore[operator]
        repo.mkdir()

        subprocess.run(["git", "init", str(repo)], capture_output=True, check=True)
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.email", "test@test.com"],
            capture_output=True,
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo), "config", "user.name", "Test"],
            capture_output=True,
            check=True,
        )

        readme = repo / "README.md"
        readme.write_text("clean repo\n")
        subprocess.run(
            ["git", "-C", str(repo), "add", "."], capture_output=True, check=True
        )
        subprocess.run(
            ["git", "-C", str(repo), "commit", "-m", "init"],
            capture_output=True,
            check=True,
        )

        findings = run_gitleaks(str(repo))
        assert findings == []

    def test_gitleaks_not_found(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(shutil, "which", lambda _name: None)
        monkeypatch.setattr(os.path, "isfile", lambda _p: False)
        with pytest.raises(RuntimeError, match="gitleaks not found"):
            run_gitleaks("/nonexistent")


class TestAwsAttribution:
    SECRET = "Zq8wJ2mN5vB7xC1kL4pR9tY3uH6gF0dSaEiOoWnM"

    def _entry(self, line: int, secret: str, match: str, rule: str = "generic-api-key") -> dict:
        return {
            "RuleID": rule, "File": "a.py", "StartLine": line, "Secret": secret, "Match": match,
        }

    def test_labelled_secret_key(self) -> None:
        entry = self._entry(1, self.SECRET, f'aws_secret_access_key = "{self.SECRET}"')
        assert parse_gitleaks_json([entry])[0].provider == "aws"

    def test_unlabelled_secret_near_key_id(self) -> None:
        entries = [
            self._entry(1, "AKIAIOSFODNN7EXAMPLE", "", "aws-access-token"),
            self._entry(2, self.SECRET, f'secret = "{self.SECRET}"'),
            self._entry(3, "a1" * 20, 'commit_secret = "..."'),
            self._entry(90, self.SECRET, f'secret = "{self.SECRET}"'),
        ]
        providers = [f.provider for f in parse_gitleaks_json(entries)]
        assert providers == ["aws", "aws", "generic", "generic"]

    def test_key_id_and_secret_get_their_own_env_vars(self) -> None:
        entries = [
            self._entry(1, "AKIAIOSFODNN7EXAMPLE", "", "aws-access-token"),
            self._entry(2, self.SECRET, "aws"),
        ]
        names = [env_var_for(f) for f in parse_gitleaks_json(entries)]
        assert names == ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]

    def test_empty_secret_is_dropped(self) -> None:
        assert parse_gitleaks_json([self._entry(1, "", "")]) == []

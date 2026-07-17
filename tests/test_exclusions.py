"""
Tests for the known non-secret shapes exclusion filter (entropy layer only).

Verifies:
  - Structured strings that are NOT secrets bypass is_high_entropy()
  - Real secrets are still caught (by regex or by entropy, as appropriate)
  - The regex layer is unaffected by exclusions
"""

import pytest

from detector.exclusions import is_excluded_shape
from detector.entropy import is_high_entropy
from detector.scanner import scan_text


# ---------------------------------------------------------------------------
# is_excluded_shape — direct unit tests
# ---------------------------------------------------------------------------

def test_email_is_excluded():
    assert is_excluded_shape("piyushkhari159@gmail.com")


def test_uuid_is_excluded():
    assert is_excluded_shape("550e8400-e29b-41d4-a716-446655440000")


def test_git_sha1_is_excluded():
    assert is_excluded_shape("a40bce548d2c1f678b3cbf55e7c58424c0c7f2e1")


def test_git_sha256_is_excluded():
    assert is_excluded_shape(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_semver_is_excluded():
    assert is_excluded_shape("1.2.3")
    assert is_excluded_shape("v2.0.0-alpha.1")


def test_iso_timestamp_is_excluded():
    assert is_excluded_shape("2024-01-15")
    assert is_excluded_shape("2024-01-15T10:30:00")


def test_url_without_credentials_is_excluded():
    assert is_excluded_shape("https://example.com/api/v1/users")


def test_url_with_credentials_is_not_excluded():
    # mongodb://user:pass@host has @ so it is NOT excluded by URL pattern
    assert not is_excluded_shape("mongodb://user:pass@host/db")


# ---------------------------------------------------------------------------
# is_high_entropy — exclusions applied before entropy check
# ---------------------------------------------------------------------------

def test_email_not_flagged_by_entropy():
    # piyushkhari159@gmail.com entropy ~4.14 > 4.0, but must be excluded
    assert not is_high_entropy("piyushkhari159@gmail.com")


def test_uuid_not_flagged_by_entropy():
    assert not is_high_entropy("550e8400-e29b-41d4-a716-446655440000")


def test_git_sha_not_flagged_by_entropy():
    assert not is_high_entropy("a40bce548d2c1f678b3cbf55e7c58424c0c7f2e1")


def test_random_base64_still_flagged_by_entropy():
    # 40-char random base64 — NOT a known shape; must still be flagged
    rand = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert is_high_entropy(rand)


# ---------------------------------------------------------------------------
# scan_text — integration: regex layer unaffected by exclusions
# ---------------------------------------------------------------------------

def test_aws_key_still_caught_by_regex():
    line = "AWS_ACCESS_KEY_ID=AKIAREALKEYTHISONE12"
    findings = scan_text(line)
    assert findings, "AWS key must be flagged"
    assert findings[0]["method"] in ("regex", "both")


def test_mongodb_uri_with_credentials_caught_by_regex():
    line = "uri = mongodb://user:pass@host/db"
    findings = scan_text(line)
    assert findings, "MongoDB URI with credentials must be flagged"
    assert findings[0]["method"] in ("regex", "both")


def test_email_in_config_not_flagged():
    line = "author_email = piyushkhari159@gmail.com"
    findings = scan_text(line)
    # email must not trigger entropy; regex has no email pattern
    entropy_findings = [f for f in findings if f["method"] == "entropy"]
    assert not entropy_findings, "Email must not be flagged by entropy layer"


# ---------------------------------------------------------------------------
# Word-join exclusion — slash/dot/dash/underscore-joined pure-alpha segments
# ---------------------------------------------------------------------------

def test_word_join_slash_packages_is_excluded():
    # "Flask/PyMongo/python-dotenv" appears in README/docs; not a secret
    assert is_excluded_shape("Flask/PyMongo/python-dotenv")


def test_word_join_dot_java_package_is_excluded():
    # Java/Spring package names use dot separators
    assert is_excluded_shape("com.example.myapp.service.repository")


def test_word_join_slash_source_path_is_excluded():
    # Source-tree path with pure-alpha segments
    assert is_excluded_shape("src/components/ButtonGroup/index")


def test_word_join_dash_chain_is_excluded():
    # Dash-joined word chain (common in CSS class names, package names)
    assert is_excluded_shape("my-long-component-name-that-exceeds-twenty")


def test_word_join_with_digit_segment_is_not_excluded():
    # Any segment containing a digit means this is NOT a pure word-join
    assert not is_excluded_shape("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def test_flask_package_list_not_flagged_by_entropy():
    # Core regression: Flask/PyMongo/python-dotenv must not trigger entropy
    assert not is_high_entropy("Flask/PyMongo/python-dotenv")


def test_aws_secret_key_with_slashes_still_caught():
    # 40-char base64 containing / — must still be blocked (regex or entropy)
    # AWS Secret Key regex: [A-Za-z0-9/+=]{40} with non-base64 boundary chars
    line = 'secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
    findings = scan_text(line)
    blocked = [f for f in findings if f["status"] == "blocked"]
    assert blocked, "40-char base64 AWS secret key containing / must still be flagged"


def test_package_list_in_readme_comment_not_flagged():
    # Real-world README line that previously required a wording workaround
    line = 'pip install -e ".[dashboard]"   # installs CLI deps + Flask/PyMongo/python-dotenv'
    findings = scan_text(line)
    entropy_findings = [f for f in findings if f["method"] == "entropy"]
    assert not entropy_findings, "README comment with package list must not be flagged by entropy"

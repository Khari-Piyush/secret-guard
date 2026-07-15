import pytest
from detector.allowlist import Allowlist, load
from detector.scanner import scan_text


# --- Allowlist class unit tests ---

def test_glob_pattern_matches_file_in_directory():
    al = Allowlist(path_patterns=["tests/*"], value_patterns=set())
    assert al.is_file_ignored("tests/test_fixtures.py") is True


def test_glob_pattern_does_not_match_outside_directory():
    al = Allowlist(path_patterns=["tests/*"], value_patterns=set())
    assert al.is_file_ignored("src/main.py") is False


def test_exact_value_is_ignored():
    al = Allowlist(path_patterns=[], value_patterns={"AKIAIOSFODNN7EXAMPLE"})
    assert al.is_value_ignored("AKIAIOSFODNN7EXAMPLE") is True


def test_unknown_value_is_not_ignored():
    al = Allowlist(path_patterns=[], value_patterns={"AKIAIOSFODNN7EXAMPLE"})
    assert al.is_value_ignored("AKIAREALKEYTHISONE12") is False


# --- scan_text integration with allowlist ---

def test_allowlisted_file_findings_have_status_allowlisted():
    al = Allowlist(path_patterns=["tests/*"], value_patterns=set())
    findings = scan_text(
        "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'",
        filename="tests/fixtures.py",
        allowlist=al,
    )
    assert len(findings) == 1
    assert findings[0]["status"] == "allowlisted"


def test_allowlisted_value_finding_has_status_allowlisted():
    al = Allowlist(path_patterns=[], value_patterns={"AKIAIOSFODNN7EXAMPLE"})
    findings = scan_text(
        "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'",
        filename="config.py",
        allowlist=al,
    )
    assert len(findings) == 1
    assert findings[0]["status"] == "allowlisted"


def test_non_allowlisted_secret_is_blocked():
    al = Allowlist(path_patterns=["tests/*"], value_patterns={"AKIAIOSFODNN7EXAMPLE"})
    findings = scan_text(
        "AWS_ACCESS_KEY_ID = 'AKIAREALKEYTHISONE12'",
        filename="config.py",
        allowlist=al,
    )
    assert len(findings) == 1
    assert findings[0]["status"] == "blocked"


def test_no_allowlist_defaults_to_blocked():
    findings = scan_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'")
    assert findings[0]["status"] == "blocked"


# --- load() reads .secretguardignore from disk ---

def test_load_parses_glob_and_value_entries(tmp_path):
    (tmp_path / ".secretguardignore").write_text(
        "# comment\ntests/*\nAKIAIOSFODNN7EXAMPLE\nyour_api_key_here\n"
    )
    al = load(repo_root=str(tmp_path))
    assert al.is_file_ignored("tests/test_foo.py") is True
    assert al.is_value_ignored("AKIAIOSFODNN7EXAMPLE") is True
    assert al.is_value_ignored("your_api_key_here") is True
    assert al.is_file_ignored("src/app.py") is False


def test_load_missing_file_returns_empty_allowlist(tmp_path):
    al = load(repo_root=str(tmp_path))
    assert al.is_file_ignored("tests/anything.py") is False
    assert al.is_value_ignored("AKIAIOSFODNN7EXAMPLE") is False

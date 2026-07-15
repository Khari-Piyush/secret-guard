# Unit tests for detector/scanner.py: end-to-end scan_text() findings and masking.
from detector.scanner import scan_text, tokenize


def test_scan_detects_aws_key():
    findings = scan_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'", filename="config.py")
    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "AWS Access Key"
    assert finding["file"] == "config.py"
    assert finding["line"] == 1
    assert finding["method"] == "regex"
    assert "AKIAIOSFODNN7EXAMPLE" not in finding["masked_sample"]


def test_scan_clean_line_has_no_findings():
    assert scan_text("userName = 'alice'") == []


def test_scan_multiline_reports_correct_line_number():
    text = "userName = 'alice'\nAWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n"
    findings = scan_text(text)
    assert len(findings) == 1
    assert findings[0]["line"] == 2


def test_tokenize_skips_short_tokens():
    candidates = [tok for _, tok in tokenize("x = 'AKIAIOSFODNN7EXAMPLE'")]
    assert "AKIAIOSFODNN7EXAMPLE" in candidates
    assert "x" not in candidates


def test_masked_sample_never_exposes_full_secret():
    findings = scan_text("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'")
    sample = findings[0]["masked_sample"]
    assert sample.startswith("AK")
    assert sample.endswith("LE")
    assert "*" in sample

# Unit tests for detector/aggregator.py: decide() verdicts and severity() mapping.
from detector.aggregator import decide, severity


def test_regex_hit_only():
    verdict = decide("AKIA...", {"type": "AWS Access Key"}, entropy_high=False)
    assert verdict == {"is_secret": True, "type": "AWS Access Key", "method": "regex"}


def test_entropy_hit_only():
    verdict = decide("randomstring", None, entropy_high=True)
    assert verdict["is_secret"] is True
    assert verdict["type"] == "Generic"
    assert verdict["method"] == "entropy"


def test_regex_and_entropy_both():
    verdict = decide("AKIA...", {"type": "AWS Access Key"}, entropy_high=True)
    assert verdict["method"] == "both"


def test_ml_hit_above_threshold():
    verdict = decide("x", None, entropy_high=False, ml_prob=0.95, threshold=0.8)
    assert verdict["is_secret"] is True
    assert verdict["method"] == "ml"


def test_ml_below_threshold_not_flagged():
    verdict = decide("x", None, entropy_high=False, ml_prob=0.5, threshold=0.8)
    assert verdict["is_secret"] is False
    assert verdict["method"] == "none"


def test_no_signal_is_clean():
    verdict = decide("userName", None, entropy_high=False)
    assert verdict == {"is_secret": False, "type": "Generic", "method": "none"}


def test_severity_critical_for_aws():
    assert severity("AWS Access Key") == "critical"


def test_severity_unknown_type_defaults_to_low():
    assert severity("Some Unknown Type") == "low"

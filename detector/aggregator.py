# Aggregator: decide(...) combines regex + entropy/ML into a verdict, plus severity(secret_type).

SEVERITY = {
    "AWS Access Key": "critical",
    "AWS Secret Key": "critical",
    "DB Connection URI": "critical",
    "GitHub Token": "high",
    "Stripe Key": "high",
    "Google API Key": "high",
    "OpenAI API Key": "high",
    "JWT": "medium",
    "Generic API Key": "medium",
    "Generic": "low",
}


def decide(candidate, regex_result, entropy_high, ml_prob=None, threshold=0.8):
    """Return a verdict dict for one candidate string."""
    ml_hit = ml_prob is not None and ml_prob >= threshold
    is_secret = bool(regex_result) or entropy_high or ml_hit

    if regex_result and (entropy_high or ml_hit):
        method = "both"
    elif regex_result:
        method = "regex"
    elif ml_hit:
        method = "ml"
    elif entropy_high:
        method = "entropy"
    else:
        method = "none"

    return {
        "is_secret": is_secret,
        "type": regex_result["type"] if regex_result else "Generic",
        "method": method,
    }


def severity(secret_type):
    """Return the severity level (low/medium/high/critical) for a secret type."""
    return SEVERITY.get(secret_type, "low")


if __name__ == "__main__":
    aws_verdict = decide("AKIAIOSFODNN7EXAMPLE", {"type": "AWS Access Key"}, entropy_high=False)
    print("AWS key candidate:", aws_verdict, "severity =", severity(aws_verdict["type"]))

    clean_verdict = decide("userName", None, entropy_high=False)
    print("Clean candidate:  ", clean_verdict, "severity =", severity(clean_verdict["type"]))

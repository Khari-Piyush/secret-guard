# Tokenizer / candidate extraction: tokenize(text) and scan_text(text) -> findings.
import re

try:
    from detector import regex_rules
    from detector.aggregator import decide
    from detector.entropy import is_high_entropy, shannon_entropy
except ImportError:  # allows `python detector/scanner.py` direct execution
    import regex_rules
    from aggregator import decide
    from entropy import is_high_entropy, shannon_entropy

_SPLIT_RE = re.compile(r"""[\s"'=,;()\[\]{}]+|:(?!/)""")
_MIN_CANDIDATE_LEN = 8


def tokenize(text):
    """Split text into (line_number, candidate_string) tuples for entropy scoring."""
    candidates = []
    for line_num, line in enumerate(text.splitlines(), start=1):
        for token in _SPLIT_RE.split(line):
            token = token.strip()
            if len(token) >= _MIN_CANDIDATE_LEN:
                candidates.append((line_num, token))
    return candidates


def _mask(value):
    """Mask a candidate so the raw secret value is never stored or printed."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def _matched_secret(line):
    """Return (matched_substring, type) for the first regex pattern hit on line, else (None, None)."""
    for name, pattern in regex_rules.PATTERNS.items():
        found = pattern.search(line)
        if found:
            return found.group(0), name
    return None, None


def scan_text(text, filename="<staged>", allowlist=None):
    """Scan text line-by-line for secrets; returns findings = [{file, line, type, method, masked_sample, status}].

    status is "blocked" for real secrets or "allowlisted" when the file path or candidate value
    matches an entry in the provided Allowlist object.  Callers that block commits should filter
    to findings where status == "blocked".
    """
    file_ignored = allowlist is not None and allowlist.is_file_ignored(filename)

    candidates_by_line = {}
    for line_num, token in tokenize(text):
        candidates_by_line.setdefault(line_num, []).append(token)

    findings = []
    for line_num, line in enumerate(text.splitlines(), start=1):
        line_candidates = candidates_by_line.get(line_num, [])
        regex_result = regex_rules.match(line)
        entropy_high = any(is_high_entropy(tok) for tok in line_candidates)

        verdict = decide(line, regex_result, entropy_high)
        if not verdict["is_secret"]:
            continue

        matched_value, _ = _matched_secret(line)
        if matched_value is None and line_candidates:
            matched_value = max(line_candidates, key=shannon_entropy)
        if not matched_value:
            matched_value = line.strip()

        value_ignored = allowlist is not None and allowlist.is_value_ignored(matched_value)
        status = "allowlisted" if (file_ignored or value_ignored) else "blocked"

        findings.append({
            "file": filename,
            "line": line_num,
            "type": verdict["type"],
            "method": verdict["method"],
            "masked_sample": _mask(matched_value),
            "status": status,
        })
    return findings


if __name__ == "__main__":
    sample_text = (
        "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n"
        "userName = 'alice'\n"
    )

    findings = scan_text(sample_text, filename="config.py")
    print(f"Scanned {len(sample_text.splitlines())} lines, found {len(findings)} secret(s):")
    for f in findings:
        print(" ", f)

    if findings:
        print("\nResult: commit would be BLOCKED.")
    else:
        print("\nResult: commit would be ALLOWED (clean).")

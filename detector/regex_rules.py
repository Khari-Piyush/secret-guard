# Regex pattern library: PATTERNS dict + match(s) for known secret formats (AWS, GitHub, OpenAI, etc.).
import re

PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub Token": re.compile(r"ghp_[0-9A-Za-z]{36}"),
    "OpenAI API Key": re.compile(r"sk-[A-Za-z0-9]{20,}"),
    "Stripe Key": re.compile(r"sk_live_[0-9A-Za-z]{24,}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    "JWT": re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"),
    "DB Connection URI": re.compile(r"(mongodb|postgres|mysql)://[^\s\"']+"),
    "AWS Secret Key": re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
    "Generic API Key": re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+=]{6,}['\"]?"
    ),
}


def match(s):
    """Return {"type": name} for the first pattern that matches s, else None."""
    for name, pattern in PATTERNS.items():
        if pattern.search(s):
            return {"type": name}
    return None


if __name__ == "__main__":
    fake_aws_key = "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'"
    clean_line = "userName = 'alice'"

    print("Fake AWS key line:", fake_aws_key)
    print("  ->", match(fake_aws_key))

    print("Clean line:", clean_line)
    print("  ->", match(clean_line))

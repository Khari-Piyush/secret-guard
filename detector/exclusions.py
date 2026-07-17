"""
Known non-secret shapes that the entropy layer should skip.

These are structured strings that happen to have high character diversity but are
NOT random-purpose secrets: email addresses, UUIDs, git SHAs, semver strings,
ISO timestamps, credential-free URLs, file paths, and word-joined identifiers.

IMPORTANT: these exclusions apply to the entropy layer ONLY.  The regex layer
(detector/regex_rules.py) never consults this module, so a string that matches a
known provider pattern (AWS key, GitHub token, etc.) is still caught by regex
regardless of whether it also looks like one of these shapes.
"""

import re

# ---------------------------------------------------------------------------
# Compiled exclusion patterns
# ---------------------------------------------------------------------------

_EMAIL = re.compile(
    r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
)

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Git SHA-1 (40 hex) or SHA-256 (64 hex) — pure hex digits only
_GIT_SHA = re.compile(
    r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$"
)

# Semver: v1.2.3, 1.2, 1.2.3-alpha.1, 1.2.3+build.42
_SEMVER = re.compile(
    r"^v?\d+\.\d+(\.\d+)?([.\-][a-zA-Z0-9]+)*$"
)

# ISO 8601 timestamps: 2024-01-15, 2024-01-15T10:30, 2024-01-15T10:30:00
_ISO_TIMESTAMP = re.compile(
    r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+\-]\d{2}:\d{2})?)?$"
)

# URL without embedded credentials — must start with http(s):// and contain no @
# The $ anchor prevents matching a prefix of "https://user:pass@host/db"
_URL_NO_CREDS = re.compile(
    r"^https?://[^@\s]+$"
)

# File paths — only exclude strings that clearly begin with a path prefix:
#   • Absolute POSIX: /usr/bin/python  (requires at least two path segments)
#   • Windows absolute: C:\ or C:/
#   • Relative: ./ or ../
# Intentionally no unanchored slash-matching so base64 strings that happen to
# contain / (e.g. AWS secret keys) are never incorrectly excluded.
_FILE_PATH = re.compile(
    r"^/[a-zA-Z0-9_.~\-]+(?:/[a-zA-Z0-9_.~\-]*)+$"  # /usr/bin/python
    r"|^[a-zA-Z]:[/\\]"                                # C:\ or C:/
    r"|^\.{1,2}[/\\]"                                  # ./ or ../
)

# Word-joined identifiers: slash/dot/dash/underscore-separated segments where
# every segment is purely alphabetic (no digits).
#
# Matches: Flask/PyMongo/python-dotenv, src/utils/helpers, com.example.myapp
# Does NOT match: strings where any segment contains a digit (e.g. K7MDENG)
#
# Real secrets virtually always contain digits; word-joined names never do.
# This pattern requires at least two segments so single words (which are too
# short to reach min_len=20 anyway) are irrelevant.
_WORD_JOIN = re.compile(
    r"^[a-zA-Z]+([/.\-_][a-zA-Z]+)+$"
)

_EXCLUSION_PATTERNS = [
    _EMAIL,
    _UUID,
    _GIT_SHA,
    _SEMVER,
    _ISO_TIMESTAMP,
    _URL_NO_CREDS,
    _FILE_PATH,
    _WORD_JOIN,
]


def is_excluded_shape(s: str) -> bool:
    """Return True if s is a known non-secret shape that should skip entropy check."""
    return any(pat.search(s) for pat in _EXCLUSION_PATTERNS)

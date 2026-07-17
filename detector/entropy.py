# Shannon entropy: shannon_entropy(s) and is_high_entropy(s, min_len, cutoff).
import math
from collections import Counter

try:
    from detector.exclusions import is_excluded_shape
except ImportError:
    from exclusions import is_excluded_shape  # type: ignore[import]


def shannon_entropy(s):
    """Return the Shannon entropy of s, in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_high_entropy(s, min_len=20, cutoff=4.0):
    """Flag s as high-entropy (secret-like) if it's long enough and random enough.

    Structured non-secret shapes (email, UUID, git SHA, semver, ISO timestamp,
    credential-free URL, file path) are excluded before the entropy check so
    they never produce false positives.  The regex layer is unaffected.
    """
    if len(s) < min_len:
        return False
    if is_excluded_shape(s):
        return False
    return shannon_entropy(s) > cutoff


if __name__ == "__main__":
    normal_word = "password"
    random_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

    print(f"Normal word: {normal_word!r}")
    print(f"  entropy = {shannon_entropy(normal_word):.3f}  high_entropy = {is_high_entropy(normal_word)}")

    print(f"Random key: {random_key!r}")
    print(f"  entropy = {shannon_entropy(random_key):.3f}  high_entropy = {is_high_entropy(random_key)}")

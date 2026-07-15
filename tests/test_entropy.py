# Unit tests for detector/entropy.py: random keys should score and flag higher than words.
from detector.entropy import is_high_entropy, shannon_entropy


def test_entropy_of_empty_string_is_zero():
    assert shannon_entropy("") == 0.0


def test_random_key_has_higher_entropy_than_a_word():
    random_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert shannon_entropy(random_key) > shannon_entropy("password")


def test_word_is_not_flagged():
    assert is_high_entropy("password") is False


def test_random_key_is_flagged():
    random_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert is_high_entropy(random_key) is True


def test_short_random_string_not_flagged_below_min_len():
    assert is_high_entropy("aB3$xZ", min_len=20) is False

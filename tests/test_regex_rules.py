# Unit tests for detector/regex_rules.py: known secret formats vs. clean code.
from detector.regex_rules import match


def test_aws_access_key_detected():
    assert match("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'") == {"type": "AWS Access Key"}


def test_github_token_detected():
    assert match("ghp_" + "a" * 36) == {"type": "GitHub Token"}


def test_openai_key_detected():
    result = match("sk-" + "a" * 30)
    assert result["type"] == "OpenAI API Key"


def test_jwt_detected():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    assert match(jwt) == {"type": "JWT"}


def test_db_connection_uri_detected():
    assert match("MONGO_URI=mongodb://user:pass@localhost:27017/db") == {"type": "DB Connection URI"}


def test_generic_secret_assignment_detected():
    assert match("api_key = 'abcdef123456'") == {"type": "Generic API Key"}


def test_clean_variable_not_detected():
    assert match("userName = 'alice'") is None


def test_clean_function_call_not_detected():
    assert match("getUserById(id)") is None

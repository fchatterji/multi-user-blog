import pytest

from blog.validators import (
    valid_email,
    valid_username,
    validate_comment_form,
    validate_post_form,
    validate_signup_form,
)


@pytest.mark.parametrize(
    ("name", "ok"),
    [("bob", True), ("a_b-c9", True), ("ab", False), ("x" * 51, False), ("bad name", False)],
)
def test_valid_username(name, ok):
    assert valid_username(name) is ok


@pytest.mark.parametrize(
    ("email", "ok"), [("", True), ("a@b.co", True), ("nope", False), ("a@b", False)]
)
def test_valid_email(email, ok):
    assert valid_email(email) is ok


def test_signup_valid():
    assert validate_signup_form("alice", "secret1", "secret1", "", name_taken=False) == {}


def test_signup_reports_every_error():
    errors = validate_signup_form("a", "p", "p", "bad", name_taken=False)

    assert set(errors) == {"error_username", "error_password", "error_email"}


def test_post_form_subject_length():
    assert validate_post_form("abc", "x") == {}
    assert "error_subject" in validate_post_form("x" * 201, "x")


def test_comment_form_requires_text():
    assert validate_comment_form("hi") == {}
    assert validate_comment_form(" \n ") == {
        "error_content": validate_comment_form("")["error_content"]
    }

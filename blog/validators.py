"""Form validation. Each validator returns a dict of error messages (empty when valid)."""

import re

from blog.auth import check_password

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{3,50}$")
PASSWORD_RE = re.compile(r"^.{3,50}$")
EMAIL_RE = re.compile(r"^[\S]+@[\S]+\.[\S]+$")
SUBJECT_RE = re.compile(r"^.{3,200}$")

SUBJECT_ERROR = "The subject must be between 3 and 200 characters long."
CONTENT_ERROR = "Come on, only one character is required, you can do this!"


def valid_username(username):
    return bool(username and USERNAME_RE.match(username))


def valid_password(password):
    return bool(password and PASSWORD_RE.match(password))


def valid_email(email):
    return not email or bool(EMAIL_RE.match(email))


def valid_subject(subject):
    return bool(subject and SUBJECT_RE.match(subject))


def valid_content(content):
    return bool(content and content.strip())


def validate_signup_form(username, password, verify, email, name_taken):
    errors = {}

    if not valid_username(username):
        errors["error_username"] = "That's not a valid username."
    elif name_taken:
        errors["error_username"] = "This username is already taken."

    if not valid_password(password):
        errors["error_password"] = "That wasn't a valid password."
    elif password != verify:
        errors["error_verify"] = "Your passwords didn't match."

    if not valid_email(email):
        errors["error_email"] = "That's not a valid email."

    return errors


def validate_login_form(user, password):
    """user is the User found for the submitted name, or None."""
    errors = {}

    if user is None:
        errors["error_username"] = "This username doesn't exist."
    elif not valid_password(password) or not check_password(user, password):
        errors["error_password"] = "The password is incorrect."

    return errors


def validate_post_form(subject, content):
    errors = {}

    if not valid_subject(subject):
        errors["error_subject"] = SUBJECT_ERROR
    if not valid_content(content):
        errors["error_content"] = CONTENT_ERROR

    return errors


def validate_comment_form(content):
    return {} if valid_content(content) else {"error_content": CONTENT_ERROR}

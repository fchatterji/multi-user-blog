"""Sessions, password hashing and the login-required decorator."""

import functools

from flask import g, redirect, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from blog.models import User, db


def hash_password(password):
    return generate_password_hash(password)


def check_password(user, password):
    return check_password_hash(user.password_hash, password)


def login_user(user):
    """Start a fresh signed session for this user."""
    session.clear()
    session["user_id"] = user.id


def logout_user():
    session.clear()


def load_current_user():
    """Set g.user from the signed session cookie (None when logged out)."""
    user_id = session.get("user_id")
    g.user = db.session.get(User, user_id) if user_id is not None else None


def login_required(view):
    """Redirect to the login page when nobody is logged in."""

    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("blog.login"))
        return view(**kwargs)

    return wrapped

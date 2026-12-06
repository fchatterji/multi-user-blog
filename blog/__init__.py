"""Multi user blog: a Flask app where users write posts, comment and like."""

import os

from flask import Flask
from flask_wtf.csrf import CSRFProtect

from blog.models import db

csrf = CSRFProtect()


def create_app(test_config=None):
    """Build the Flask app. Settings come from env vars (see .env.example)."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=os.environ.get("DATABASE_URL", "sqlite:///blog.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        # Tokens live as long as the session, so writing a long post doesn't expire the form.
        WTF_CSRF_TIME_LIMIT=None,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set. Copy .env.example to .env and set a value.")

    os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)
    csrf.init_app(app)

    from blog import views

    app.register_blueprint(views.bp)

    with app.app_context():
        db.create_all()

    return app

import re
from functools import partial

import pytest
from werkzeug.security import generate_password_hash

from blog import create_app
from blog.models import db

CSRF_META = re.compile(r'<meta name="csrf-token" content="([^"]+)">')


@pytest.fixture(autouse=True)
def fast_password_hashing(monkeypatch):
    """scrypt (the production default) takes ~1 s per hash; tests use cheap pbkdf2."""
    monkeypatch.setattr(
        "blog.auth.generate_password_hash",
        partial(generate_password_hash, method="pbkdf2:sha256:1000"),
    )


@pytest.fixture
def app(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-secret",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
        }
    )
    yield app
    with app.app_context():
        db.engine.dispose()


class BlogClient:
    """Test client wrapper that sends a valid CSRF token with every POST."""

    def __init__(self, client):
        self.client = client

    def get(self, url, **kwargs):
        return self.client.get(url, **kwargs)

    def csrf_token(self):
        return CSRF_META.search(self.client.get("/").get_data(as_text=True)).group(1)

    def post(self, url, data=None, **kwargs):
        data = dict(data or {}, csrf_token=self.csrf_token())
        return self.client.post(url, data=data, **kwargs)

    def register(self, name, password="secret1", verify=None, email=""):
        return self.post(
            "/blog/register",
            {"name": name, "password": password, "verify": verify or password, "email": email},
        )

    def login(self, name, password="secret1"):
        return self.post("/blog/login", {"name": name, "password": password})

    def logout(self):
        return self.post("/blog/logout")

    def create_post(self, subject="My first post", content="<p>Hello world</p>"):
        return self.post("/blog/create", {"subject": subject, "content": content})

    def home(self):
        return self.get("/").get_data(as_text=True)


@pytest.fixture
def client(app):
    return BlogClient(app.test_client())


@pytest.fixture
def other_client(app):
    """A second browser, for a second user."""
    return BlogClient(app.test_client())


@pytest.fixture
def alice(client):
    client.register("alice")
    return client


@pytest.fixture
def bob(other_client):
    other_client.register("bob")
    return other_client


@pytest.fixture
def alice_post(app, alice):
    from blog.models import Post

    alice.create_post()
    with app.app_context():
        return db.session.scalars(db.select(Post)).one().id

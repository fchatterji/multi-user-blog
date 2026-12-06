import pytest

from blog import create_app
from blog.models import User, db


def test_register_logs_in_and_hashes_password(app, client):
    response = client.register("alice", password="hunter22", email="a@example.com")

    assert response.status_code == 302
    assert response.location == "/blog/"
    assert "Welcome, alice" in client.home()
    with app.app_context():
        user = db.session.scalars(db.select(User)).one()
        assert user.email == "a@example.com"
        assert "hunter22" not in user.password_hash
        assert user.password_hash.startswith(("scrypt:", "pbkdf2:"))


@pytest.mark.parametrize(
    ("form", "message"),
    [
        ({"name": "al"}, "That&#39;s not a valid username."),
        ({"name": "bad name!"}, "That&#39;s not a valid username."),
        ({"password": "pw"}, "That wasn&#39;t a valid password."),
        ({"verify": "different"}, "Your passwords didn&#39;t match."),
        ({"email": "not-an-email"}, "That&#39;s not a valid email."),
    ],
)
def test_register_rejects_invalid_input(app, client, form, message):
    data = {"name": "alice", "password": "secret1", "verify": "secret1", "email": ""} | form
    response = client.post("/blog/register", data)

    assert response.status_code == 200
    assert message in response.get_data(as_text=True)
    with app.app_context():
        assert db.session.scalars(db.select(User)).all() == []


def test_register_rejects_taken_username(client, other_client):
    client.register("alice")
    response = other_client.register("alice")

    assert "This username is already taken." in response.get_data(as_text=True)


def test_login_with_correct_password(client, other_client):
    client.register("alice")
    response = other_client.login("alice")

    assert response.status_code == 302
    assert "Welcome, alice" in other_client.home()


def test_login_with_wrong_password(client, other_client):
    client.register("alice")
    response = other_client.login("alice", password="wrong-password")

    assert "The password is incorrect." in response.get_data(as_text=True)
    assert "Welcome" not in other_client.home()


def test_login_unknown_user(client):
    response = client.login("nobody")

    assert "This username doesn&#39;t exist." in response.get_data(as_text=True)


def test_logout_clears_session(alice):
    response = alice.logout()

    assert response.status_code == 302
    assert "Welcome" not in alice.home()
    assert "Log in" in alice.home()


def test_logout_requires_post(alice):
    assert alice.get("/blog/logout").status_code == 405


def test_session_forged_with_another_key_is_ignored(app, alice, tmp_path):
    other_app = create_app(
        {"SECRET_KEY": "attacker-key", "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'x.db'}"}
    )
    forger = other_app.test_client()
    with forger.session_transaction() as sess:
        sess["user_id"] = 1

    attacker = app.test_client()
    attacker.set_cookie("session", forger.get_cookie("session").value)

    assert "Welcome" not in attacker.get("/").get_data(as_text=True)


def test_session_cookie_is_httponly_and_samesite(client):
    response = client.register("alice")
    cookie = response.headers["Set-Cookie"]

    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_missing_secret_key_fails_fast(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)

    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({"SQLALCHEMY_DATABASE_URI": "sqlite://"})


def test_production_hash_is_scrypt(monkeypatch):
    monkeypatch.undo()
    from blog.auth import check_password, hash_password

    hashed = hash_password("hunter22")

    assert hashed.startswith("scrypt:")
    assert check_password(User(password_hash=hashed), "hunter22")

import pytest


@pytest.mark.parametrize(
    "url",
    [
        "/blog/register",
        "/blog/login",
        "/blog/logout",
        "/blog/create",
        "/blog/delete/1",
        "/blog/comment/create/1",
        "/blog/comment/delete/1",
        "/blog/like",
    ],
)
def test_post_without_csrf_token_is_rejected(alice, alice_post, url):
    response = alice.client.post(url, data={"subject": "Sneaky", "content": "x", "post_id": 1})

    assert response.status_code == 400


def test_post_with_wrong_csrf_token_is_rejected(alice):
    response = alice.client.post(
        "/blog/create", data={"subject": "Sneaky", "content": "x", "csrf_token": "forged"}
    )

    assert response.status_code == 400
    assert "Sneaky" not in alice.home()


def test_like_accepts_csrf_header(alice_post, bob):
    response = bob.client.post(
        "/blog/like", data={"post_id": alice_post}, headers={"X-CSRFToken": bob.csrf_token()}
    )

    assert response.status_code == 200

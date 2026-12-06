def test_like_and_unlike(alice_post, bob):
    first = bob.post("/blog/like", {"post_id": alice_post})
    assert first.get_json() == {"likes": 1, "is_liked": True}
    assert 'class="btn btn-lg pull-right btn-info"' in bob.home()

    second = bob.post("/blog/like", {"post_id": alice_post})
    assert second.get_json() == {"likes": 0, "is_liked": False}


def test_likes_count_across_users(app, alice_post, bob):
    from conftest import BlogClient

    carol = BlogClient(app.test_client())
    carol.register("carol")

    bob.post("/blog/like", {"post_id": alice_post})
    response = carol.post("/blog/like", {"post_id": alice_post})

    assert response.get_json() == {"likes": 2, "is_liked": True}


def test_cannot_like_own_post(alice, alice_post):
    response = alice.post("/blog/like", {"post_id": alice_post})

    assert response.status_code == 403
    assert "like_button_" not in alice.home()


def test_like_requires_login(alice_post, other_client):
    response = other_client.post("/blog/like", {"post_id": alice_post})

    assert response.location == "/blog/login"


def test_like_bad_requests(bob):
    assert bob.post("/blog/like", {}).status_code == 400
    assert bob.post("/blog/like", {"post_id": "abc"}).status_code == 400
    assert bob.post("/blog/like", {"post_id": 999}).status_code == 404

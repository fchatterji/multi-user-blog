from blog.models import Comment, Post, db


def _post(app):
    with app.app_context():
        return db.session.scalars(db.select(Post)).one_or_none()


def test_only_author_sees_edit_and_delete(alice, alice_post, bob):
    assert f"/blog/update/{alice_post}" in alice.home()
    assert f"/blog/update/{alice_post}" not in bob.home()
    assert f"like_button_{alice_post}" in bob.home()


def test_other_user_cannot_edit_post(app, alice_post, bob):
    assert bob.get(f"/blog/update/{alice_post}").location == "/blog/"

    response = bob.post(f"/blog/update/{alice_post}", {"subject": "Hacked", "content": "x"})

    assert response.location == "/blog/"
    assert _post(app).subject == "My first post"


def test_other_user_cannot_delete_post(app, alice_post, bob):
    response = bob.post(f"/blog/delete/{alice_post}")

    assert response.location == "/blog/"
    assert _post(app) is not None


def test_anonymous_cannot_edit_or_delete(app, alice_post, other_client):
    assert other_client.get(f"/blog/update/{alice_post}").location == "/blog/login"
    assert other_client.post(f"/blog/delete/{alice_post}").location == "/blog/login"
    assert _post(app) is not None


def test_other_user_cannot_edit_or_delete_comment(app, alice, alice_post, bob):
    alice.post(f"/blog/comment/create/{alice_post}", {"content": "Mine"})
    with app.app_context():
        comment_id = db.session.scalars(db.select(Comment.id)).one()

    assert f"/blog/comment/update/{comment_id}" not in bob.home()
    assert bob.get(f"/blog/comment/update/{comment_id}").location == "/blog/"
    bob.post(f"/blog/comment/update/{comment_id}", {"content": "Hacked"})
    bob.post(f"/blog/comment/delete/{comment_id}")

    with app.app_context():
        assert db.session.get(Comment, comment_id).content == "Mine"

from blog.models import Comment, db


def _comments(app):
    with app.app_context():
        return [(c.author.name, c.content) for c in db.session.scalars(db.select(Comment))]


def _comment_id(app):
    with app.app_context():
        return db.session.scalars(db.select(Comment.id)).one()


def test_comment_on_post(app, alice_post, bob):
    response = bob.post(f"/blog/comment/create/{alice_post}", {"content": "Nice post"})

    assert response.status_code == 302
    assert _comments(app) == [("bob", "Nice post")]
    assert "Nice post" in bob.home()


def test_comment_requires_login(app, alice_post, client):
    client.logout()
    response = client.post(f"/blog/comment/create/{alice_post}", {"content": "Anon"})

    assert response.location == "/blog/login"
    assert _comments(app) == []


def test_empty_comment_is_ignored(app, alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "   "})

    assert _comments(app) == []


def test_comment_html_is_escaped(alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "<b>bold</b>"})

    assert "&lt;b&gt;bold&lt;/b&gt;" in bob.home()


def test_comments_show_oldest_first(alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "First comment"})
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "Second comment"})
    page = bob.home()

    assert page.index("First comment") < page.index("Second comment")


def test_author_can_update_comment(app, alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "Typo"})
    comment_id = _comment_id(app)

    assert "Typo" in bob.get(f"/blog/comment/update/{comment_id}").get_data(as_text=True)
    bob.post(f"/blog/comment/update/{comment_id}", {"content": "Fixed"})

    assert _comments(app) == [("bob", "Fixed")]


def test_update_comment_rejects_empty(app, alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "Keep me"})
    response = bob.post(f"/blog/comment/update/{_comment_id(app)}", {"content": ""})

    assert "only one character is required" in response.get_data(as_text=True)
    assert _comments(app) == [("bob", "Keep me")]


def test_author_can_delete_comment(app, alice_post, bob):
    bob.post(f"/blog/comment/create/{alice_post}", {"content": "Bye"})
    response = bob.post(f"/blog/comment/delete/{_comment_id(app)}")

    assert response.status_code == 302
    assert _comments(app) == []

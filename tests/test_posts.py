from blog.models import Comment, Post, db


def _posts(app):
    with app.app_context():
        return db.session.scalars(db.select(Post).order_by(Post.id)).all()


def test_home_lists_posts_for_anonymous_visitors(alice_post, other_client):
    page = other_client.home()

    assert "My first post" in page
    assert "<p>Hello world</p>" in page
    assert 'by <a href="#">alice</a>' in page


def test_create_requires_login(client):
    response = client.get("/blog/create")

    assert response.status_code == 302
    assert response.location == "/blog/login"
    assert client.post("/blog/create", {"subject": "Hi there", "content": "x"}).status_code == 302


def test_create_post(app, alice):
    response = alice.create_post(subject="A subject", content="<p>Body</p>")

    assert response.status_code == 302
    [post] = _posts(app)
    assert (post.subject, post.content) == ("A subject", "<p>Body</p>")


def test_create_post_validation_keeps_input(app, alice):
    response = alice.create_post(subject="ab", content="")
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "The subject must be between 3 and 200 characters long." in page
    assert "only one character is required" in page
    assert 'value="ab"' in page
    assert _posts(app) == []


def test_post_html_is_sanitized(app, alice):
    alice.create_post(
        content='<p style="text-align: center; position: fixed">ok</p>'
        '<script>alert(1)</script><img src="x.png" onerror="alert(2)">'
        '<a href="javascript:alert(3)">link</a>'
    )
    [post] = _posts(app)

    assert "<script" not in post.content
    assert "onerror" not in post.content
    assert "javascript:" not in post.content
    assert "position" not in post.content
    assert "text-align" in post.content


def test_post_subject_is_escaped(alice):
    alice.create_post(subject="<script>alert(1)</script>")

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in alice.home()


def test_posts_are_newest_first(alice):
    alice.create_post(subject="Older post")
    alice.create_post(subject="Newer post")
    page = alice.home()

    assert page.index("Newer post") < page.index("Older post")


def test_author_can_update_post(app, alice, alice_post):
    page = alice.get(f"/blog/update/{alice_post}").get_data(as_text=True)
    assert 'value="My first post"' in page

    response = alice.post(
        f"/blog/update/{alice_post}", {"subject": "Edited", "content": "<p>New</p>"}
    )

    assert response.status_code == 302
    [post] = _posts(app)
    assert (post.subject, post.content) == ("Edited", "<p>New</p>")


def test_update_post_validation(app, alice, alice_post):
    response = alice.post(f"/blog/update/{alice_post}", {"subject": "x", "content": "y"})

    assert "The subject must be between 3 and 200" in response.get_data(as_text=True)
    assert _posts(app)[0].subject == "My first post"


def test_author_can_delete_post_and_its_comments(app, alice, alice_post):
    alice.post(f"/blog/comment/create/{alice_post}", {"content": "A comment"})
    response = alice.post(f"/blog/delete/{alice_post}")

    assert response.status_code == 302
    assert _posts(app) == []
    with app.app_context():
        assert db.session.scalars(db.select(Comment)).all() == []


def test_delete_requires_post_method(alice, alice_post):
    assert alice.get(f"/blog/delete/{alice_post}").status_code == 405


def test_missing_post_is_404(alice):
    assert alice.get("/blog/update/999").status_code == 404
    assert alice.post("/blog/delete/999").status_code == 404
    assert alice.post("/blog/comment/create/999", {"content": "hi"}).status_code == 404


def test_blog_urls_all_show_home(alice_post, client):
    for url in ("/", "/blog", "/blog/"):
        assert "My first post" in client.get(url).get_data(as_text=True)

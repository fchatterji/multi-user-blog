"""Routes. URLs match the original webapp2 app; state changes are POST + CSRF."""

from flask import Blueprint, abort, g, jsonify, redirect, render_template, request, url_for
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from blog.auth import hash_password, load_current_user, login_required, login_user, logout_user
from blog.models import Comment, Post, User, db
from blog.sanitize import clean_html
from blog.validators import (
    validate_comment_form,
    validate_login_form,
    validate_post_form,
    validate_signup_form,
)

bp = Blueprint("blog", __name__)


@bp.before_app_request
def _load_user():
    load_current_user()


@bp.app_context_processor
def _inject_user():
    return {"user": g.get("user")}


def _home():
    return redirect(url_for("blog.home"))


def _user_by_name(name):
    return db.session.scalar(select(User).where(User.name == name))


def _owned_or_none(model, object_id):
    """Fetch an object (404 if missing); None if the current user isn't its author."""
    obj = db.get_or_404(model, object_id)
    return obj if obj.author_id == g.user.id else None


@bp.route("/")
@bp.route("/blog")
@bp.route("/blog/")
def home():
    posts = db.session.scalars(select(Post).order_by(Post.created.desc(), Post.id.desc())).all()
    return render_template("index.html", posts=posts)


@bp.route("/blog/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", errors={})

    name = request.form.get("name", "")
    password = request.form.get("password", "")
    email = request.form.get("email", "")
    errors = validate_signup_form(
        name,
        password,
        request.form.get("verify", ""),
        email,
        name_taken=_user_by_name(name) is not None,
    )

    if not errors:
        user = User(name=name, password_hash=hash_password(password), email=email or None)
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            errors["error_username"] = "This username is already taken."
        else:
            login_user(user)
            return _home()

    return render_template("register.html", name=name, email=email, errors=errors)


@bp.route("/blog/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", errors={})

    name = request.form.get("name", "")
    user = _user_by_name(name)
    errors = validate_login_form(user, request.form.get("password", ""))

    if not errors:
        login_user(user)
        return _home()

    return render_template("login.html", name=name, errors=errors)


@bp.route("/blog/logout", methods=["POST"])
def logout():
    logout_user()
    return _home()


@bp.route("/blog/create", methods=["GET", "POST"])
@login_required
def create_post():
    if request.method == "GET":
        return render_template("create_post.html", errors={})

    subject = request.form.get("subject", "")
    content = clean_html(request.form.get("content", ""))
    errors = validate_post_form(subject, content)

    if not errors:
        db.session.add(Post(subject=subject, content=content, author=g.user))
        db.session.commit()
        return _home()

    return render_template("create_post.html", subject=subject, content=content, errors=errors)


@bp.route("/blog/update/<int:post_id>", methods=["GET", "POST"])
@login_required
def update_post(post_id):
    post = _owned_or_none(Post, post_id)
    if post is None:
        return _home()
    if request.method == "GET":
        return render_template("update_post.html", post=post, errors={})

    subject = request.form.get("subject", "")
    content = clean_html(request.form.get("content", ""))
    errors = validate_post_form(subject, content)

    if not errors:
        post.subject = subject
        post.content = content
        db.session.commit()
        return _home()

    return render_template("update_post.html", post=post, errors=errors)


@bp.route("/blog/delete/<int:post_id>", methods=["POST"])
@login_required
def delete_post(post_id):
    post = _owned_or_none(Post, post_id)
    if post is not None:
        db.session.delete(post)
        db.session.commit()
    return _home()


@bp.route("/blog/comment/create/<int:post_id>", methods=["POST"])
@login_required
def create_comment(post_id):
    post = db.get_or_404(Post, post_id)
    content = request.form.get("content", "")

    if not validate_comment_form(content):
        db.session.add(Comment(content=content, author=g.user, post=post))
        db.session.commit()

    return _home()


@bp.route("/blog/comment/update/<int:comment_id>", methods=["GET", "POST"])
@login_required
def update_comment(comment_id):
    comment = _owned_or_none(Comment, comment_id)
    if comment is None:
        return _home()
    if request.method == "GET":
        return render_template("update_comment.html", comment=comment, errors={})

    content = request.form.get("content", "")
    errors = validate_comment_form(content)

    if not errors:
        comment.content = content
        db.session.commit()
        return _home()

    return render_template("update_comment.html", comment=comment, errors=errors)


@bp.route("/blog/comment/delete/<int:comment_id>", methods=["POST"])
@login_required
def delete_comment(comment_id):
    comment = _owned_or_none(Comment, comment_id)
    if comment is not None:
        db.session.delete(comment)
        db.session.commit()
    return _home()


@bp.route("/blog/like", methods=["POST"])
@login_required
def like():
    """Toggle the current user's like on a post; answers JSON for base.js."""
    post_id = request.form.get("post_id", type=int)
    if post_id is None:
        abort(400)
    post = db.get_or_404(Post, post_id)
    if post.author_id == g.user.id:
        return jsonify(error="You can't like your own post."), 403

    is_liked = g.user not in post.liked_by
    if is_liked:
        post.liked_by.append(g.user)
    else:
        post.liked_by.remove(g.user)
    db.session.commit()

    return jsonify(likes=post.likes, is_liked=is_liked)

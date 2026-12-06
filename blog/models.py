"""Database models: users, posts, comments and likes (SQLite via SQLAlchemy)."""

from datetime import UTC, datetime

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import Column, ForeignKey, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


db = SQLAlchemy(model_class=Base)


def _now():
    return datetime.now(UTC)


likes = db.Table(
    "likes",
    Column("user_id", ForeignKey("user.id", ondelete="CASCADE"), primary_key=True),
    Column("post_id", ForeignKey("post.id", ondelete="CASCADE"), primary_key=True),
)


class User(db.Model):
    """A user. Only a werkzeug password hash is stored."""

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255))


class Post(db.Model):
    """A blog post. Content is sanitized HTML from the TinyMCE editor."""

    id: Mapped[int] = mapped_column(primary_key=True)
    subject: Mapped[str] = mapped_column(String(200))
    content: Mapped[str] = mapped_column(Text)
    author_id: Mapped[int] = mapped_column(ForeignKey("user.id"))
    created: Mapped[datetime] = mapped_column(default=_now)
    last_modified: Mapped[datetime] = mapped_column(default=_now, onupdate=_now)

    author: Mapped[User] = relationship()
    comments: Mapped[list["Comment"]] = relationship(
        back_populates="post", cascade="all, delete-orphan", order_by="Comment.id"
    )
    liked_by: Mapped[list[User]] = relationship(secondary=likes)

    @property
    def likes(self):
        return len(self.liked_by)


class Comment(db.Model):
    """A plain-text comment on a post."""

    id: Mapped[int] = mapped_column(primary_key=True)
    content: Mapped[str] = mapped_column(Text)
    author_id: Mapped[int] = mapped_column(ForeignKey("user.id"))
    post_id: Mapped[int] = mapped_column(ForeignKey("post.id"))
    created: Mapped[datetime] = mapped_column(default=_now)
    last_modified: Mapped[datetime] = mapped_column(default=_now, onupdate=_now)

    author: Mapped[User] = relationship()
    post: Mapped[Post] = relationship(back_populates="comments")

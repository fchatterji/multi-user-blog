# Multi user blog

A small blog where multiple users can sign up, write posts, comment on posts and like other people's posts.

## Status
Done. Originally a 2016 Udacity Full Stack Nanodegree project on Google App Engine (Python 2); revived in 2026 as a local Flask app on Python 3.12 with the same pages and look.

## Quick start
```powershell
uv sync
Copy-Item .env.example .env
# put a random value in SECRET_KEY:
uv run python -c "import secrets; print(secrets.token_hex(32))"
uv run flask --app blog run --port 5000
```
Then open http://127.0.0.1:5000/. The SQLite database is created at `instance/blog.db` on first start.

## Usage
- **Home** (`/`, `/blog/`): every post, newest first, with its comments.
- **Sign up / Log in** (`/blog/register`, `/blog/login`); **Logout** in the nav bar.
- **Write a post** (`/blog/create`): subject (3-200 chars) and rich text content (TinyMCE editor).
- On your own posts and comments: **Edit** and **Delete**.
- On other users' posts: the thumbs-up button likes / unlikes (AJAX, `POST /blog/like`).

Settings come from env vars (see `.env.example`): `SECRET_KEY` (required), `DATABASE_URL`, `SESSION_COOKIE_SECURE`.

## Project structure
```
blog/
  __init__.py     create_app(): config from env, DB, CSRF, blueprint
  models.py       SQLAlchemy models: User, Post, Comment, likes table
  auth.py         password hashing, signed-session login, login_required
  validators.py   form validation (same rules and messages as the original)
  sanitize.py     nh3 allowlist for TinyMCE post HTML
  views.py        all routes (same URLs as the original app)
  templates/      Jinja2 pages (Bootstrap 3 blog theme)
  static/         base.css, base.js (like button), user icon, favicon
tests/            pytest suite (auth, CSRF, posts, comments, likes, permissions)
```

## Development
```powershell
uv run pytest                 # 70 tests
uv run ruff check .           # lint
uv run ruff format .          # format
```
Tests use a temporary SQLite file per test and Flask's test client, with CSRF enabled. CI (`.github/workflows/ci.yml`) runs lint and tests on push and pull requests.

## Notes
What was broken in 2016 code, and what replaced it:
- **Didn't run any more**: Google App Engine's `python27` runtime, `webapp2` and NDB are shut down. Replaced by Flask 3, Flask-SQLAlchemy with SQLite, and a local `flask run`; `app.yaml` / `index.yaml` are gone. The old appspot URL no longer serves the app.
- **TinyMCE CDN shut down**: `cdn.tinymce.com/4` now only shows a shutdown banner. Now TinyMCE 6 (MIT) from jsDelivr. Bootstrap 3.3.6 → 3.4.1 and jQuery 3.1.0 → 3.7.1 (security fixes, same look), all with SRI hashes.
- **Login was broken**: the session cookie (`name,hmac`) was read back without splitting or checking the HMAC, so the user lookup never matched. Now Flask's signed session holds only the user id, signed with `SECRET_KEY` from env (HttpOnly, SameSite=Lax).
- **Weak auth**: hardcoded HMAC key `'secret'`, passwords as SHA-256 with a salt computed once at import (so every user shared it). Now werkzeug `scrypt` hashes.
- **No CSRF protection** and delete/logout via plain GET links. Now Flask-WTF CSRF on every POST (header token for the like AJAX call); delete and logout are POST forms styled like the old links.
- **Stored XSS**: post subject and content were rendered with `|safe`. Subjects are now escaped; post HTML is cleaned with `nh3` on save.
- **Missing checks**: authors could like their own posts through the API; empty comments were accepted. Both are rejected now.
- Post/comment URLs use integer ids instead of NDB urlsafe keys; old data was not migrated (it lived in the dead GAE datastore).

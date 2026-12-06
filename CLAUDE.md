# Multi user blog

Multi-user blog (posts, comments, likes) revived from a 2016 GAE/webapp2 app. Stack: Python 3.12, Flask 3, Flask-SQLAlchemy (SQLite), Flask-WTF CSRF, nh3, Jinja2 + Bootstrap 3 from CDN, uv.

## Commands
- Install: `uv sync`, then `Copy-Item .env.example .env` and set `SECRET_KEY`
- Run / dev server: `uv run flask --app blog run --port 5000` (Flask never opens a browser; DB at `instance/blog.db`)
- Test: `uv run pytest`
- Lint / format: `uv run ruff check .` and `uv run ruff format .`

## Architecture
- `blog/__init__.py` `create_app(test_config)`: reads env (`SECRET_KEY` required, `DATABASE_URL`, `SESSION_COOKIE_SECURE`), inits `db` and `CSRFProtect`, registers the `blog` blueprint, runs `db.create_all()`.
- `blog/views.py`: every route. `before_app_request` loads `g.user` from the session; a context processor exposes it to templates as `user`. Non-authors hitting edit/delete are redirected home; missing objects 404.
- `blog/auth.py`: werkzeug scrypt hashing, `login_user` (clears session, stores `user_id`), `login_required`.
- `blog/validators.py`: pure functions returning `{error_key: message}`; keys match the `errors[...]` lookups in templates.
- `blog/sanitize.py`: `clean_html` for post content (TinyMCE HTML) before it is stored; templates render it with `|safe`.
- `blog/models.py`: `User`, `Post` (`liked_by` via `likes` table, `likes` property), `Comment` (cascade-deleted with the post).
- `blog/static/js/base.js`: like button AJAX, sends the CSRF token from the `csrf-token` meta tag.

## Conventions
- ruff (line length 100), formatting in its own commit.
- URLs stay as in the original app (`/blog/...`); state-changing routes are POST only.
- Every form includes `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`.
- Keep the original Bootstrap 3 look; CSS changes go in `blog/static/css/base.css`.
- Tests use `tests/conftest.py` `BlogClient` (adds CSRF tokens) and fixtures `alice`, `bob`, `alice_post`.

## Rules
- Never commit `.env`, `instance/` or `*.db`.
- Never render user HTML with `|safe` unless it went through `clean_html`.
- Don't disable CSRF in tests or app config.
- Public repo. Commit on the default branch (`master`) and push.

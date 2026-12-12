# CommunityFix

Residents often have no visible way to report broken roads, water leaks or uncollected waste,
or to see whether anyone is acting. CommunityFix lets people report problems, upvote the
urgent ones and follow their status.

**Stack:** Python, Flask, SQLAlchemy, PostgreSQL (SQLite locally), vanilla JavaScript.

## Features
- Accounts with hashed passwords, and an admin role for updating status
- Report, search, filter, sort and upvote issues (one vote per person)
- CSRF tokens, login rate limiting, Content Security Policy, safe DOM rendering

## Run locally
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
python app.py          # http://127.0.0.1:5000
pytest
```

## Deploy
Create a Blueprint on Render from this repo and set `DATABASE_URL` (a PostgreSQL connection
string), `ADMIN_EMAIL` and `ADMIN_PASSWORD` (8+ characters).

## Known limitations
No password reset, email verification or photo uploads. Rate limiting is per process and
the list shows the latest 200 reports (sorting by votes applies within those).

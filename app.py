"""CommunityFix: report and track local problems (potholes, water leaks, waste...)."""
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, jsonify, request, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

CATEGORIES = ("Roads", "Water", "Electricity", "Waste", "Safety", "Other")
STATUSES = ("open", "in_progress", "resolved")
db = SQLAlchemy()


def now():
    return datetime.now(timezone.utc)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(60), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)


class Issue(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(1000), nullable=False)
    category = db.Column(db.String(20), nullable=False)
    location = db.Column(db.String(120), nullable=False)
    status = db.Column(db.String(20), default="open", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=now, nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    author = db.relationship(User)
    votes = db.relationship("Vote", cascade="all, delete-orphan")


class Vote(db.Model):
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    issue_id = db.Column(db.Integer, db.ForeignKey("issue.id"), primary_key=True)


def error(message, code=400):
    return jsonify(error=message), code


def current_user():
    uid = session.get("uid")
    return db.session.get(User, uid) if uid else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return error("Please log in first.", 401)
        return view(user, *args, **kwargs)
    return wrapped


def fields(*names):
    data = request.get_json(silent=True)
    data = data if isinstance(data, dict) else {}
    return [str(data.get(n) or "").strip() for n in names]


def serialize(issue, user):
    return {
        "id": issue.id, "title": issue.title, "description": issue.description,
        "category": issue.category, "location": issue.location, "status": issue.status,
        "created_at": issue.created_at.date().isoformat(), "author": issue.author.name,
        "votes": len(issue.votes),
        "voted": bool(user) and any(v.user_id == user.id for v in issue.votes),
        "can_delete": bool(user) and (user.is_admin or user.id == issue.author_id),
    }


def create_app(config=None):
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    url = os.environ.get("DATABASE_URL", "sqlite:///communityfix.db")
    # Hosts give postgres:// or postgresql://; SQLAlchemy needs the driver named.
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            url = "postgresql+psycopg://" + url[len(prefix):]
    production = bool(os.environ.get("RENDER"))
    secret = os.environ.get("SECRET_KEY")
    if production and not secret:
        raise RuntimeError("SECRET_KEY must be set in production")
    if production and not os.environ.get("DATABASE_URL"):
        raise RuntimeError("DATABASE_URL must be set in production, or data is lost on restart")
    app.config.update(
        SQLALCHEMY_DATABASE_URI=url,
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True},
        SECRET_KEY=secret or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=production,
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    app.config.update(config or {})
    db.init_app(app)
    attempts = defaultdict(deque)  # per process; use Redis if you ever scale out

    @app.before_request
    def csrf_protect():
        if request.method in ("POST", "PATCH", "DELETE"):
            token = session.get("csrf")
            sent = request.headers.get("X-CSRF-Token", "")
            if not token or not secrets.compare_digest(token.encode(), sent.encode()):
                return error("Session expired. Reload the page.", 403)

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    def too_many_attempts(account=""):
        forwarded = request.headers.get("X-Forwarded-For", "") if production else ""
        key = forwarded.split(",")[0].strip() or request.remote_addr
        # Count per address and per account: the forwarded address can be spoofed.
        blocked = False
        for bucket in filter(None, (key, account)):
            hits, cutoff = attempts[bucket], time.time() - 300
            while hits and hits[0] < cutoff:
                hits.popleft()
            hits.append(time.time())
            blocked = blocked or len(hits) > 10
        return blocked

    def start_session(user):
        session.clear()
        session["uid"] = user.id
        session["csrf"] = secrets.token_hex(16)
        return me()

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/me")
    def me():
        session.setdefault("csrf", secrets.token_hex(16))
        user = current_user()
        return jsonify(
            csrf=session["csrf"], categories=CATEGORIES,
            user={"name": user.name, "is_admin": user.is_admin} if user else None,
        )

    @app.post("/api/register")
    def register():
        if too_many_attempts():
            return error("Too many attempts. Try again in a few minutes.", 429)
        name, email, password = fields("name", "email", "password")
        email = email.lower()
        if not 2 <= len(name) <= 60:
            return error("Name must be 2 to 60 characters.")
        if "@" not in email or len(email) > 120:
            return error("Enter a valid email address.")
        if not 8 <= len(password) <= 128:
            return error("Password must be 8 to 128 characters.")
        user = User(name=name, email=email, password_hash=generate_password_hash(password))
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return error("That email is already registered.", 409)
        return start_session(user)

    @app.post("/api/login")
    def login():
        email, password = fields("email", "password")
        if too_many_attempts(email.lower()):
            return error("Too many attempts. Try again in a few minutes.", 429)
        user = db.session.scalar(select(User).where(User.email == email.lower()))
        if not user or not check_password_hash(user.password_hash, password):
            return error("Wrong email or password.", 401)
        return start_session(user)

    @app.post("/api/logout")
    def logout():
        session.clear()
        return me()

    @app.get("/api/issues")
    def list_issues():
        query = select(Issue)
        for column in ("category", "status"):
            if value := request.args.get(column):
                query = query.where(getattr(Issue, column) == value)
        if term := request.args.get("q", "").strip().lower():
            query = query.where(or_(
                func.lower(Issue.title).contains(term, autoescape=True),
                func.lower(Issue.location).contains(term, autoescape=True),
            ))
        issues = db.session.scalars(query.order_by(Issue.created_at.desc()).limit(200)).all()
        if request.args.get("sort") == "votes":
            issues = sorted(issues, key=lambda i: len(i.votes), reverse=True)
        counts = dict(db.session.execute(
            select(Issue.status, func.count()).group_by(Issue.status)).all())
        user = current_user()
        return jsonify(issues=[serialize(i, user) for i in issues],
                       stats={s: counts.get(s, 0) for s in STATUSES})

    @app.post("/api/issues")
    @login_required
    def create_issue(user):
        title, description, category, location = fields("title", "description", "category", "location")
        if not 5 <= len(title) <= 100:
            return error("Title must be 5 to 100 characters.")
        if not 10 <= len(description) <= 1000:
            return error("Description must be 10 to 1000 characters.")
        if category not in CATEGORIES:
            return error("Choose a category.")
        if not 3 <= len(location) <= 120:
            return error("Location must be 3 to 120 characters.")
        issue = Issue(title=title, description=description, category=category,
                      location=location, author=user)
        db.session.add(issue)
        db.session.commit()
        return jsonify(serialize(issue, user)), 201

    @app.post("/api/issues/<int:issue_id>/vote")
    @login_required
    def toggle_vote(user, issue_id):
        issue = db.get_or_404(Issue, issue_id)
        vote = db.session.get(Vote, (user.id, issue_id))
        if vote:
            issue.votes.remove(vote)
        else:
            issue.votes.append(Vote(user_id=user.id))
        db.session.commit()
        return jsonify(serialize(issue, user))

    @app.patch("/api/issues/<int:issue_id>")
    @login_required
    def set_status(user, issue_id):
        if not user.is_admin:
            return error("Only admins can change status.", 403)
        (status,) = fields("status")
        if status not in STATUSES:
            return error("Unknown status.")
        issue = db.get_or_404(Issue, issue_id)
        issue.status = status
        db.session.commit()
        return jsonify(serialize(issue, user))

    @app.delete("/api/issues/<int:issue_id>")
    @login_required
    def delete_issue(user, issue_id):
        issue = db.get_or_404(Issue, issue_id)
        if not (user.is_admin or user.id == issue.author_id):
            return error("You can only delete your own reports.", 403)
        db.session.delete(issue)
        db.session.commit()
        return "", 204

    with app.app_context():
        db.create_all()
        seed_admin()
    return app


def seed_admin():
    """Create or promote the admin named by ADMIN_EMAIL / ADMIN_PASSWORD."""
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not email or len(password) < 8:
        return
    user = db.session.scalar(select(User).where(User.email == email))
    if not user:
        user = User(name="Admin", email=email)
        db.session.add(user)
    # Always reset the password so nobody who pre-registered this email keeps access.
    user.password_hash = generate_password_hash(password)
    user.is_admin = True
    db.session.commit()


if __name__ == "__main__":
    create_app().run(debug=os.environ.get("FLASK_DEBUG") == "1")

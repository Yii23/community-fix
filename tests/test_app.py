import pytest

from app import create_app

REPORT = {"title": "Broken pipe", "description": "Water is leaking onto the road.",
          "category": "Water", "location": "Main Street"}


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin-password")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path}/t.db"})


def client_for(app, email=None, password="password123"):
    client = app.test_client()
    client.csrf = client.get("/api/me").json["csrf"]

    def send(method, url, json=None):
        return client.open(url, method=method, json=json, headers={"X-CSRF-Token": client.csrf})

    client.send = send
    if email:
        path = "login" if email.startswith("admin") else "register"
        response = send("POST", f"/api/{path}", {"name": "Test", "email": email, "password": password})
        client.csrf = response.json["csrf"]
    return client


def test_report_vote_and_stats(app):
    user = client_for(app, "a@example.com")
    issue = user.send("POST", "/api/issues", REPORT).json
    url = f"/api/issues/{issue['id']}/vote"
    assert user.send("POST", url).json["votes"] == 1
    assert user.send("POST", url).json["votes"] == 0
    listing = user.get("/api/issues?q=main&category=Water").json
    assert len(listing["issues"]) == 1 and listing["stats"]["open"] == 1
    assert user.get("/api/issues?q=%25").json["issues"] == []


def test_permissions(app):
    owner = client_for(app, "a@example.com")
    other = client_for(app, "b@example.com")
    admin = client_for(app, "admin@example.com", "admin-password")
    url = f"/api/issues/{owner.send('POST', '/api/issues', REPORT).json['id']}"
    assert client_for(app).send("POST", "/api/issues", REPORT).status_code == 401
    assert other.send("DELETE", url).status_code == 403
    assert owner.send("PATCH", url, {"status": "resolved"}).status_code == 403
    assert admin.send("PATCH", url, {"status": "resolved"}).json["status"] == "resolved"
    owner.send("POST", url + "/vote")
    assert owner.send("DELETE", url).status_code == 204


def test_security(app):
    client = client_for(app)
    assert client.post("/api/register", json={}).status_code == 403  # no CSRF token
    assert client.send("POST", "/api/register", {"name": "x"}).status_code == 400
    codes = [client.send("POST", "/api/login", {"email": "a@b.c", "password": "no"}).status_code
             for _ in range(11)]
    assert codes[-1] == 429
    assert "default-src 'self'" in client.get("/").headers["Content-Security-Policy"]

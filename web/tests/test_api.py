import os
import uuid
os.environ["DATABASE_URL"]="sqlite://"
os.environ["JWT_SECRET"]="test-only-secret-that-is-at-least-32-characters-long"
os.environ["COOKIE_SECURE"]="false"
os.environ["FIELD_ENCRYPTION_KEY"]="MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
os.environ["ADMIN_EMAIL"]="admin@example.test"
os.environ["ADMIN_PASSWORD"]="a-strong-test-admin-password"
from fastapi.testclient import TestClient
import pytest
from app.main import app
from app.database import SessionLocal, Device, SavedReport
app.state.limiter.enabled=False

@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c

def csrf(c):
    return c.cookies.get("sentinel_csrf")

def register(c):
    email=f"{uuid.uuid4().hex}@example.test"
    r=c.post("/api/auth/register",json={"email":email,"password":"a-strong-member-password","display_name":"Test Member"})
    assert r.status_code==200,r.text
    return r.json()["user"]

def test_health_and_auth_required(client):
    assert client.get("/api/health").json()["status"]=="ok"
    assert client.get("/api/devices").status_code==401

def test_registration_and_session(client):
    user=register(client)
    assert user["role"]=="member"
    assert client.get("/api/auth/me").json()["user"]["id"]==user["id"]
    assert client.cookies.get("sentinel_session")
    assert csrf(client)

def test_csrf_is_required(client):
    register(client)
    r=client.post("/api/devices",json={"name":"Laptop","platform":"Linux"})
    assert r.status_code==403

def test_device_and_report_owner_isolation(client):
    user=register(client)
    r=client.post("/api/devices",headers={"X-CSRF-Token":csrf(client)},json={"name":"Personal laptop","platform":"Linux","serial_number":"private-serial"})
    assert r.status_code==201,r.text
    device_id=r.json()["device"]["id"]
    report=client.post("/api/reports",headers={"X-CSRF-Token":csrf(client)},json={"title":"My report","report_type":"test","payload":{"secret":"owner-only"}})
    assert report.status_code==201,report.text
    report_id=report.json()["report"]["id"]
    db=SessionLocal()
    try:
        stored_device=db.get(Device,device_id); stored_report=db.get(SavedReport,report_id)
        assert stored_device.serial_number!="private-serial"
        assert "owner-only" not in stored_report.payload
    finally: db.close()
    with TestClient(app) as other:
        register(other)
        assert other.get("/api/devices").json()["devices"]==[]
        assert other.get("/api/reports").json()["reports"]==[]
        assert other.get(f"/api/reports/{report_id}").status_code==404
        assert other.patch(f"/api/devices/{device_id}",headers={"X-CSRF-Token":csrf(other)},json={"name":"takeover"}).status_code==404

def test_admin_role_management_and_viewer_read_only(client):
    admin_login=client.post("/api/auth/login",json={"email":"admin@example.test","password":"a-strong-test-admin-password"})
    assert admin_login.status_code==200,admin_login.text
    target=register_with_separate_client()
    users=client.get("/api/admin/users")
    assert users.status_code==200
    r=client.patch(f"/api/admin/users/{target['id']}/role",headers={"X-CSRF-Token":csrf(client)},json={"role":"viewer"})
    assert r.status_code==200,r.text
    with TestClient(app) as viewer:
        login=viewer.post("/api/auth/login",json={"email":target["email"],"password":"a-strong-member-password"})
        assert login.status_code==200
        assert viewer.get("/api/devices").status_code==200
        denied=viewer.post("/api/devices",headers={"X-CSRF-Token":csrf(viewer)},json={"name":"No write","platform":"Other"})
        assert denied.status_code==403

def register_with_separate_client():
    with TestClient(app) as c:
        user=register(c)
        return user

def test_non_admin_cannot_list_users(client):
    register(client)
    assert client.get("/api/admin/users").status_code==403

def test_logout_revokes_session(client):
    register(client)
    r=client.post("/api/auth/logout",headers={"X-CSRF-Token":csrf(client)})
    assert r.status_code==200
    assert client.get("/api/auth/me").status_code==401

def test_password_change_revokes_existing_session(client):
    register(client)
    r=client.post("/api/auth/password",headers={"X-CSRF-Token":csrf(client)},json={"current_password":"a-strong-member-password","new_password":"another-strong-member-password"})
    assert r.status_code==200
    assert client.get("/api/auth/me").status_code==401
    login=client.post("/api/auth/login",json={"email":client.cookies.get("unused","none"),"password":"another-strong-member-password"})
    assert login.status_code==401

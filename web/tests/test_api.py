import os
os.environ.setdefault("OSINT_APP_TOKEN","test-token")
from fastapi.testclient import TestClient
from app.main import app
client=TestClient(app)
HEADERS={"Authorization":"Bearer test-token"}
def test_health_is_public():
 r=client.get("/api/health"); assert r.status_code==200 and r.json()["status"]=="ok"
def test_api_requires_token():
 assert client.get("/api/device-guides").status_code==401
def test_device_guide_platforms():
 r=client.get("/api/device-guides",headers=HEADERS); assert r.status_code==200
 assert {"Apple","Android","Windows","All devices"} <= {x["platform"] for x in r.json()["groups"]}
def test_private_ip_rejected():
 r=client.post("/api/ip-lookup",headers=HEADERS,json={"ip":"127.0.0.1"}); assert r.status_code==422
def test_invalid_domain_rejected():
 r=client.post("/api/domain-audit",headers=HEADERS,json={"domain":"https://localhost/path","authorized":True}); assert r.status_code==422
def test_domain_audit_requires_authorization():
 r=client.post("/api/domain-audit",headers=HEADERS,json={"domain":"example.com","authorized":False}); assert r.status_code==403
def test_security_headers():
 r=client.get("/api/health"); assert r.headers["x-content-type-options"]=="nosniff"; assert r.headers["x-frame-options"]=="DENY"

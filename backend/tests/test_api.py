from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["models_loaded"] == 4


def test_sms_analyze_and_delete():
    r = client.post("/api/sms/analyze", json={
        "source": "+18005550199",
        "content": "URGENT: Your bank account is suspended. Verify KYC at http://secure-bank-kyc-update.xyz/login"
    })
    assert r.status_code == 200
    data = r.json()
    assert data["module"] == "SMS"
    assert data["risk_category"] in ("HIGH RISK", "CONFIRMED THREAT")
    scan_id = data["scan_id"]

    hist = client.get("/api/history")
    assert hist.status_code == 200
    assert any(item["scan_id"] == scan_id for item in hist.json())

    d = client.delete(f"/api/history/{scan_id}")
    assert d.status_code == 200


def test_url_email_call_endpoints():
    u = client.post("/api/url/analyze", json={"source": "test", "content": "http://192.168.1.45/paypal/login.php"})
    assert u.status_code == 200
    assert u.json()["risk_category"] in ("HIGH RISK", "CONFIRMED THREAT")

    e = client.post("/api/email/analyze", json={
        "source": "support@evil.xyz",
        "subject": "URGENT: Your Account Has Been Suspended",
        "content": "Verify your PIN and password at http://secure-bank-verify.xyz/auth"
    })
    assert e.status_code == 200

    c = client.post("/api/call/analyze", json={
        "source": "Unknown Caller",
        "content": "This is Officer Miller from IRS. Buy gift cards and read me the PIN codes to avoid arrest warrant."
    })
    assert c.status_code == 200
    assert c.json()["risk_category"] in ("HIGH RISK", "CONFIRMED THREAT")

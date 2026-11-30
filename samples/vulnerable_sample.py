# SecretShield synthetic test file - vulnerable_sample.py
# WARNING: every credential below is FAKE and NON-FUNCTIONAL.
# It exists only to test the scanner. Do not reuse these values anywhere.

DB_PASSWORD = "DemoOnlyPassword123"
ADMIN_PASSWORD = "Fake-Admin-Pass-2026!"

API_KEY = "demo_nonfunctional_api_key_123"
SECRET_KEY = "fake-secret-key-for-testing-0001"

AUTH_TOKEN = "fake_auth_token_ABC123xyz789"
REFRESH_TOKEN = "demo-refresh-token-not-real-42"

DATABASE_URL = "postgresql://demo_user:demo_password_99@localhost:5432/demo_db"
ANALYTICS_DB = "mongodb://report_user:FakeMongoPass77@db.demo.invalid:27017/analytics"

PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
VGhpcyBpcyBhIGZha2UgcHJpdmF0ZSBrZXkgZm9yIFNlY3JldFNoaWVsZCB0ZXN0cw==
Tm90IGEgcmVhbCBrZXkuIERvIG5vdCB1c2Uu
-----END PRIVATE KEY-----"""


def connect_to_service():
    headers = {"Authorization": "Bearer demo_bearer_token_0123456789"}
    return headers


def login(username, password="DefaultDemoPass1"):
    return {"user": username, "password": password}

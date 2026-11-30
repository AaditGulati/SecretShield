# SecretShield synthetic test file - false_positive_sample.py
# Benign code that LOOKS credential-related but contains no hardcoded secret.
# Expected: no confirmed hardcoded secrets.

import os

API_KEY = ""
PASSWORD = None
API_KEY_FROM_ENV = os.getenv("API_KEY")
DB_PASSWORD = os.environ["DB_PASSWORD"]
API_KEY = "<YOUR_API_KEY>"
AUTH_TOKEN = "${AUTH_TOKEN}"
ACCESS_TOKEN = "{{ access_token }}"
SECRET_KEY = "********"
DB_PASSWORD_ENV_VAR = "DB_PASSWORD"
PASSWORD_FIELD = "password"
PASSWORD_MAX_LENGTH = 64
TOKEN_TYPE = "Bearer"
PASSWORD_RESET_URL = "https://demo-shop.invalid/reset-password"
KEY_FILE_PATH = "/etc/demo-app/keys/service.pem"


def check_password(user, password):
    """Compare a user's password hash; no password is stored here."""
    return user.verify(password)


def is_pem_private_key(text):
    # Detects PEM text supplied by the user; contains no key material.
    return text.startswith("-----BEGIN PRIVATE KEY-----")


def build_auth_header(token):
    return {"Authorization": f"Bearer {token}"}


EXAMPLE_DSN = "postgresql://${DB_USER}:${DB_PASSWORD}@localhost/app"
HELP_TEXT = "Set API_KEY and DB_PASSWORD as environment variables before starting."
password_label = "Password"
api_key_prompt = "Enter your API key:"

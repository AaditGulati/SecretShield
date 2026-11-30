# SecretShield synthetic test file - secure_sample.py
# Corrected version of vulnerable_sample.py: no credential is stored in code.
# Values are read at runtime from environment variables or protected files.

import os
from pathlib import Path

DB_PASSWORD = os.getenv("DB_PASSWORD")
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]

API_KEY = os.getenv("API_KEY")
SECRET_KEY = os.getenv("SECRET_KEY")

AUTH_TOKEN = os.getenv("AUTH_TOKEN")
REFRESH_TOKEN = os.getenv("REFRESH_TOKEN")

DATABASE_URL = os.getenv("DATABASE_URL")
ANALYTICS_DB = os.getenv("ANALYTICS_DB_URL")

# The private key lives in a protected file outside the repository.
PRIVATE_KEY_PATH = os.getenv("PRIVATE_KEY_PATH", "/run/secrets/service_key.pem")


def load_private_key():
    return Path(PRIVATE_KEY_PATH).read_text()


def connect_to_service():
    headers = {"Authorization": f"Bearer {AUTH_TOKEN}"}
    return headers


def login(username, password=None):
    if password is None:
        password = os.environ["APP_LOGIN_PASSWORD"]
    return {"user": username, "password": password}

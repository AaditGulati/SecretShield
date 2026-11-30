# SecretShield synthetic test file - mixed_sample.py
# Mix of FAKE hardcoded credentials, secure references, ordinary strings
# and placeholders. All values are synthetic and non-functional.

import os

APP_NAME = "SecretShield Demo Shop"
SUPPORT_EMAIL = "support@demo-shop.invalid"

# Secure: read from the environment
DB_PASSWORD = os.getenv("DB_PASSWORD")
STRIPE_API_KEY = os.environ.get("STRIPE_API_KEY")

# Insecure: hardcoded fake credentials
SMTP_PASSWORD = "MixedDemoSmtpPass#2026"
MAPS_API_KEY = "maps_demo_key_9f8e7d6c5b4a"

# Placeholders (documentation values, not credentials)
PAYMENT_API_KEY = "<YOUR_API_KEY>"
WEBHOOK_TOKEN = "your-webhook-token-here"
BACKUP_PASSWORD = ""
CACHE_PASSWORD = None

# Insecure: weak default password left in code
ADMIN_PASSWORD = "changeme"

# Insecure: hardcoded fallback hides a credential in a secure-looking lookup
SESSION_TOKEN = os.getenv("SESSION_TOKEN", "fallback_session_token_77x")

# Ordinary strings that mention credentials
PASSWORD_MIN_LENGTH = 12
LOGIN_MESSAGE = "Please enter your password to continue."
API_KEY_HEADER = "X-API-Key"

# Old credential left in a comment (still exposed in the file):
# GITHUB_TOKEN = "demo_github_token_fake_0000000000"

CONFIG = {
    "db_url": "mysql://shop_user:MixedDemoDbPass55@db.demo.invalid/shop",
    "debug": False,
}

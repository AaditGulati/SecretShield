import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Synthetic, non-functional values that appear in samples/vulnerable_sample.py.
# Used only to prove that none of them leak into outputs.
VULNERABLE_SECRETS = [
    "DemoOnlyPassword123",
    "Fake-Admin-Pass-2026!",
    "demo_nonfunctional_api_key_123",
    "fake-secret-key-for-testing-0001",
    "fake_auth_token_ABC123xyz789",
    "demo-refresh-token-not-real-42",
    "demo_password_99",
    "FakeMongoPass77",
    "VGhpcyBpcyBhIGZha2UgcHJpdmF0ZSBrZXkgZm9yIFNlY3JldFNoaWVsZCB0ZXN0cw==",
    "Tm90IGEgcmVhbCBrZXkuIERvIG5vdCB1c2Uu",
    "demo_bearer_token_0123456789",
    "DefaultDemoPass1",
]


@pytest.fixture
def vulnerable_code() -> str:
    return (SAMPLES / "vulnerable_sample.py").read_text(encoding="utf-8")


@pytest.fixture
def ground_truth() -> dict:
    return json.loads((SAMPLES / "ground_truth.json").read_text(encoding="utf-8"))

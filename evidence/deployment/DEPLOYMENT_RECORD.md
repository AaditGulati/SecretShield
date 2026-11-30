# Deployment record (actual)

| Field | Value |
|---|---|
| Public application URL | https://aaditgulati-secretshield-app-pvehcy.streamlit.app/ |
| GitHub repository | https://github.com/AaditGulati/SecretShield |
| Platform | Streamlit Community Cloud (share.streamlit.io), free tier |
| Entrypoint | `app.py` on branch `main` |
| Deployed commit at verification | `fd94f8a4855d7be08dbcc5a076056d0d04fab564` (later commits may add this record) |
| Mode observed | Public demo mode (sidebar; no paste/upload) |
| Live verification | `python scripts/deployment_test.py --url https://aaditgulati-secretshield-app-pvehcy.streamlit.app/` |
| Live result | **17 / 17 steps passed** on 2026-11-30T22:18:36+05:30 |
| Health endpoint | `…/~/+/_stcore/health` → HTTP 200 |
| Screenshots | `evidence/deployment/live/screenshots/DEP_01`–`DEP_12` (Playwright, Chromium) |
| Notes | Outer URL HTTP probe follows Streamlit auth redirects (303 loop for plain urllib); the app itself was reached in the `/~/+/` iframe. Five console errors were recorded from the hosting wrapper only, not from the SecretShield UI. |

Full step table: `evidence/deployment/live/deployment_test_results.md`.

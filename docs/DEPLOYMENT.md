# Deployment (Streamlit Community Cloud, free tier)

SecretShield is deployed as a **public demo** that scans only its built-in synthetic samples. Real code should be scanned with the local version (`python -m streamlit run app.py --server.address 127.0.0.1`).

## Why the hosted copy is restricted

The original project brief said the deliberately vulnerable demonstration files should not be published or deployed. The later deployment request explicitly asked for a public demo, so the conflict was resolved like this:

- only the bundled synthetic samples (every value fake and non-functional, each file headed by a warning) are scanned;
- visitors cannot submit code, so no third-party server ever processes someone's real source code or credentials;
- every code view in public demo mode is masked, so even the fake values are not displayed by the app.

## How public demo mode is enforced

`deployment.is_public_demo()` returns True when **any** of these holds:

1. the `SECRETSHIELD_PUBLIC_DEMO` environment variable or secret is `1`/`true`/`yes`/`on`;
2. the app runs on Streamlit Community Cloud (unresolved path under `/mount/src/`, `HOME=/home/adminuser` or `HOSTNAME=streamlit`);
3. the browser session is not from a loopback address (`st.context.ip_address` is not None).

A visitor cannot turn public demo mode off. In public demo mode:

| Feature | Behaviour |
|---|---|
| Paste box, filename field, file upload | Not rendered |
| Scan | `run_public_scan()` ignores all session text and re-reads `samples/<name>` on the server; unknown names are rejected |
| Corrected-code workspace | Read-only, masked; only **Apply suggested secure replacements**, **Reset to original** and **Load secure reference version** change it |
| Verification rescan | Accepts only the original sample, the `apply_fixes()` output or `secure_sample.py`; anything else is refused |
| Upload callback | Refuses input even if a crafted client message reaches it |
| Privacy text | Sidebar, overview, report and About page state that processing happens on a Streamlit Community Cloud server in the US and that no visitor code is accepted |

Tests: `tests/test_deployment.py` (26 tests) and `scripts/deployment_test.py` (17-step browser journey).

## Platform behaviour that differs from local mode

From the [Community Cloud documentation](https://docs.streamlit.io/deploy/streamlit-community-cloud):

- it runs `streamlit run app.py` from the repository root and installs only `requirements.txt`;
- it overrides `browser.gatherUsageStats` (forced on), `server.enableXsrfProtection` (forced off), `client.showErrorDetails` (forced off), `server.runOnSave` and `runner.fastReruns`;
- apps run on Debian Linux servers in the United States and sleep after a period without traffic.

These overrides are acceptable only because public demo mode accepts no visitor input. `server.address` is not set in `.streamlit/config.toml` so the platform can bind the app normally; local runs pass `--server.address 127.0.0.1` instead.

## Repository preparation

| Check | Result / evidence |
|---|---|
| Excluded from Git | `.venv/`, `tools/` (Gitleaks binary), `__pycache__/`, `.pytest_cache/`, `.env`, `.streamlit/secrets.toml` (`.gitignore`) |
| Dependency files | Only `requirements.txt` (`streamlit==1.67.0`) is read by the platform; test tools are in `requirements-dev.txt` |
| Line endings | `.gitattributes` stores files byte-for-byte so recorded SHA-256 hashes stay valid; `scripts/run_linux_tests.sh` uses LF |
| Linux compatibility | `bash scripts/run_linux_tests.sh` on Ubuntu (WSL 2): `evidence/deployment/linux/wsl_ubuntu_pytest_output.txt`; GitHub Actions `ubuntu-latest`, Python 3.11 and 3.12 (`.github/workflows/tests.yml`) |
| Sensitive information | `evidence/deployment/pre_publication_review.md` |

## Deployment steps (share.streamlit.io)

1. Sign in at https://share.streamlit.io with GitHub (free; no payment card).
2. **Create app** → **Deploy a public app from GitHub**.
3. Repository `<github-user>/SecretShield`, branch `main`, main file path `app.py`.
4. **App URL**: choose a subdomain, e.g. `secretshield`.
5. **Advanced settings**: Python version 3.12; **Secrets**: `SECRETSHIELD_PUBLIC_DEMO = "1"`.
6. **Deploy**. Pushing to `main` redeploys automatically.

## Verifying the deployment

```bash
python scripts/deployment_test.py --local                          # before deploying (local server, public mode)
python scripts/deployment_test.py --url https://<name>.streamlit.app # after deploying
python scripts/build_evidence_index.py
```

Results are written to `evidence/deployment/local_precheck/` and `evidence/deployment/live/`. Each folder holds `deployment_test_results.{json,md}`, the downloaded reports and `screenshots/DEP_*.png` with a SHA-256 manifest. The deployment record (URLs, commit, settings, dates) is `evidence/deployment/DEPLOYMENT_RECORD.md`.

## Verified URLs (2026-11-30)

| | URL |
|---|---|
| Public app | https://aaditgulati-secretshield-app-pvehcy.streamlit.app/ |
| GitHub | https://github.com/AaditGulati/SecretShield |

Live Playwright journey: **17/17 passed** (`evidence/deployment/live/deployment_test_results.md`).

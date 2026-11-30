# Detection and Remediation Methodology

SecretShield is a rule-based static scanner. It reads source code as text, line by line, and never executes or imports it. The figures in this document describe the implemented code (`rules.py`, `scanner.py`, `remediation.py`), not plans.

## 1. Input validation (`utils.py`)

| Check | Behaviour |
|---|---|
| Extension allow-list | `.py .js .json .env .txt .yaml .yml`; a bare `.env` file counts as `.env` |
| Size | 1,048,576 bytes (1 MB) maximum; for files the size is checked with `stat()` before reading, and at most limit + 1 bytes are read |
| Binary | a NUL byte in the first 8 KB means the input is binary and is rejected |
| Encoding | strict UTF-8 (`utf-8-sig`, so a BOM is accepted); invalid bytes are rejected |
| Long lines | lines over 4,000 characters are truncated before matching, with a warning |
| Filenames | reduced to a sanitised base name of at most 100 characters |

## 2. Detection rules (all CWE-798)

| Rule | Category | How it matches | Default severity |
|---|---|---|---|
| SS001 | Hardcoded password | credential name matching `pass(?:word\|wd\|phrase)` assigned a literal | HIGH |
| SS002 | Hardcoded API key | name matching `api[_-]?key`, `access[_-]?key`, `secret[_-]?key`, `client[_-]?secret`, `private[_-]?api` | HIGH |
| SS003 | Hardcoded token | name matching `(auth\|access\|bearer\|refresh\|api\|session\|id)[_-]?token` or ending in `token`; also literal `"Bearer <token>"` strings | MEDIUM |
| SS004 | Private key | `-----BEGIN (RSA \|DSA \|EC \|OPENSSH \|ENCRYPTED \|PGP )?PRIVATE KEY( BLOCK)?-----` | HIGH if key material follows, otherwise LOW |
| SS005 | DB connection string | `scheme://user:password@host` for postgres(ql), mysql, mariadb, mongodb(+srv), redis(s), amqp(s), mssql, sqlserver, oracle (optional `+driver`) | HIGH; MEDIUM for localhost / 127.0.0.1 / ::1 |

Detection works in two stages:

1. **Name-based rules (SS001-SS003).** A shared assignment pattern finds `name = "value"`, `name: "value"`, `"name": "value"` and Python type-annotated assignments. In `.env`, `.yaml`, `.yml` and `.txt` files it also accepts unquoted values. The name is then checked against each rule's name pattern. The pattern also catches hardcoded fallbacks such as `os.getenv("API_KEY", "literal")`.
2. **Value-shape rules (SS004, SS005).** These match the value itself, whatever the variable is called.

All quantifiers are bounded (for example `{0,500}`), so matching time stays linear. `test_regex_performance_on_pathological_input` checks this.

## 3. Context validation and false-positive filtering

A candidate is **ignored** (no finding) when the value is:

- empty;
- `None`, `null`, `nil`, `undefined`, `true` or `false`;
- a variable reference: `$VAR`, `${VAR}`, `%VAR%`, `{{ var }}`, `{placeholder}`, `<YOUR_API_KEY>`;
- a mask: `****`, `xxxx`;
- an instruction: values starting with your/insert/enter/replace/put, or ending in "here";
- an environment-variable **name** in capitals that contains a credential word, for example `"DB_PASSWORD"`.

A candidate is also ignored when:

- the variable name describes metadata, with a suffix such as `_url`, `_path`, `_file`, `_length`, `_header`, `_name`, `_env`, `_prompt` or `_pattern` (for example `PASSWORD_MIN_LENGTH`);
- the value is an f-string or a JavaScript template literal containing `{`, because it is built at runtime.

Well-known defaults such as `changeme`, `admin` and `password` are **still reported**, with LOW confidence, because default credentials are a real risk.

## 4. Confidence (strength of evidence)

| Level | Condition |
|---|---|
| LOW | well-known example or default value, fewer than 6 characters, or prose (3+ spaces) |
| HIGH | 8 or more characters and Shannon entropy H = -sum p(x) log2 p(x) of at least 3.0 bits per character |
| MEDIUM | everything else |

A match on a commented-out line drops one confidence level. Entropy only affects confidence; it never decides on its own whether something is a secret.

## 5. Severity (potential impact)

Severity comes from the rule's default, with two adjustments:

- SS005 is MEDIUM for local hosts.
- SS004 is LOW (with MEDIUM confidence) for a marker without key material, such as a `startswith("-----BEGIN ...")` check.

## 6. De-duplication

If several rules match overlapping text on the same line, one finding is kept. The most specific rule wins (SS004 > SS005 > SS002 > SS003 > SS001); after that, the longer match wins. For example, `DB_PASSWORD = "postgresql://u:...@db.demo.invalid/x"` produces one SS005 finding, not SS005 plus SS001 (`test_overlapping_rules_produce_one_finding`).

## 7. Heuristic risk score

`score = min(100, 25 x HIGH + 10 x MEDIUM + 3 x LOW)`

The levels are: 0 none detected, under 25 Low, under 50 Moderate, under 75 High, otherwise Critical. This is a SecretShield indicator for comparing scans. It is not CVSS and not a certified rating.

## 8. Masking

- Each `Finding` stores its matched span internally; `to_dict()` never exports it.
- Values are shown as a fixed `********` (8 characters, so the length is not revealed).
- SS005 shows `scheme://********:********@********`.
- SS004 shows `-----BEGIN <kind>----- [key material redacted]`.
- Code views use `mask_source()`, which replaces detected spans and hides base64 private-key body lines.

## 9. Remediation (`remediation.py`)

Each finding gets:

- what was detected, why it is dangerous and the potential consequences;
- the recommended fix and a secure example for the file's language (Python, JavaScript, JSON, `.env`, YAML);
- coding guidance;
- "if this credential was ever real" advice: rotate or revoke it, remember it stays in version-control history, and review access logs.

`suggest_fix()` creates a line-level replacement only for simple, unambiguous patterns:

| Pattern | Replacement |
|---|---|
| Python `NAME = "literal"` | `NAME = os.getenv("NAME")` |
| `os.getenv("X", "literal")` | fallback removed |
| JavaScript `const x = "literal"` | `process.env.X` |
| commented-out credential | comment pointing to the environment variable |

Everything else (private keys, header dictionaries, keyword-argument defaults, lines with several findings) is marked **manual**. `apply_fixes()` applies the supported replacements to an in-memory copy, adds `import os` when needed and preserves CRLF line endings.

## 10. Verification (`compare_scans`)

The corrected copy is rescanned with the same engine. Findings are matched by fingerprint (`rule_id` + lower-case variable name), so matching does not depend on line numbers, which shift when lines are added. The output contains:

- resolved, remaining and newly introduced findings;
- finding reduction = (before - after) / before x 100 (undefined when before = 0);
- risk score before and after.

A clean rescan means no supported rule matched. It does not prove that the code is secure or that it still works.

## 11. Evaluation method (`scripts/evaluate.py`)

A reported finding is a true positive when file, line **and** rule ID all match a label in `samples/ground_truth.json`. Any other reported finding is a false positive, and any unmatched label is a false negative. The metrics are:

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2PR / (P + R)

Results are reported for all findings and for confidence of MEDIUM or above. A false-positive rate is not reported, because the dataset does not define a meaningful number of true negatives. Labelled benign lines are counted separately. The labels are **provisional** (AI-generated) until the student reviews them.

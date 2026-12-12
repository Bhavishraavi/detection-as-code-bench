# Detection-as-Code CI/CD & Attack Replay Bench

A local-first **Detection-as-Code (DaC)** engineering bench that validates Sigma detection rules, transpiles them to **DuckDB SQL** and **Splunk SPL** via `pySigma`, replays labeled attack and near-miss benign telemetry datasets, enforces CI quality gates (`Precision`, `Recall`, `FPR`), and provides an interactive **FastAPI** web dashboard with a **MITRE ATT&CK coverage matrix** and **Live Sigma Sandbox**.

## Why This Project

Static Sigma syntax linting is not enough for production detection engineering—rules regularly break in CI/CD due to over-broad wildcards, missing `NOT` exclusions on `NULL` fields, or brittle regexes. This bench mirrors a real detection-engineering workflow:

1. **Author & Validate:** Enforce required UUIDs, severity levels, supported logsource mappings, and MITRE ATT&CK technique tags.
2. **Multi-Target Transpilation:** Compile Sigma YAML into executable **DuckDB SQL** (via a custom `pySigma` `TextQueryBackend` with null-safe `NOT`, `ILIKE` backslash escaping, `|cased`, and `regexp_matches`) alongside production **Splunk SPL** (`pysigma-backend-splunk` + `sysmon_pipeline`).
3. **Attack & Benign Telemetry Replay:** Execute every rule against labeled JSONL telemetry (`sysmon_events`, `powershell_events`, `cloudtrail_events`) containing both attack variants and realistic near-miss benign baseline events.
4. **CI Quality Gates:** Automatically fail builds or PRs if any rule drops below `min_precision`, `min_recall`, or exceeds `max_fpr`, outputting JSON, Markdown, and static HTML coverage artifacts.
5. **Interactive SOC Dashboard & Live Sandbox:** Inspect rule metrics, copy DuckDB SQL / Splunk SPL queries, review matched/missed telemetry samples, and tweak rules live in the browser.

## Covered Rules & Log Sources

| Log Source / Table | Rule | ATT&CK Technique | Level |
| --- | --- | --- | --- |
| `sysmon_events` | Encoded PowerShell Command Execution | `T1059.001` | High |
| `sysmon_events` | Certutil Remote Payload Download | `T1105` | High |
| `sysmon_events` | LSASS Memory Dump via Comsvcs or ProcDump | `T1003.001` | Critical |
| `sysmon_events` | Suspicious Scheduled Task Creation for Persistence | `T1053.005` | Medium |
| `sysmon_events` | Volume Shadow Copy Deletion via Native Utilities | `T1490` | Critical |
| `sysmon_events` | Mshta Remote or Scripted Proxy Execution | `T1218.005` | High |
| `powershell_events` | PowerShell AMSI or ETW Tampering in ScriptBlock | `T1562.001` | Critical |
| `cloudtrail_events` | AWS IAM AdministratorAccess Policy Attachment | `T1098.003` | High |
| `cloudtrail_events` | AWS CloudTrail Logging Disabled or Deleted | `T1562.008` | Critical |
| `cloudtrail_events` | AWS S3 Bucket Exposed Publicly via ACL or Policy | `T1537` | High |

## Architecture

```text
Sigma YAML (rules/) ──► pySigma Compiler & Validator
                              ├──► DuckDBBackend ──► DuckDB In-Memory Replay (datasets/*.jsonl)
                              │                              └──► TP/FP/TN/FN + CI Gate + Reports
                              └──► SplunkBackend ──► Splunk SPL Output
                                                             └──► FastAPI + Interactive Dashboard
```

## Quickstart

### 1. Create a virtual environment and install dependencies

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### 2. Validate, compile, and run the attack replay suite

```bash
dac-bench validate --rules rules
dac-bench compile --rules rules
dac-bench replay --rules rules --datasets datasets --output-dir reports/output
```

### 3. Launch the interactive FastAPI dashboard

```bash
dac-bench serve --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser to inspect the MITRE ATT&CK matrix, DuckDB SQL / Splunk SPL queries, confusion-matrix evidence, and test edits in the Live Sigma Sandbox.

### 4. Run the automated test suite

```bash
pytest -v
```

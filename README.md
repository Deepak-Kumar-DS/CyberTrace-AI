# CyberTrace AI

A local-first Python security event investigation dashboard. It imports CSV, JSON, JSONL and plain-text logs, normalises common fields, applies explainable triage rules, and exports an investigation report and enriched CSV.

## Features
- Log import and field normalisation (`src_ip`, `client_ip`, `user`, `action`, `@timestamp`, etc.)
- Indicators for repeated authentication failures, success after repeated failures, privilege activity, malware-related terms and firewall blocks
- Severity dashboard, source-IP summary, filters and event details
- Markdown report and CSV export
- Included sample investigation and pytest tests

## Requirements
Windows 10/11, Linux or macOS; Python 3.10+ (3.12 recommended).

## Windows quick start
1. Extract the ZIP and open `CyberTrace_AI` in VS Code.
2. Double-click `run_windows.bat`.
3. The dashboard opens at `http://localhost:8501`. Keep the terminal open; press Ctrl+C to stop.

PowerShell alternative:
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```
If activation is blocked, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal and activate again.

## Linux / WSL
```bash
chmod +x run_linux.sh
./run_linux.sh
```

## Tests
Activate `.venv`, then run `python -m pytest -q`.

## Input example
```csv
timestamp,source_ip,destination_ip,username,event,status,message
2026-12-02T08:10:00Z,203.0.113.8,10.0.0.12,alex,login,failed,Invalid password
```

Plain text files are treated as one event per non-empty line. Parsing is deliberately conservative.

## Detection thresholds
- 5–9 failed authentication events from one source IP: Medium
- 10+ failed authentication events from one source IP: High
- Privilege / sudo indicators: Medium
- Malware / ransomware / trojan terms: Critical
- Firewall block / deny events: Low

## Important limitations
This version uses transparent rules, not a trained AI model or external threat-intelligence feed. It does not scan executables, inspect live traffic, or query external services. An alert is not proof of compromise; no alert does not prove a system is safe. Validate findings with endpoint, identity and network evidence. Only analyse logs you are authorised to process.

## Structure
`app.py` · `cybertrace/` (parser, rules engine, reporting) · `data/` (sample) · `tests/` · requirements and run scripts.

## License
MIT. See `LICENSE`.

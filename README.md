# RHEL VAPT Remediation Dashboard

A local Streamlit dashboard for uploading organizational VAPT CSV files and turning them into a searchable, host-centric remediation queue.

## Features

- Upload a CSV or use the included sample sheet
- Extract and deduplicate CVEs, RHSAs, and host IPs from free text
- Explode comma-separated host lists into one row per host/finding
- Separate RHEL package remediation from configuration and third-party findings
- Search by host, CVE, RHSA, finding, severity, owner, or remediation type
- On-demand Red Hat CVE and CSAF/RHSA lookup
- Generate safe `dnf --assumeno` preview commands
- Show DNF transaction rollback preview templates
- Groq-powered AI Assistant for natural-language VAPT questions
- Deterministic dataframe filtering before any context is sent to the LLM
- Export enriched remediation queues and host-specific plans

## Run locally

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Then open the URL displayed by Streamlit, normally `http://localhost:8501`.

## Expected columns

The sample format uses:

- `ID`
- `Name`
- `Description`
- `Severity`
- `Status`
- `Solution`
- `Host/Application`
- `Assigned To`

`Name`, `Severity`, and `Host/Application` are required by this MVP.

## Safety model

The app is read-only. Generated DNF commands use `--assumeno` and are intended as previews. A CVE/RHSA mapping does not prove that a host is affected. Before remediation, verify:

- RHEL major/minor version
- architecture
- installed package NEVRA
- enabled repositories and subscription state
- maintenance-window approval
- application and cluster dependencies

## Next production enhancements

- PostgreSQL storage and import history
- SSO/RBAC and audit logs
- Ansible Runner host inventory collection
- Installed NEVRA versus fixed NEVRA comparison
- Approval workflow and canary patch groups
- Jira/ServiceNow ticket synchronization
- Vendor advisory integrations for Cisco, VMware, Apache, Node.js, Azul, and others

## AI Assistant (Groq)

1. Create a Groq API key in the Groq console.
2. For local testing, enter it in the dashboard sidebar.
3. For Streamlit Community Cloud, open **App settings → Secrets** and add:

```toml
GROQ_API_KEY = "your-key-here"
```

The key is not included in this project. The assistant first filters the uploaded dataframe in Python and sends only the selected context rows to Groq. It is read/generate-only and cannot execute SSH, patching, reboot, or rollback actions.

Default model: `llama-3.1-8b-instant`. The UI also offers `llama-3.3-70b-versatile`; availability and rate limits are controlled by Groq.

### Example AI questions

- Which critical findings have no RHSA?
- Which hosts have the most findings?
- Show findings for 172.21.4.50.
- Summarize RHEL package remediation work.
- Which findings need configuration remediation?
- Explain the rollback preview for this host.

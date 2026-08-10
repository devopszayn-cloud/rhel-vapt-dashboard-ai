from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pandas as pd
import requests
import streamlit as st

API_BASE = "https://access.redhat.com/hydra/rest/securitydata"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
RHSA_RE = re.compile(r"RHSA-\d{4}:\d+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

SEVERITY_ORDER = ["Critical", "High", "Important", "Medium", "Moderate", "Low", "Unknown"]
SEVERITY_RANK = {name.lower(): i for i, name in enumerate(SEVERITY_ORDER)}

CONFIG_RULES = {
    "TLS / Cipher Configuration": ["tls", "cipher", "sweet32", "ssl medium"],
    "Certificate Management": ["certificate", "self-signed", "wrong hostname", "expired"],
    "Authentication Configuration": ["password authentication", "unprotected by password", "nla not required"],
    "Web Security Header": ["hsts", "clickjacking", "x-frame-options"],
    "Information Exposure": ["statistics page", "timestamp request", "date disclosure"],
    "SNMP Configuration": ["snmp security", "community string"],
}

VENDOR_RULES = {
    "Cisco": ["cisco", "ios xe"],
    "VMware": ["vmware", "vcenter", "esxi"],
    "Apache": ["tomcat", "apache"],
    "Azul": ["azul", "zulu java"],
    "Node.js": ["node.js", "nodejs"],
    "Redis": ["redis"],
}

MANUAL_FIXES = {
    "TLS / Cipher Configuration": "Disable TLS 1.0/1.1 and weak ciphers; permit TLS 1.2+ using an approved cipher policy.",
    "Certificate Management": "Replace the certificate with a trusted, valid certificate matching the service hostname; deploy the full chain.",
    "Authentication Configuration": "Enable strong authentication, restrict network exposure, and verify access controls before closure.",
    "Web Security Header": "Configure the required HTTP security header and validate it from an external client.",
    "Information Exposure": "Restrict or disable the exposed service/endpoint and verify that unauthenticated users cannot retrieve the information.",
    "SNMP Configuration": "Use SNMPv3 with authentication and privacy; remove default or weak community strings and restrict source networks.",
}

st.set_page_config(page_title="RHEL VAPT Remediation Dashboard", page_icon="🛡️", layout="wide")

st.markdown(
    """
<style>
.block-container {padding-top: 1.4rem; padding-bottom: 2rem;}
[data-testid="stMetric"] {background: #ffffff; border: 1px solid #e6e9ef; padding: 14px; border-radius: 12px; box-shadow: 0 2px 8px rgba(0,0,0,.04);}
[data-testid="stMetricLabel"] {font-weight: 600;}
.hero {padding: 18px 22px; border-radius: 15px; background: linear-gradient(110deg,#151515,#303030); color: white; margin-bottom: 16px;}
.hero h1 {margin:0; font-size:1.75rem;}
.hero p {margin:.35rem 0 0 0; color:#e7e7e7;}
.small-note {font-size:.86rem; color:#5c6677;}
.status-ready {color:#087f5b; font-weight:700;}
.status-review {color:#b26a00; font-weight:700;}
</style>
""",
    unsafe_allow_html=True,
)


@dataclass
class APIResult:
    ok: bool
    data: dict[str, Any] | list[Any] | None = None
    error: str | None = None


def unique_matches(pattern: re.Pattern, text: str) -> list[str]:
    return sorted({m.upper() for m in pattern.findall(text or "")})


def split_hosts(value: Any) -> list[str]:
    if pd.isna(value):
        return []
    text = str(value)
    ips = IP_RE.findall(text)
    if ips:
        return list(dict.fromkeys(ips))
    return [x.strip() for x in re.split(r"[,;\n]", text) if x.strip()]


def classify(name: str, description: str, solution: str, rhsas: list[str]) -> tuple[str, str]:
    text = " ".join([name, description, solution]).lower()
    for category, needles in CONFIG_RULES.items():
        if any(n in text for n in needles):
            return "Configuration", category
    if rhsas or "rhel" in text or "red hat enterprise linux" in text:
        return "RHEL Package", "Red Hat"
    for vendor, needles in VENDOR_RULES.items():
        if any(n in text for n in needles):
            return "Third-party / Vendor", vendor
    return "Manual Review", "Unclassified"


def recommended_action(kind: str, subtype: str, rhsas: list[str], cves: list[str], original_solution: str) -> str:
    if kind == "RHEL Package" and rhsas:
        return "Apply the applicable Red Hat advisory after confirming OS release, installed NEVRA, repositories, and maintenance-window approval."
    if kind == "RHEL Package" and cves:
        return "Check Red Hat CVE applicability and install the applicable security update after host verification."
    if kind == "Configuration":
        return MANUAL_FIXES.get(subtype, original_solution or "Apply and validate the required configuration change.")
    if kind == "Third-party / Vendor":
        return original_solution or f"Use the {subtype} security advisory and upgrade to the vendor-fixed release."
    return original_solution or "Review manually and identify the authoritative vendor remediation."


def build_command(kind: str, rhsas: list[str], cves: list[str]) -> str:
    if kind != "RHEL Package":
        return "Manual/configuration remediation — no RHSA command generated"
    if rhsas:
        joined = " ".join(f"--advisory={x}" for x in rhsas)
        return f"sudo dnf upgrade --assumeno {joined}"
    if cves:
        joined = " ".join(f"--cve={x}" for x in cves)
        return f"sudo dnf upgrade --assumeno {joined}"
    return "sudo dnf updateinfo list updates security"


def verification_command(kind: str, rhsas: list[str], cves: list[str]) -> str:
    if kind == "RHEL Package" and rhsas:
        return " ; ".join(f"dnf updateinfo info {x}" for x in rhsas[:5])
    if kind == "RHEL Package" and cves:
        return " ; ".join(f"dnf updateinfo list --available --cves {x}" for x in cves[:5])
    if kind == "Configuration":
        return "Run the relevant authenticated and unauthenticated configuration validation check"
    return "Confirm installed version against the vendor-fixed version"


def rollback_preview(kind: str) -> str:
    if kind == "RHEL Package":
        return "sudo dnf history info <transaction_id> ; sudo dnf history undo <transaction_id> --assumeno"
    if kind == "Configuration":
        return "Restore the pre-change configuration backup, validate syntax, then restart/reload only the affected service"
    return "Vendor/application-specific rollback required — validate recovery method before change"


def select_ai_context(df: pd.DataFrame, question: str, max_rows: int = 25) -> tuple[pd.DataFrame, str]:
    q = (question or "").strip().lower()
    work = df.copy()
    reasons = []

    # Exact identifiers first.
    ids = set(m.upper() for m in CVE_RE.findall(question or ""))
    rhsas = set(m.upper() for m in RHSA_RE.findall(question or ""))
    ips = set(IP_RE.findall(question or ""))
    if ids:
        work = work[work["CVEs"].str.upper().apply(lambda x: any(i in x for i in ids))]
        reasons.append("CVE match")
    if rhsas:
        work = work[work["RHSAs"].str.upper().apply(lambda x: any(a in x for a in rhsas))]
        reasons.append("RHSA match")
    if ips:
        work = work[work["Host"].isin(ips)]
        reasons.append("host match")

    for sev in ["critical", "high", "medium", "low"]:
        if sev in q:
            target = sev.title()
            work = work[work["Severity"].map(normalize_severity).eq(target)]
            reasons.append(f"{target} severity")
            break

    if any(x in q for x in ["without rhsa", "no rhsa", "missing rhsa", "don't have rhsa", "do not have rhsa"]):
        work = work[work["RHSAs"].eq("")]
        reasons.append("missing RHSA")
    if any(x in q for x in ["configuration", "config finding", "config issue"]):
        work = work[work["Remediation Type"].eq("Configuration")]
        reasons.append("configuration finding")
    if "rhel" in q and "package" in q:
        work = work[work["Remediation Type"].eq("RHEL Package")]
        reasons.append("RHEL package finding")

    # Free-text keyword narrowing for common package/vendor/finding questions.
    skip = {"show","find","which","what","all","the","with","without","have","has","for","and","from","this","that","are","is","me","give","critical","high","medium","low","cve","cves","rhsa","rhsas","host","hosts","finding","findings","package","packages","vulnerability","vulnerabilities","remediation","patch","plan"}
    words = [w for w in re.findall(r"[a-zA-Z][a-zA-Z0-9_.+-]{2,}", q) if w not in skip]
    if words and not (ids or rhsas or ips):
        blob_cols = ["Finding", "CVEs", "RHSAs", "Vendor / Category", "Description", "Original Solution", "Assigned To", "Host"]
        blob = work[blob_cols].astype(str).agg(" ".join, axis=1).str.lower()
        keyword_mask = pd.Series(False, index=work.index)
        used=[]
        for w in words[:6]:
            m=blob.str.contains(re.escape(w), na=False)
            if m.any():
                keyword_mask |= m
                used.append(w)
        if used and keyword_mask.any():
            work = work[keyword_mask]
            reasons.append("keywords: " + ", ".join(used))

    # For broad questions, return a representative risk-first slice rather than the whole CSV.
    if len(work) > max_rows:
        rank = work["Severity"].map(normalize_severity).str.lower().map(SEVERITY_RANK).fillna(99)
        work = work.assign(_rank=rank).sort_values(["_rank", "Finding ID", "Host"]).drop(columns="_rank").head(max_rows)
        reasons.append(f"limited to {max_rows} rows")
    return work, "; ".join(reasons) if reasons else "broad dashboard context"


def ai_context_text(df: pd.DataFrame, max_chars: int = 12000) -> str:
    if df.empty:
        return "No dashboard rows matched the deterministic filters."
    cols = ["Finding ID", "Finding", "Host", "Severity", "Status", "CVEs", "RHSAs", "Remediation Type", "Vendor / Category", "Recommended Action", "Preview Command", "Rollback Preview", "Verification Command", "Assigned To", "Age"]
    cols = [c for c in cols if c in df.columns]
    safe = df[cols].fillna("").astype(str).drop_duplicates().head(25)
    text = safe.to_csv(index=False)
    if len(text) > max_chars:
        text = text[:max_chars] + "\n[Context truncated by dashboard safety limit]"
    return text


PROVIDER_CONFIG = {
    "Groq": {"base_url": "https://api.groq.com/openai/v1", "model": "llama-3.1-8b-instant", "secret": "GROQ_API_KEY"},
    "OpenAI": {"base_url": "https://api.openai.com/v1", "model": "", "secret": "OPENAI_API_KEY"},
    "Google Gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "model": "gemini-3.6-flash", "secret": "GEMINI_API_KEY"},
    "OpenRouter": {"base_url": "https://openrouter.ai/api/v1", "model": "", "secret": "OPENROUTER_API_KEY"},
    "Ollama": {"base_url": "http://localhost:11434/v1", "model": "", "secret": "OLLAMA_API_KEY"},
    "Custom (OpenAI-compatible)": {"base_url": "", "model": "", "secret": "AI_API_KEY"},
}


def secret_value(name: str) -> str:
    try:
        return str(st.secrets.get(name, "") or "")
    except Exception:
        return ""


def build_ai_context(df: pd.DataFrame, question: str) -> tuple[pd.DataFrame, str, str]:
    q = (question or "").lower()
    if ("host" in q or "hosts" in q) and any(x in q for x in ["most", "top", "highest"]):
        top = df.groupby("Host").agg(
            Findings=("Finding ID", "size"),
            Unique_Findings=("Finding ID", "nunique"),
            Critical=("Severity", lambda s: int(s.map(normalize_severity).eq("Critical").sum())),
            High=("Severity", lambda s: int(s.map(normalize_severity).isin(["High", "Important"]).sum())),
        ).sort_values(["Findings", "Critical"], ascending=False).head(20).reset_index()
        return top, "Python aggregation: top hosts", top.to_csv(index=False)
    context_df, reason = select_ai_context(df, question, max_rows=25)
    return context_df, reason, ai_context_text(context_df)


def ask_llm(provider: str, api_key: str, model: str, base_url: str, question: str, context: str, history: list[dict[str, str]]) -> str:
    if not model.strip():
        raise RuntimeError("Enter a model name for the selected provider.")
    if not base_url.strip():
        raise RuntimeError("Enter an API Base URL for the selected provider.")
    if provider != "Ollama" and not api_key.strip():
        raise RuntimeError("Enter an API key or configure the provider key in Streamlit secrets.")

    system = """You are the read-only AI assistant inside a RHEL VAPT remediation dashboard.
Use ONLY the supplied dashboard context for claims about hosts, findings, CVEs, RHSAs, severity, owners, commands, or status.
Never invent an RHSA, fixed package version, reboot requirement, transaction ID, or host state.
If the context does not contain the answer, say what is missing and recommend the exact verification step.
Treat Preview Command as non-executing guidance. A rollback preview containing <transaction_id> is only a template; explain that the real ID exists after a DNF transaction.
Do not claim that a host is patched or vulnerable merely because a CVE/RHSA appears in the VAPT sheet.
Keep answers concise, operational, and suitable for Linux administrators.
Do not provide destructive commands or commands that bypass approval controls.
"""
    messages = [{"role": "system", "content": system}]
    for m in history[-4:]:
        if m.get("role") in {"user", "assistant"}:
            content = str(m.get("content", ""))[:2500]
            messages.append({"role": m["role"], "content": content})
    messages.append({"role": "user", "content": f"Question:\n{question}\n\nDashboard context:\n{context}"})

    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"
    if provider == "OpenRouter":
        headers["X-OpenRouter-Title"] = "RHEL VAPT Remediation Dashboard"

    endpoint = base_url.rstrip("/") + "/chat/completions"
    payload = {"model": model.strip(), "messages": messages, "temperature": 0.1, "max_tokens": 1000}
    response = requests.post(endpoint, headers=headers, json=payload, timeout=90)
    if not response.ok:
        body = response.text[:1200]
        raise RuntimeError(f"{provider} returned HTTP {response.status_code}: {body}")
    data = response.json()
    try:
        return data["choices"][0]["message"]["content"] or "No response returned."
    except Exception as exc:
        raise RuntimeError(f"Unexpected {provider} response format: {json.dumps(data)[:1000]}") from exc


@st.cache_data(show_spinner=False)
def parse_sheet(file_bytes: bytes) -> tuple[pd.DataFrame, pd.DataFrame]:
    source = pd.read_csv(io.BytesIO(file_bytes))
    source.columns = [str(c).strip() for c in source.columns]
    records: list[dict[str, Any]] = []
    for idx, row in source.iterrows():
        name = str(row.get("Name", "") or "")
        description = str(row.get("Description", "") or "")
        solution = str(row.get("Solution", "") or "")
        text = " ".join([name, description, solution])
        cves = unique_matches(CVE_RE, text)
        rhsas = unique_matches(RHSA_RE, text)
        hosts = split_hosts(row.get("Host/Application", "")) or ["Unspecified"]
        kind, subtype = classify(name, description, solution, rhsas)
        action = recommended_action(kind, subtype, rhsas, cves, solution)
        confidence = "High" if rhsas else ("Medium" if cves or kind == "Configuration" else "Low")
        for host in hosts:
            records.append({
                "Source Row": idx + 1,
                "Finding ID": row.get("ID", idx + 1),
                "Finding": name,
                "Host": host,
                "Severity": str(row.get("Severity", "Unknown") or "Unknown").title(),
                "Status": str(row.get("Status", "Unknown") or "Unknown"),
                "Assigned To": str(row.get("Assigned To", "Unassigned") or "Unassigned"),
                "Reported On": row.get("Reported On", ""),
                "Age": row.get("Age", ""),
                "CVEs": ", ".join(cves),
                "RHSAs": ", ".join(rhsas),
                "CVE Count": len(cves),
                "RHSA Count": len(rhsas),
                "Remediation Type": kind,
                "Vendor / Category": subtype,
                "Recommended Action": action,
                "Preview Command": build_command(kind, rhsas, cves),
                "Rollback Preview": rollback_preview(kind),
                "Verification Command": verification_command(kind, rhsas, cves),
                "Mapping Confidence": confidence,
                "Original Solution": solution,
                "Description": description,
            })
    detail = pd.DataFrame(records)
    return source, detail


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_cve(cve: str) -> APIResult:
    try:
        response = requests.get(f"{API_BASE}/cve/{cve}.json", timeout=20, headers={"User-Agent": "RHEL-VAPT-Dashboard/1.0"})
        response.raise_for_status()
        return APIResult(True, response.json())
    except Exception as exc:
        return APIResult(False, error=str(exc))


@st.cache_data(ttl=3600, show_spinner=False)
def fetch_rhsa(rhsa: str) -> APIResult:
    try:
        response = requests.get(f"{API_BASE}/csaf/{rhsa}.json", timeout=25, headers={"User-Agent": "RHEL-VAPT-Dashboard/1.0"})
        response.raise_for_status()
        return APIResult(True, response.json())
    except Exception as exc:
        return APIResult(False, error=str(exc))


def normalize_severity(value: str) -> str:
    value = str(value).strip().title()
    return {"Important": "High", "Moderate": "Medium"}.get(value, value if value else "Unknown")


def _first_value(mapping: dict[str, Any], *keys: str, default: Any = "") -> Any:
    """Return the first present, non-empty value across common Red Hat key variants."""
    for key in keys:
        if key in mapping and mapping[key] not in (None, "", [], {}):
            return mapping[key]
    return default


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return "; ".join(_as_text(v) for v in value if _as_text(v))
    if isinstance(value, dict):
        # Mitigation and similar fields can occasionally be structured.
        for key in ("value", "text", "description", "statement"):
            if value.get(key):
                return str(value[key])
        return str(value)
    return str(value)


def extract_cve_summary(data: dict[str, Any]) -> dict[str, Any]:
    """Normalize Red Hat Security Data API CVE JSON into dashboard-friendly fields.

    Red Hat's CVE object uses CamelCase top-level fields such as AffectedRelease
    and PackageState, while nested objects commonly use snake_case keys such as
    product_name, advisory, package, package_name and fix_state.  This parser
    accepts both forms so older/newer response variants do not silently produce
    empty enrichment rows.
    """
    releases = _first_value(data, "AffectedRelease", "affected_release", default=[]) or []
    states = _first_value(data, "PackageState", "package_state", default=[]) or []
    if isinstance(releases, dict):
        releases = [releases]
    if isinstance(states, dict):
        states = [states]

    advisories: set[str] = set()
    fixed_packages: set[str] = set()
    products: set[str] = set()
    package_states: set[str] = set()

    for release in releases:
        if not isinstance(release, dict):
            continue
        product = _first_value(release, "product_name", "ProductName", "product", "Product")
        if product:
            products.add(str(product))

        advisory = _first_value(release, "advisory", "Advisory", "advisory_name", "AdvisoryName")
        if isinstance(advisory, dict):
            advisory = _first_value(advisory, "name", "Name", "id", "ID", "url", "URL")
        if advisory:
            matches = RHSA_RE.findall(str(advisory))
            if matches:
                advisories.update(x.upper() for x in matches)
            else:
                advisories.add(str(advisory))

        package = _first_value(release, "package", "Package", "package_name", "PackageName")
        if isinstance(package, dict):
            package = _first_value(package, "name", "Name", "nevra", "NEVRA", "value")
        if package:
            fixed_packages.add(str(package))

    for state in states:
        if not isinstance(state, dict):
            continue
        product = _first_value(state, "product_name", "ProductName", "product", "Product")
        package = _first_value(state, "package_name", "PackageName", "package", "Package")
        fix_state = _first_value(state, "fix_state", "FixState", "state", "State")
        if product:
            products.add(str(product))
        details = " | ".join(str(x) for x in (product, package, fix_state) if x)
        if details:
            package_states.add(details)

    cvss3 = _first_value(data, "CVSS3", "cvss3", default={}) or {}
    if not isinstance(cvss3, dict):
        cvss3 = {}
    cvss3_score = _first_value(
        cvss3,
        "cvss3_base_score", "CVSS3BaseScore", "base_score", "score", "Score",
        default="",
    )

    severity = _first_value(data, "ThreatSeverity", "threat_severity", "severity", "Severity", default="")
    public_date = _first_value(data, "PublicDate", "public_date", "published", "Published", default="")
    cwe = _first_value(data, "CWE", "cwe", default="")
    mitigation = _as_text(_first_value(data, "Mitigation", "mitigation", default=""))
    cve_name = _first_value(data, "name", "CVE", "cve", "id", default="")

    useful = bool(
        severity or public_date or cvss3_score or advisories or fixed_packages or products or package_states
    )

    if advisories and fixed_packages:
        remediation_status = "Fix released"
    elif advisories:
        remediation_status = "Advisory found"
    elif package_states:
        state_text = " ".join(package_states).lower()
        if "not affected" in state_text:
            remediation_status = "Package state available / not affected entry present"
        elif "will not fix" in state_text or "fix deferred" in state_text:
            remediation_status = "Package state available / no released fix identified"
        else:
            remediation_status = "Package state available / no released RHSA identified"
    elif useful:
        remediation_status = "CVE found / no released RHEL fix identified"
    else:
        remediation_status = "No usable Red Hat CVE data returned"

    return {
        "CVE": str(cve_name),
        "Red Hat Severity": str(severity) if severity else "Unknown",
        "Public Date": str(public_date),
        "CVSS3": str(cvss3_score),
        "CWE": _as_text(cwe),
        "Advisories": ", ".join(sorted(advisories)),
        "Fixed Packages": ", ".join(sorted(fixed_packages)),
        "Affected Products": "; ".join(sorted(products)),
        "Package States": "; ".join(sorted(package_states)),
        "Mitigation": mitigation,
        "Remediation Status": remediation_status,
        "Has Useful Data": useful,
    }

def extract_rhsa_summary(data: dict[str, Any]) -> dict[str, Any]:
    doc = data.get("document", {})
    tracking = doc.get("tracking", {})
    aggregate = doc.get("aggregate_severity", {})
    vulnerabilities = data.get("vulnerabilities", []) or []
    products = []
    for branch in data.get("product_tree", {}).get("branches", []) or []:
        if branch.get("name"):
            products.append(branch["name"])
    cves = [v.get("cve") for v in vulnerabilities if v.get("cve")]
    return {
        "RHSA": tracking.get("id") or "",
        "Title": doc.get("title") or "",
        "Severity": aggregate.get("text") or "Unknown",
        "Initial Release": tracking.get("initial_release_date") or "",
        "Current Release": tracking.get("current_release_date") or "",
        "CVEs": ", ".join(cves),
        "Product Families": "; ".join(products),
    }




def list_field_values(series: pd.Series) -> list[str]:
    values: set[str] = set()
    for raw in series.fillna("").astype(str):
        for item in raw.split(","):
            item = item.strip()
            if item:
                values.add(item)
    return sorted(values)


def reboot_expectation(df: pd.DataFrame) -> str:
    text = " ".join(
        df[["Finding", "Description", "Original Solution", "Recommended Action"]]
        .fillna("").astype(str).agg(" ".join, axis=1).tolist()
    ).lower()
    kernel_terms = ["kernel", "linux-firmware", "microcode"]
    core_terms = ["glibc", "systemd", "dbus", "openssl-libs"]
    if any(term in text for term in kernel_terms):
        return "Reboot likely — verify with `dnf needs-restarting -r` after patching"
    if any(term in text for term in core_terms):
        return "Service restart or reboot may be required — host verification needed"
    if df["Remediation Type"].eq("RHEL Package").any():
        return "Unknown until host verification — run `dnf needs-restarting -r` after patching"
    return "No OS reboot expected from configuration-only findings; validate affected services"


def consolidated_patch_preview(rhsas: list[str], cves: list[str]) -> str:
    separator = " \\" + "\n  "
    if rhsas:
        flags = separator.join(f"--advisory={x}" for x in rhsas)
        return "sudo dnf upgrade --assumeno " + "\\" + "\n  " + flags
    if cves:
        flags = separator.join(f"--cve={x}" for x in cves)
        return "sudo dnf upgrade --assumeno " + "\\" + "\n  " + flags
    return "No RHSA/CVE package identifiers are available for a consolidated DNF preview."


def consolidated_patch_execute(rhsas: list[str], cves: list[str]) -> str:
    separator = " \\" + "\n  "
    if rhsas:
        flags = separator.join(f"--advisory={x}" for x in rhsas)
        return "sudo dnf upgrade -y " + "\\" + "\n  " + flags
    if cves:
        flags = separator.join(f"--cve={x}" for x in cves)
        return "sudo dnf upgrade -y " + "\\" + "\n  " + flags
    return "No executable DNF command generated."


def redhat_enrichment_rows(cves: list[str]) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for cve in cves:
        result = fetch_cve(cve)
        if result.ok and isinstance(result.data, dict):
            summary = extract_cve_summary(result.data)
            useful = bool(summary.get("Has Useful Data"))
            rows.append({
                "CVE": cve,
                "Lookup Status": "Verified — Red Hat data parsed" if useful else "No usable Red Hat data / needs review",
                "Remediation Status": summary.get("Remediation Status", ""),
                "Red Hat Severity": summary.get("Red Hat Severity", "Unknown"),
                "CVSS3": summary.get("CVSS3", ""),
                "Associated RHSAs": summary.get("Advisories", ""),
                "Fixed Packages / src.rpm": summary.get("Fixed Packages", ""),
                "Affected Products": summary.get("Affected Products", ""),
                "Package States": summary.get("Package States", ""),
                "Public Date": summary.get("Public Date", ""),
                "Mitigation": summary.get("Mitigation", ""),
                "Lookup Error": "" if useful else "HTTP response succeeded, but no recognized Red Hat CVE fields were parsed.",
            })
        else:
            rows.append({
                "CVE": cve,
                "Lookup Status": "Lookup failed / needs review",
                "Remediation Status": "Lookup failed",
                "Red Hat Severity": "",
                "CVSS3": "",
                "Associated RHSAs": "",
                "Fixed Packages / src.rpm": "",
                "Affected Products": "",
                "Package States": "",
                "Public Date": "",
                "Mitigation": "",
                "Lookup Error": result.error or "Unknown error",
            })
    return pd.DataFrame(rows)

def host_patch_plan_dataframe(host_df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for _, row in host_df.drop_duplicates(subset=["Finding ID", "CVEs", "RHSAs"]).iterrows():
        rows.append({
            "Finding ID": row["Finding ID"],
            "Finding": row["Finding"],
            "Severity": normalize_severity(row["Severity"]),
            "CVEs": row["CVEs"],
            "RHSAs": row["RHSAs"],
            "Remediation Type": row["Remediation Type"],
            "Recommended Action": row["Recommended Action"],
            "Verify": row["Verification Command"],
        })
    return pd.DataFrame(rows)

def csv_download(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")


st.markdown(
    '<div class="hero"><h1>RHEL VAPT Remediation Dashboard</h1><p>Upload a VAPT CSV, extract hosts/CVEs/RHSAs, search remediation, and verify Red Hat security intelligence.</p></div>',
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("Data source")
    uploaded = st.file_uploader("Upload organizational VAPT CSV", type=["csv"])
    use_sample = st.toggle("Use bundled sample", value=uploaded is None)
    st.divider()
    st.caption("The dashboard creates preview commands only. Validate applicability and approvals before making production changes.")
    st.divider()
    st.header("AI Assistant")
    ai_provider = st.selectbox("AI Provider", list(PROVIDER_CONFIG.keys()), index=0)
    provider_defaults = PROVIDER_CONFIG[ai_provider]
    default_key = secret_value(provider_defaults["secret"])
    ai_api_key = st.text_input(
        "API Key",
        value=default_key,
        type="password",
        help=f"Optional for local Ollama. For Streamlit Cloud, store the key as {provider_defaults['secret']} in App secrets.",
    )
    ai_model = st.text_input(
        "Model",
        value=provider_defaults["model"],
        placeholder="Enter any model ID supported by this provider",
        key=f"ai_model_{ai_provider}",
    )
    ai_base_url = st.text_input(
        "API Base URL",
        value=provider_defaults["base_url"],
        placeholder="https://your-provider.example/v1",
        key=f"ai_base_url_{ai_provider}",
        help="You can override the endpoint. Custom endpoints must support OpenAI-compatible chat completions.",
    )
    st.caption("The dashboard is model-agnostic: choose a provider or use any OpenAI-compatible endpoint and model ID.")

if uploaded is not None:
    file_bytes = uploaded.getvalue()
    source_label = uploaded.name
elif use_sample:
    with open("sample_vapt.csv", "rb") as fh:
        file_bytes = fh.read()
    source_label = "sample_vapt.csv"
else:
    st.info("Upload a CSV or enable the bundled sample to begin.")
    st.stop()

try:
    raw_df, detail_df = parse_sheet(file_bytes)
except Exception as exc:
    st.error(f"Could not read the CSV: {exc}")
    st.stop()

required = {"Name", "Severity", "Host/Application"}
missing = required - set(raw_df.columns)
if missing:
    st.error(f"Missing required columns: {', '.join(sorted(missing))}")
    st.stop()

# Filters
with st.sidebar:
    st.header("Filters")
    search = st.text_input("Search CVE, RHSA, host or finding")
    severities = st.multiselect("Severity", sorted(detail_df["Severity"].dropna().unique()), default=[])
    remediation_types = st.multiselect("Remediation type", sorted(detail_df["Remediation Type"].unique()), default=[])
    assignees = st.multiselect("Assigned to", sorted(detail_df["Assigned To"].unique()), default=[])

filtered = detail_df.copy()
if search:
    mask = filtered.astype(str).apply(lambda col: col.str.contains(search, case=False, na=False)).any(axis=1)
    filtered = filtered[mask]
if severities:
    filtered = filtered[filtered["Severity"].isin(severities)]
if remediation_types:
    filtered = filtered[filtered["Remediation Type"].isin(remediation_types)]
if assignees:
    filtered = filtered[filtered["Assigned To"].isin(assignees)]

unique_cves = sorted({c for text in detail_df["CVEs"] for c in [x.strip() for x in text.split(",")] if c})
unique_rhsas = sorted({a for text in detail_df["RHSAs"] for a in [x.strip() for x in text.split(",")] if a})

m1, m2, m3, m4, m5, m6 = st.columns(6)
m1.metric("Findings", raw_df["ID"].nunique() if "ID" in raw_df else len(raw_df))
m2.metric("Hosts", detail_df["Host"].nunique())
m3.metric("Host assignments", len(detail_df))
m4.metric("Unique CVEs", len(unique_cves))
m5.metric("Unique RHSAs", len(unique_rhsas))
m6.metric("Needs manual/config", int(detail_df["Remediation Type"].ne("RHEL Package").sum()))

st.caption(f"Loaded **{source_label}** · {len(raw_df)} source rows · parsed {datetime.now().strftime('%Y-%m-%d %H:%M')}")

tabs = st.tabs(["Overview", "Remediation Queue", "Host Remediation", "CVE / RHSA Intelligence", "AI Assistant", "Source Findings", "Data Quality"])

with tabs[0]:
    left, right = st.columns(2)
    with left:
        st.subheader("Assignments by severity")
        sev = detail_df.assign(Severity=detail_df["Severity"].map(normalize_severity)).groupby("Severity").size().reset_index(name="Assignments")
        st.bar_chart(sev.set_index("Severity"))
    with right:
        st.subheader("Remediation classification")
        rem = detail_df.groupby("Remediation Type").size().reset_index(name="Assignments")
        st.bar_chart(rem.set_index("Remediation Type"))

    left, right = st.columns(2)
    with left:
        st.subheader("Top affected hosts")
        top_hosts = detail_df.groupby("Host").size().sort_values(ascending=False).head(15).rename("Findings").reset_index()
        st.dataframe(top_hosts, use_container_width=True, hide_index=True)
    with right:
        st.subheader("Workload by assignee")
        owner = detail_df.groupby("Assigned To").agg(Assignments=("Finding ID", "size"), Hosts=("Host", "nunique"), Findings=("Finding ID", "nunique")).reset_index()
        st.dataframe(owner, use_container_width=True, hide_index=True)

with tabs[1]:
    st.subheader("Searchable remediation queue")
    display_cols = ["Finding ID", "Finding", "Host", "Severity", "Status", "CVEs", "RHSAs", "Remediation Type", "Vendor / Category", "Recommended Action", "Preview Command", "Rollback Preview", "Mapping Confidence", "Assigned To"]
    st.dataframe(filtered[display_cols], use_container_width=True, hide_index=True, height=570)
    st.download_button("Download enriched remediation CSV", data=csv_download(filtered), file_name="enriched_vapt_remediation.csv", mime="text/csv")

with tabs[2]:
    st.subheader("Host-centric remediation")
    host = st.selectbox("Select a host", sorted(detail_df["Host"].unique()))
    host_df = detail_df[detail_df["Host"] == host].copy()
    host_cves = list_field_values(host_df["CVEs"])
    host_rhsas = list_field_values(host_df["RHSAs"])
    package_rows = host_df[host_df["Remediation Type"].eq("RHEL Package")]

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Findings", host_df["Finding ID"].nunique())
    c2.metric("CVEs", len(host_cves))
    c3.metric("RHSAs", len(host_rhsas))
    c4.metric("Package findings", package_rows["Finding ID"].nunique())
    c5.metric("Config/manual", host_df.loc[~host_df["Remediation Type"].eq("RHEL Package"), "Finding ID"].nunique())

    st.info(f"**Reboot expectation:** {reboot_expectation(host_df)}")

    st.markdown("#### Findings on this host")
    st.dataframe(
        host_df[["Finding ID", "Finding", "Severity", "CVEs", "RHSAs", "Remediation Type", "Mapping Confidence", "Recommended Action"]],
        use_container_width=True, hide_index=True, height=360
    )

    st.markdown("#### Consolidated host patch plan")
    if package_rows.empty:
        st.warning("This host has no RHEL package findings in the uploaded sheet. Configuration/vendor remediation remains manual.")
    else:
        st.caption(f"Consolidates {len(host_rhsas)} unique RHSA(s) and {len(host_cves)} CVE(s) from this host. Applicability must still be verified on the machine.")
        precheck = """sudo dnf repolist --enabled
sudo dnf check-update
systemctl --failed
df -h /
uname -r"""
        st.markdown("**1. Pre-check**")
        st.code(precheck, language="bash")
        st.markdown("**2. Patch preview — non-executing**")
        st.code(consolidated_patch_preview(host_rhsas, host_cves), language="bash")
        with st.expander("Show execution reference (does not run from this dashboard)"):
            st.warning("Use only after change approval, host applicability checks, backup/recovery readiness, and maintenance-window confirmation.")
            st.code(consolidated_patch_execute(host_rhsas, host_cves), language="bash")
        st.markdown("**3. Post-patch verification**")
        st.code("""sudo dnf needs-restarting -r
systemctl --failed
uname -r
sudo dnf history list | head -20""", language="bash")
        st.markdown("**4. Rollback preview**")
        st.code("""sudo dnf history info <transaction_id>
sudo dnf history undo <transaction_id> --assumeno""", language="bash")
        st.caption("The actual transaction ID exists only after the patch transaction. DNF undo is not a guaranteed full-system rollback for kernel/core-system changes.")

    st.markdown("#### Red Hat CVE → RHSA → fixed package intelligence")
    if not host_cves:
        st.info("No CVEs were extracted for this host.")
    else:
        if st.button("Verify this host's CVEs with Red Hat", key=f"enrich_host_{host}", type="primary"):
            with st.spinner(f"Looking up {len(host_cves)} CVE(s) in Red Hat security data..."):
                st.session_state[f"host_enrichment_{host}"] = redhat_enrichment_rows(host_cves[:40])
        enriched = st.session_state.get(f"host_enrichment_{host}")
        if isinstance(enriched, pd.DataFrame) and not enriched.empty:
            st.dataframe(enriched, use_container_width=True, hide_index=True, height=330)
            st.download_button("Download verified Red Hat enrichment", csv_download(enriched), f"{host.replace('.', '_')}_redhat_enrichment.csv", "text/csv", key=f"dl_enrich_{host}")
        else:
            st.caption("Click verification to fetch authoritative Red Hat severity, associated RHSAs, affected products, and fixed package/NEVRA data for the extracted CVEs.")

    plan = host_patch_plan_dataframe(host_df)
    st.download_button("Export host remediation plan", csv_download(plan), f"{host.replace('.', '_')}_remediation_plan.csv", "text/csv")

with tabs[3]:
    st.subheader("CVE → RHSA → fixed RPM intelligence")
    st.caption("Verify extracted CVEs against Red Hat security data. Results show official Red Hat severity, associated advisories, affected products, and fixed package/NEVRA data when published.")
    b1, b2 = st.columns([1, 3])
    with b1:
        bulk_limit = st.number_input("Bulk lookup limit", min_value=1, max_value=100, value=min(25, max(1, len(unique_cves))), step=1)
    with b2:
        st.write("")
        st.write("")
        if st.button("Verify extracted CVEs", type="primary", disabled=not bool(unique_cves)):
            with st.spinner(f"Querying Red Hat for up to {bulk_limit} CVEs..."):
                st.session_state["bulk_redhat_enrichment"] = redhat_enrichment_rows(unique_cves[:int(bulk_limit)])
    bulk_enriched = st.session_state.get("bulk_redhat_enrichment")
    if isinstance(bulk_enriched, pd.DataFrame) and not bulk_enriched.empty:
        st.dataframe(bulk_enriched, use_container_width=True, hide_index=True, height=360)
        st.download_button("Download CVE/RHSA/fixed-package enrichment", csv_download(bulk_enriched), "redhat_cve_enrichment.csv", "text/csv")

    st.divider()
    st.markdown("#### Single CVE / RHSA lookup")
    lookup_type = st.radio("Lookup", ["CVE", "RHSA"], horizontal=True)
    if lookup_type == "CVE":
        default_cve = unique_cves[0] if unique_cves else "CVE-2024-6387"
        cve = st.text_input("CVE ID", value=default_cve).strip().upper()
        if st.button("Fetch CVE intelligence", type="primary"):
            if not CVE_RE.fullmatch(cve):
                st.error("Enter a valid CVE such as CVE-2024-6387.")
            else:
                with st.spinner("Querying Red Hat Security Data API..."):
                    result = fetch_cve(cve)
                if result.ok and isinstance(result.data, dict):
                    summary = extract_cve_summary(result.data)
                    st.dataframe(pd.DataFrame([summary]), use_container_width=True, hide_index=True)
                    with st.expander("Raw API response"):
                        st.json(result.data)
                else:
                    st.error(f"Lookup failed: {result.error}")
    else:
        default_rhsa = unique_rhsas[0] if unique_rhsas else "RHSA-2025:0001"
        rhsa = st.text_input("RHSA ID", value=default_rhsa).strip().upper()
        if st.button("Fetch RHSA intelligence", type="primary"):
            if not RHSA_RE.fullmatch(rhsa):
                st.error("Enter a valid advisory such as RHSA-2025:1234.")
            else:
                with st.spinner("Querying Red Hat CSAF data..."):
                    result = fetch_rhsa(rhsa)
                if result.ok and isinstance(result.data, dict):
                    summary = extract_rhsa_summary(result.data)
                    st.dataframe(pd.DataFrame([summary]), use_container_width=True, hide_index=True)
                    with st.expander("Raw CSAF response"):
                        st.json(result.data)
                else:
                    st.error(f"Lookup failed: {result.error}")
    st.info("Official advisory data indicates that a fix exists; it does not by itself prove that a specific host is affected. Confirm the RHEL release, installed package NEVRA, architecture, and enabled repositories.")

with tabs[4]:
    st.subheader("AI Assistant")
    st.caption("Ask natural-language questions about the uploaded VAPT data. Python filters or aggregates first; only a small, relevant context is sent to the selected AI provider.")
    if "ai_messages" not in st.session_state:
        st.session_state.ai_messages = []

    quick_cols = st.columns(4)
    quick_questions = [
        "Which critical findings have no RHSA?",
        "Which hosts have the most findings?",
        "Summarize RHEL package remediation work.",
        "Which findings require manual or configuration remediation?",
    ]
    for i, q in enumerate(quick_questions):
        if quick_cols[i].button(q, use_container_width=True):
            st.session_state.ai_pending_question = q

    for msg in st.session_state.ai_messages[-10:]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    typed_question = st.chat_input("Ask about CVEs, RHSAs, hosts, severity, owners, remediation, or rollback preview")
    question = typed_question or st.session_state.pop("ai_pending_question", None)
    if question:
        with st.chat_message("user"):
            st.markdown(question)
        st.session_state.ai_messages.append({"role": "user", "content": question})
        context_df, filter_reason, context_text = build_ai_context(detail_df, question)
        with st.expander(f"Context selected: {len(context_df)} row(s) · {filter_reason}"):
            st.dataframe(context_df.head(25), use_container_width=True, hide_index=True)
        try:
            with st.spinner(f"Analyzing with {ai_provider} / {ai_model or 'selected model'}..."):
                prior = st.session_state.ai_messages[:-1]
                answer = ask_llm(ai_provider, ai_api_key, ai_model, ai_base_url, question, context_text, prior)
        except Exception as exc:
            answer = f"AI request failed: {exc}"
        with st.chat_message("assistant"):
            st.markdown(answer)
        st.session_state.ai_messages.append({"role": "assistant", "content": answer})

    st.info("Safety boundary: the assistant reads and generates guidance only. It does not SSH to hosts, apply patches, reboot systems, or execute rollback.")

with tabs[5]:
    st.subheader("Original uploaded findings")
    st.dataframe(raw_df, use_container_width=True, hide_index=True, height=570)
    st.download_button("Download normalized source CSV", csv_download(raw_df), "normalized_source_findings.csv", "text/csv")

with tabs[6]:
    no_refs = detail_df[(detail_df["CVEs"].eq("")) & (detail_df["RHSAs"].eq(""))]
    package_no_refs = detail_df[(detail_df["Remediation Type"].eq("RHEL Package")) & detail_df["CVEs"].eq("") & detail_df["RHSAs"].eq("")]
    low_conf = detail_df[detail_df["Mapping Confidence"].eq("Low")]
    q1, q2, q3 = st.columns(3)
    q1.metric("Rows without CVE/RHSA", len(no_refs))
    q2.metric("RHEL rows without references", len(package_no_refs))
    q3.metric("Low-confidence mappings", len(low_conf))
    st.subheader("Items requiring enrichment or manual review")
    st.dataframe(no_refs[["Finding ID", "Finding", "Host", "Severity", "Remediation Type", "Vendor / Category", "Original Solution"]], use_container_width=True, hide_index=True)

st.divider()
st.caption("RHEL VAPT Dashboard · Read-only remediation planning + provider-agnostic AI Assistant · API results cached for one hour")

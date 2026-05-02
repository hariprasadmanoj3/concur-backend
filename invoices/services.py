import requests, base64, json
from django.conf import settings
from django.utils import timezone
from datetime import timedelta
from xml.etree import ElementTree as ET
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

TOKEN_URL = f"{settings.CONCUR_BASE_URL}/oauth2/v0/token"

# Reusable session with retry
_session = requests.Session()
_retry = Retry(
    total=3,
    backoff_factor=0.5,
    status_forcelist=[429, 500, 502, 503, 504],
    allowed_methods=["GET", "POST"]
)
_session.mount("https://", HTTPAdapter(max_retries=_retry))

# ── Auth (Password Grant) ─────────────────────────────────

def password_grant(username, password):
    r = _session.post(TOKEN_URL, data={
        "client_id":     settings.CONCUR_CLIENT_ID,
        "client_secret": settings.CONCUR_CLIENT_SECRET,
        "grant_type":    "password",
        "username":      username,
        "password":      password,
    }, timeout=30)
    r.raise_for_status()
    return r.json()

def refresh_token(token_obj):
    r = _session.post(TOKEN_URL, data={
        "client_id":     settings.CONCUR_CLIENT_ID,
        "client_secret": settings.CONCUR_CLIENT_SECRET,
        "refresh_token": token_obj.refresh_token,
        "grant_type":    "refresh_token",
    }, timeout=30)
    r.raise_for_status()
    d = r.json()
    token_obj.access_token  = d["access_token"]
    token_obj.refresh_token = d["refresh_token"]
    token_obj.geolocation   = d["geolocation"]
    token_obj.expires_at    = timezone.now() + timedelta(seconds=3600)
    token_obj.save()
    return token_obj

def valid_token(token_obj):
    if timezone.now() >= token_obj.expires_at - timedelta(minutes=5):
        token_obj = refresh_token(token_obj)
    return token_obj.access_token

# ── Reports ───────────────────────────────────────────────

def _safe_json(r):
    try:
        return r.json()
    except Exception:
        raise Exception(f"Non‑JSON response from Concur: {r.text[:500]}")

def get_all_reports(token_obj, date_after=None):
    token = valid_token(token_obj)
    params = {"limit": 100, "user": "ALL"}
    if date_after:
        params["createDateAfter"] = date_after

    r = _session.get(
        f"{token_obj.geolocation}/api/v3.0/expense/reports",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        params=params,
        timeout=90
    )
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")

    return _safe_json(r).get("Items", [])

def get_clusters(token_obj):
    reports = get_all_reports(token_obj, date_after="2024-01-01")
    seen = {}
    for rep in reports:
        c = rep.get("Custom2")
        if c and c.get("Value"):
            seen[c["Value"]] = c["Code"]
    return [{"name": k, "code": v} for k, v in seen.items()]

def get_accounts(token_obj, cluster_code):
    reports = get_all_reports(token_obj, date_after="2024-01-01")
    seen = {}
    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")
        if c2 and c2.get("Code") == cluster_code and o1 and o1.get("Value"):
            seen[o1["Value"]] = o1["Code"]
    return [{"name": k, "code": v} for k, v in seen.items()]

def get_projects(token_obj, cluster_code, account_code):
    reports = get_all_reports(token_obj, date_after="2024-01-01")
    seen = {}
    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")
        o2 = rep.get("OrgUnit2")
        if (c2 and c2.get("Code") == cluster_code and
            o1 and o1.get("Code") == account_code and
            o2 and o2.get("Value")):
            seen[o2["Value"]] = o2["Code"]
    return [{"name": k, "code": v} for k, v in seen.items()]

def get_employees(token_obj, cluster_code, account_code, project_code):
    reports = get_all_reports(token_obj, date_after="2024-01-01")
    seen = {}
    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")
        o2 = rep.get("OrgUnit2")
        if (c2 and c2.get("Code") == cluster_code and
            o1 and o1.get("Code") == account_code and
            o2 and o2.get("Code") == project_code):
            login = rep.get("OwnerLoginID")
            name  = rep.get("OwnerName")
            if login:
                seen[login] = name
    return [{"login_id": k, "name": v} for k, v in seen.items()]

def get_trfs(token_obj, cluster_code, account_code, project_code, employee_login):
    reports = get_all_reports(token_obj, date_after="2024-01-01")
    result = []
    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")
        o2 = rep.get("OrgUnit2")
        if (c2 and c2.get("Code") == cluster_code and
            o1 and o1.get("Code") == account_code and
            o2 and o2.get("Code") == project_code and
            rep.get("OwnerLoginID") == employee_login):
            result.append({
                "id":       rep["ID"],
                "name":     rep["Name"],
                "total":    rep["Total"],
                "currency": rep["CurrencyCode"],
                "status":   rep["ApprovalStatusName"],
                "date":     rep["CreateDate"],
            })
    return result

def get_invoices(token_obj, report_id):
    token = valid_token(token_obj)

    AIR_TYPES   = ["Air/Ticket", "Airfare", "CTA", "BTA"]
    HOTEL_TYPES = ["Hotel", "Lodging"]
    TAXI_TYPES  = ["Taxi", "Cab", "Ground Transport"]

    r = _session.get(
        f"{token_obj.geolocation}/api/v3.0/expense/entries",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        params={"reportID": report_id, "limit": 50},
        timeout=60
    )
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
    entries = _safe_json(r).get("Items", [])

    grouped = {"air_ticket": [], "hotel": [], "taxi": [], "other": []}
    
    print("entries status:", r.status_code)
    print("entries body:", r.text[:500])

    for e in entries:
        exp_type = e.get("ExpenseTypeName", "")
        entry = {
            "id":          e["ID"],
            "type":        exp_type,
            "payment":     e.get("PaymentTypeName", ""),
            "amount":      e.get("TransactionAmount"),
            "currency":    e.get("TransactionCurrencyCode"),
            "date":        e.get("TransactionDate"),
            "vendor":      e.get("VendorDescription"),
            "has_image":   e.get("HasImage"),
            "description": e.get("Description"),
        }
        if any(t.lower() in exp_type.lower() for t in AIR_TYPES):
            grouped["air_ticket"].append(entry)
        elif any(t.lower() in exp_type.lower() for t in HOTEL_TYPES):
            grouped["hotel"].append(entry)
        elif any(t.lower() in exp_type.lower() for t in TAXI_TYPES):
            grouped["taxi"].append(entry)
        else:
            grouped["other"].append(entry)

    return grouped


def get_receipt_url(token_obj, report_id):
    token = valid_token(token_obj)
    r = _session.get(
        f"{token_obj.geolocation}/api/image/v1.0/report/{report_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=60
    )
    r.raise_for_status()
    root = ET.fromstring(r.content)
    ns = {"ns": "http://www.concursolutions.com/api/image/2011/02"}
    url = root.find("ns:Url", ns)
    return url.text if url is not None else None
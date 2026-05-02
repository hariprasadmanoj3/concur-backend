import requests, base64, json, logging
from django.conf import settings
from django.utils import timezone
from datetime import timedelta
from xml.etree import ElementTree as ET
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

TOKEN_URL = f"{settings.CONCUR_BASE_URL}/oauth2/v0/token"

logger = logging.getLogger(__name__)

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

def _default_date_after():
    return (timezone.now() - timedelta(days=365)).date().isoformat()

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

def get_all_lists(token_obj):
    token = valid_token(token_obj)
    r = _session.get(
        f"{token_obj.geolocation}/api/v3.0/common/lists",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        params={"limit": 100},
        timeout=60
    )
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
    return _safe_json(r).get("Items", [])

def _normalize_list_name(name):
    if not name:
        return ""
    return " ".join(name.strip().lower().split())

def get_list_by_name(token_obj, list_name):
    lists = get_all_lists(token_obj)
    target = _normalize_list_name(list_name)
    for item in lists:
        if _normalize_list_name(item.get("Name")) == target:
            return item
    return None

def get_lists_summary(token_obj):
    lists = get_all_lists(token_obj)
    return [
        {
            "id": item.get("ID"),
            "name": item.get("Name"),
        }
        for item in lists
    ]

def _get_list_children(token_obj, list_id, parent_item_id=None, start_page=1, max_pages=None):
    token = valid_token(token_obj)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }

    items = []
    page = start_page
    pages_fetched = 0

    if parent_item_id:
        endpoint = f"{token_obj.geolocation}/list/v4/lists/{list_id}/items/{parent_item_id}/children"
    else:
        endpoint = f"{token_obj.geolocation}/list/v4/lists/{list_id}/children"

    while True:
        r = _session.get(
            endpoint,
            headers=headers,
            params={"page": page, "isDeleted": "false"},
            timeout=60
        )
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")

        data = _safe_json(r)
        batch = data.get("content", [])
        items.extend(batch)

        pages_fetched += 1
        if max_pages is not None and pages_fetched >= max_pages:
            break

        page_info = data.get("page", {})
        total_pages = page_info.get("totalPages")
        if not total_pages or page >= total_pages or not batch:
            break
        page += 1

    return items

def get_clusters(token_obj):
    reports = get_all_reports(token_obj, date_after=_default_date_after())
    seen = {}
    for rep in reports:
        c = rep.get("Custom2")
        if c and c.get("Value"):
            seen[c["Value"]] = c["Code"]
    return [{"name": k, "code": v} for k, v in seen.items()]

def get_accounts(token_obj, cluster_code):
    reports = get_all_reports(token_obj, date_after=_default_date_after())
    seen = {}
    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")
        if c2 and c2.get("Code") == cluster_code and o1 and o1.get("Value"):
            seen[o1["Value"]] = o1["Code"]
    return [{"name": k, "code": v} for k, v in seen.items()]

def get_projects(token_obj, cluster_code, account_code):
    reports = get_all_reports(token_obj, date_after=_default_date_after())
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
    reports = get_all_reports(token_obj, date_after=_default_date_after())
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
    reports = get_all_reports(token_obj, date_after=_default_date_after())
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

def get_trfs_grouped(token_obj):
    reports = get_all_reports(token_obj, date_after=_default_date_after())
    clusters = {}

    for rep in reports:
        c2 = rep.get("Custom2")
        o1 = rep.get("OrgUnit1")

        cluster_code = (c2 or {}).get("Code") or "UNCAT"
        cluster_name = (c2 or {}).get("Value") or "Uncategorized"
        account_code = (o1 or {}).get("Code") or "UNKNOWN"
        account_name = (o1 or {}).get("Value") or "Unassigned"

        if cluster_code not in clusters:
            clusters[cluster_code] = {
                "cluster_code": cluster_code,
                "cluster_name": cluster_name,
                "accounts": {},
            }

        accounts = clusters[cluster_code]["accounts"]
        if account_code not in accounts:
            accounts[account_code] = {
                "account_code": account_code,
                "account_name": account_name,
                "trfs": [],
            }

        accounts[account_code]["trfs"].append({
            "id": rep.get("ID"),
            "name": rep.get("Name"),
            "total": rep.get("Total"),
            "currency": rep.get("CurrencyCode"),
            "status": rep.get("ApprovalStatusName"),
            "date": rep.get("CreateDate"),
            "project_name": (rep.get("OrgUnit2") or {}).get("Value"),
            "project_code": (rep.get("OrgUnit2") or {}).get("Code"),
            "employee_name": rep.get("OwnerName"),
            "employee_login": rep.get("OwnerLoginID"),
        })

    result = []
    for cluster in clusters.values():
        accounts_list = list(cluster["accounts"].values())
        cluster["accounts"] = accounts_list
        result.append(cluster)

    return result

def _parse_account_from_text(text):
    if not text:
        return None, None
    if "-" not in text:
        return text.strip(), None
    account_number, account_name = text.split("-", 1)
    return account_number.strip(), account_name.strip()

def get_account_project_list_items(
    token_obj,
    list_name="Account & Project",
    include_debug=False,
    list_id=None,
    start_page=1,
    max_pages=None,
):
    list_info = None
    if list_id:
        list_info = {"ID": list_id, "Name": list_name}
    else:
        list_info = get_list_by_name(token_obj, list_name)
        if not list_info:
            alt_name = None
            if list_name.startswith("*"):
                alt_name = list_name.lstrip("*").strip()
            else:
                alt_name = f"*{list_name}"
            if alt_name:
                list_info = get_list_by_name(token_obj, alt_name)
    if not list_info:
        if include_debug:
            return {
                "error": "List not found",
                "requested": list_name,
                "normalized": _normalize_list_name(list_name),
                "available": [l.get("Name") for l in get_all_lists(token_obj)],
            }
        return []

    list_id = list_info.get("ID")
    accounts = _get_list_children(
        token_obj,
        list_id,
        start_page=start_page,
        max_pages=max_pages,
    )

    grouped = {}
    for account_item in accounts:
        account_text = (
            account_item.get("value")
            or account_item.get("Value")
            or account_item.get("shortCode")
            or account_item.get("code")
            or ""
        )
        account_number, account_name = _parse_account_from_text(account_text)
        if not account_number:
            account_number = account_item.get("code") or account_item.get("shortCode") or account_text

        if account_number not in grouped:
            grouped[account_number] = {
                "account_number": account_number,
                "account_name": account_name,
                "projects": [],
            }

        children = _get_list_children(
            token_obj,
            list_id,
            parent_item_id=account_item.get("id"),
            start_page=1,
            max_pages=max_pages,
        )

        if not children:
            grouped[account_number]["projects"].append({
                "code": account_item.get("code") or account_item.get("shortCode"),
                "text": account_text,
                "is_deleted": account_item.get("isDeleted", False),
            })
            continue

        for child in children:
            child_text = (
                child.get("value")
                or child.get("Value")
                or child.get("shortCode")
                or child.get("code")
                or ""
            )
            grouped[account_number]["projects"].append({
                "code": child.get("code") or child.get("shortCode"),
                "text": child_text,
                "is_deleted": child.get("isDeleted", False),
            })

    return list(grouped.values())

def get_invoices(token_obj, report_id, owner_login=None):
    token = valid_token(token_obj)

    AIR_TYPES   = ["Air/Ticket", "Airfare", "CTA", "BTA"]
    HOTEL_TYPES = ["Hotel", "Lodging"]
    TAXI_TYPES  = ["Taxi", "Cab", "Ground Transport"]

    url = f"{token_obj.geolocation}/api/v3.0/expense/entries"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }

    params = {"reportID": report_id, "limit": 50}
    if owner_login:
        params["user"] = owner_login

    r = _session.get(
        url,
        headers=headers,
        params=params,
        timeout=60
    )
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
    entries = _safe_json(r).get("Items", [])

    # Some tenants expect reportId casing; retry once if empty.
    if not entries:
        r = _session.get(
            url,
            headers=headers,
            params={"reportId": report_id, **({"user": owner_login} if owner_login else {}), "limit": 50},
            timeout=60
        )
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
        entries = _safe_json(r).get("Items", [])

    grouped = {"air_ticket": [], "hotel": [], "taxi": [], "other": []}
    
    if not entries:
        logger.warning("No entries found for report_id=%s", report_id)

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


def _normalize_receipt_url(url):
    if not url:
        return url
    return url.replace("&amp;", "&")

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
    return _normalize_receipt_url(url.text) if url is not None else None

def get_entry_receipt_url(token_obj, entry_id):
    token = valid_token(token_obj)
    r = _session.get(
        f"{token_obj.geolocation}/api/image/v1.0/expenseentry/{entry_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=60
    )
    r.raise_for_status()
    root = ET.fromstring(r.content)
    ns = {"ns": "http://www.concursolutions.com/api/image/2011/02"}
    url = root.find("ns:Url", ns)
    return _normalize_receipt_url(url.text) if url is not None else None
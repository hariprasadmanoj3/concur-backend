import requests, base64, json, logging
from django.conf import settings
from django.utils import timezone
from datetime import timedelta
from xml.etree import ElementTree as ET
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from uuid import UUID

TOKEN_URL = f"{settings.CONCUR_BASE_URL}/oauth2/v0/token"

logger = logging.getLogger(__name__)

# Reusable session with retry
_session = requests.Session()
_session.trust_env = False
_retry = Retry(
    total=3,
    backoff_factor=0.5,
    status_forcelist=[429, 500, 502, 503, 504],
    allowed_methods=["GET", "POST"]
)
_session.mount("https://", HTTPAdapter(max_retries=_retry))

_image_session = requests.Session()
_image_session.trust_env = False
_image_retry = Retry(
    total=2,
    backoff_factor=0.3,
    status_forcelist=[429, 502, 503, 504],
    allowed_methods=["GET"],
)
_image_session.mount("https://", HTTPAdapter(max_retries=_image_retry))

_entry_index_cache = {}
_ENTRY_INDEX_TTL_SECONDS = 300
_request_index_cache = {}
_REQUEST_INDEX_TTL_SECONDS = 300
_cascade_index_cache = {}
_CASCADE_INDEX_TTL_SECONDS = 300
_report_summary_cache = {}
_REPORT_SUMMARY_TTL_SECONDS = 300
_list_items_cache = {}
_LIST_ITEMS_TTL_SECONDS = 600
_all_lists_cache = {}
_ALL_LISTS_TTL_SECONDS = 600
_cost_object_info_cache = {}
_COST_OBJECT_INFO_TTL_SECONDS = 600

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

def _is_user_query_denied(r):
    if r.status_code != 403:
        return False
    try:
        data = r.json()
        text = json.dumps(data)
    except Exception:
        text = r.text or ""
    lowered = text.lower()
    return (
        "user query string parameter" in lowered
        or "web services admin role" in lowered
        or "proxy logon role" in lowered
    )

def _is_invalid_offset(r):
    if r.status_code != 400:
        return False
    try:
        data = r.json()
        text = json.dumps(data)
    except Exception:
        text = r.text or ""
    return "invalid offset" in text.lower()

def _get_entry_value(entry, path):
    if not path:
        return None
    parts = path.split(".")
    val = entry
    for part in parts:
        if val is None:
            return None
        if isinstance(val, dict):
            val = val.get(part)
        else:
            return None
    return val

def _normalize_scalar(val):
    if isinstance(val, dict):
        for key in ("Value", "value", "Code", "code", "Name", "name", "Text", "text"):
            if val.get(key) is not None:
                return val.get(key)
        return None
    return val

def _stringify_value(val):
    if val is None:
        return None
    text = str(val).strip()
    return text if text else None

def _split_code_label(text):
    text = _stringify_value(text)
    if not text:
        return None, None
    if text.startswith("(") and ")" in text:
        code, label = text[1:].split(")", 1)
        return _stringify_value(code), _stringify_value(label)
    return None, text

def _field_candidate_paths(path):
    path = _stringify_value(path)
    if not path:
        return []
    paths = [path]
    if "." in path:
        base, leaf = path.rsplit(".", 1)
        if leaf.lower() in {"value", "code", "name", "text"}:
            paths.append(base)
    return paths

def _field_pair_from_raw(raw):
    if isinstance(raw, dict):
        code = _stringify_value(
            raw.get("Code")
            or raw.get("code")
            or raw.get("ShortCode")
            or raw.get("shortCode")
            or raw.get("ID")
            or raw.get("id")
        )
        text = _stringify_value(
            raw.get("Value")
            or raw.get("value")
            or raw.get("Name")
            or raw.get("name")
            or raw.get("Text")
            or raw.get("text")
        )
        if not code:
            code, parsed_text = _split_code_label(text)
            text = parsed_text or text
        if not text:
            text = code
        return {"code": code or text, "text": text or code}

    text = _stringify_value(_normalize_scalar(raw))
    if not text:
        return {"code": None, "text": None}
    code, parsed_text = _split_code_label(text)
    return {"code": code or text, "text": parsed_text or text}

def _first_field_pair(source, paths):
    if not isinstance(source, dict):
        return {"code": None, "text": None}

    scalar_fallback = None
    for path in paths:
        for candidate in _field_candidate_paths(path):
            raw = _get_entry_value(source, candidate)
            if raw is None:
                continue
            pair = _field_pair_from_raw(raw)
            if isinstance(raw, dict) and (pair["code"] or pair["text"]):
                return pair
            if scalar_fallback is None and (pair["code"] or pair["text"]):
                scalar_fallback = pair

    return scalar_fallback or {"code": None, "text": None}

def _option_key(value):
    value = _stringify_value(value)
    return value.lower() if value else ""

def _pair_keys(pair):
    keys = set()
    if pair:
        for value in (pair.get("code"), pair.get("text"), _format_pair_label(pair)):
            key = _option_key(value)
            if key:
                keys.add(key)
    return keys

def _format_pair_label(pair):
    if not pair:
        return None
    code = _stringify_value(pair.get("code"))
    text = _stringify_value(pair.get("text"))
    if code and text and code != text:
        return f"({code}) {text}"
    return text or code

def _pair_option(pair, **extra):
    label = _format_pair_label(pair)
    code = _stringify_value(pair.get("code") if pair else None) or label
    text = _stringify_value(pair.get("text") if pair else None) or label
    option = {
        "code": code,
        "name": label or code,
        "label": label or code,
        "text": text,
    }
    option.update({k: v for k, v in extra.items() if v is not None})
    return option

def _has_pair(pair):
    return bool(pair and (pair.get("code") or pair.get("text")))

def _prefer_pair(primary, fallback):
    return primary if _has_pair(primary) else fallback

def _list_item_pair(item):
    if not isinstance(item, dict):
        return {"code": None, "text": None}
    return _field_pair_from_raw({
        "Code": item.get("code") or item.get("Code") or item.get("shortCode") or item.get("ShortCode"),
        "Value": (
            item.get("value")
            or item.get("Value")
            or item.get("name")
            or item.get("Name")
            or item.get("text")
            or item.get("Text")
        ),
        "ID": item.get("id") or item.get("ID"),
    })

def _list_item_option(item):
    pair = _list_item_pair(item)
    return _pair_option(pair, id=item.get("id") or item.get("ID"))

def _list_info_id(item):
    if not isinstance(item, dict):
        return None
    return item.get("id") or item.get("ID")

def _list_info_name(item):
    if not isinstance(item, dict):
        return None
    return (
        item.get("value")
        or item.get("Value")
        or item.get("name")
        or item.get("Name")
    )

def _entry_account_pair(entry):
    return _first_field_pair(entry, [
        "OrgUnit1",
        "OrgUnit1.Value",
        "OrgUnit1.Code",
        settings.CONCUR_ENTRY_ACCOUNT_FIELD,
    ])

def _entry_project_pair(entry):
    return _first_field_pair(entry, [
        "OrgUnit2",
        "OrgUnit2.Value",
        "OrgUnit2.Code",
        settings.CONCUR_ENTRY_PROJECT_FIELD,
        "Custom24",
        "Custom24.Value",
    ])

def _entry_employee_pair(entry):
    pair = _first_field_pair(entry, [
        "Custom29",
        "Custom29.Value",
        settings.CONCUR_ENTRY_EMPLOYEE_FIELD,
        "EmployeeID",
        "EmployeeID.Value",
        "OwnerEmployeeID",
        "OwnerEmpID",
        "OwnerLoginID",
    ])
    if not pair.get("code") and not pair.get("text"):
        value = _stringify_value(entry.get("OwnerEmployeeID") or entry.get("OwnerEmpID") or entry.get("OwnerLoginID"))
        pair = {"code": value, "text": value}
    return pair

def _entry_trf_pair(entry):
    return _first_field_pair(entry, [
        "Custom15",
        "Custom15.Value",
        "Custom15.Code",
        settings.CONCUR_ENTRY_TRF_FIELD,
        "RequestID",
        "RequestId",
        "ReportNumber",
    ])

def _report_account_pair(report):
    return _first_field_pair(report, [
        "OrgUnit1",
        "OrgUnit1.Value",
        "OrgUnit1.Code",
        settings.CONCUR_REPORT_ACCOUNT_FIELD,
    ])

def _report_project_pair(report):
    return _first_field_pair(report, [
        "OrgUnit2",
        "OrgUnit2.Value",
        "OrgUnit2.Code",
        settings.CONCUR_REPORT_PROJECT_FIELD,
    ])

def _report_employee_pair(report):
    pair = _first_field_pair(report, [
        settings.CONCUR_REPORT_EMPLOYEE_FIELD,
        "OwnerEmployeeID",
        "OwnerEmpID",
        "OwnerLoginID",
        "OwnerName",
    ])
    if not pair.get("code") and not pair.get("text"):
        value = _stringify_value(report.get("OwnerEmployeeID") or report.get("OwnerEmpID") or report.get("OwnerLoginID"))
        pair = {"code": value, "text": value}
    return pair

def _report_trf_pair(report):
    value = _stringify_value(
        _normalize_scalar(_get_entry_value(report, settings.CONCUR_REPORT_TRF_FIELD))
        or report.get("ReportNumber")
        or report.get("Name")
    )
    return {"code": value, "text": value}

def _pair_matches(pair, selected):
    selected_key = _option_key(selected)
    return selected_key in _pair_keys(pair) if selected_key else False

def _normalize_label(text):
    if not text:
        return ""
    normalized = str(text).strip().lower()
    return normalized.replace("\u2019", "'").replace("\u2018", "'")

def _extract_items(data):
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        return []
    for key in ("items", "Items", "content", "data", "requests", "Results", "result"):
        value = data.get(key)
        if isinstance(value, list):
            return value
    return []

def _get_request_id(req):
    if not isinstance(req, dict):
        return None
    return req.get("requestId") or req.get("requestID") or req.get("RequestID") or req.get("ID") or req.get("id")

def _is_uuid(value):
    value = _stringify_value(value)
    if not value:
        return False
    try:
        UUID(value)
    except (TypeError, ValueError):
        return False
    return True

def _get_request_uuid(req):
    if not isinstance(req, dict):
        return None
    for key in ("id", "ID", "uuid", "UUID", "requestUuid", "requestUUID"):
        value = req.get(key)
        if _is_uuid(value):
            return value
    return None

def _request_matches_id(req, request_id):
    selected_key = _option_key(request_id)
    if not selected_key:
        return False

    candidates = [
        _get_request_id(req),
        _get_request_uuid(req),
        _get_request_name(req),
        req.get("requestNumber") if isinstance(req, dict) else None,
        req.get("RequestNumber") if isinstance(req, dict) else None,
        _get_request_value(req, settings.CONCUR_REQUEST_TRF_FIELD),
    ]
    return selected_key in {_option_key(value) for value in candidates if _stringify_value(value)}

def _request_api_base(token_obj):
    base_path = settings.CONCUR_REQUEST_BASE_PATH or "/travelrequest/v4"
    if not base_path.startswith("/"):
        base_path = f"/{base_path}"
    return f"{token_obj.geolocation}{base_path}"

def _get_request_custom_fields(req):
    if not isinstance(req, dict):
        return []
    for key in ("customFields", "customFieldValues", "customFieldData", "customData", "CustomFields"):
        fields = req.get(key)
        if isinstance(fields, list):
            return fields
    return []

def _get_request_custom_field_value(req, label=None, field_id=None):
    fields = _get_request_custom_fields(req)
    if label:
        target = _normalize_label(label)
        for field in fields:
            field_label = field.get("label") or field.get("Label") or field.get("name") or field.get("Name")
            if _normalize_label(field_label) == target:
                value = (
                    field.get("value")
                    or field.get("Value")
                    or field.get("listItem")
                    or field.get("listItemId")
                    or field.get("ListItemID")
                    or field.get("code")
                    or field.get("Code")
                )
                return _normalize_scalar(value) or _normalize_scalar(field)
    if field_id:
        for field in fields:
            if str(field.get("id") or field.get("ID")) == str(field_id):
                value = (
                    field.get("value")
                    or field.get("Value")
                    or field.get("listItem")
                    or field.get("listItemId")
                    or field.get("ListItemID")
                    or field.get("code")
                    or field.get("Code")
                )
                return _normalize_scalar(value) or _normalize_scalar(field)
    return None

def _get_request_value(req, mapping):
    if not mapping:
        return None
    if mapping.startswith("custom_label:"):
        return _get_request_custom_field_value(req, label=mapping.split(":", 1)[1])
    if mapping.startswith("custom_id:"):
        return _get_request_custom_field_value(req, field_id=mapping.split(":", 1)[1])
    return _normalize_scalar(_get_entry_value(req, mapping))

def _iter_entries_for_reports(token_obj, date_after=None, user_all=None, max_reports=None):
    reports = get_all_reports(
        token_obj,
        date_after=date_after,
        user_all=user_all,
        max_reports=max_reports,
    )
    for rep in reports:
        report_id = rep.get("ID")
        if not report_id:
            continue
        entries = get_expense_entries(token_obj, report_id)
        for entry in entries:
            yield entry

def _build_entry_index(token_obj, user_all=None, max_reports=None):
    reports = get_all_reports(
        token_obj,
        date_after=_default_date_after(),
        user_all=user_all,
        max_reports=max_reports,
    )
    report_index = {r.get("ID"): r for r in reports if r.get("ID")}

    request_index = {}
    if settings.CONCUR_USE_REQUEST_API:
        requests_list = get_all_requests(token_obj, user_all=user_all, max_requests=max_reports)
        for req in requests_list:
            req_id = _get_request_id(req)
            if req_id:
                request_index[str(req_id)] = req

    clusters = set()
    accounts = {}
    projects = {}
    employees = {}
    trfs = {}
    trf_numbers = {}

    for rep in reports:
        report_id = rep.get("ID")
        if not report_id:
            continue

        owner_login = rep.get("OwnerLoginID") if user_all else None

        # Prefer report-level fields for mapping; fall back to entry-level only when needed.
        cluster_val = _stringify_value(_normalize_scalar(_get_entry_value(rep, settings.CONCUR_REPORT_CLUSTER_FIELD)))
        account_val = _stringify_value(_normalize_scalar(_get_entry_value(rep, settings.CONCUR_REPORT_ACCOUNT_FIELD)))
        project_val = _stringify_value(_normalize_scalar(_get_entry_value(rep, settings.CONCUR_REPORT_PROJECT_FIELD)))
        employee_val = _stringify_value(_normalize_scalar(_get_entry_value(rep, settings.CONCUR_REPORT_EMPLOYEE_FIELD)))
        if not employee_val:
            employee_val = _stringify_value(rep.get("OwnerLoginID") or rep.get("OwnerEmployeeID") or rep.get("OwnerEmpID"))

        trf_values = set()
        trf_val = _stringify_value(_normalize_scalar(_get_entry_value(rep, settings.CONCUR_REPORT_TRF_FIELD)))
        if not trf_val:
            trf_val = _stringify_value(rep.get("ReportNumber") or rep.get("Name"))
        if trf_val:
            trf_values.add(trf_val)

        need_entries = not (cluster_val and account_val and project_val and employee_val and trf_values)
        if need_entries:
            entries = get_expense_entries(token_obj, report_id, owner_login=owner_login)
            for entry in entries:
                if not cluster_val:
                    cluster_val = _stringify_value(_normalize_scalar(_get_entry_value(entry, settings.CONCUR_ENTRY_CLUSTER_FIELD))) or cluster_val
                if not account_val:
                    account_val = _stringify_value(_normalize_scalar(_get_entry_value(entry, settings.CONCUR_ENTRY_ACCOUNT_FIELD))) or account_val
                if not project_val:
                    project_val = _stringify_value(_normalize_scalar(_get_entry_value(entry, settings.CONCUR_ENTRY_PROJECT_FIELD))) or project_val
                if not employee_val:
                    employee_val = _stringify_value(_normalize_scalar(_get_entry_value(entry, settings.CONCUR_ENTRY_EMPLOYEE_FIELD))) or employee_val
                if not trf_values:
                    entry_trf = _stringify_value(_normalize_scalar(_get_entry_value(entry, settings.CONCUR_ENTRY_TRF_FIELD)))
                    if entry_trf:
                        trf_values.add(entry_trf)
                if cluster_val and account_val and project_val and employee_val and trf_values:
                    break

        if request_index and trf_values:
            request_obj = None
            for trf_value in trf_values:
                request_obj = request_index.get(str(trf_value))
                if request_obj:
                    break
            if request_obj:
                cluster_val = _stringify_value(_normalize_scalar(_get_request_value(request_obj, settings.CONCUR_REQUEST_CLUSTER_FIELD))) or cluster_val
                account_val = _stringify_value(_normalize_scalar(_get_request_value(request_obj, settings.CONCUR_REQUEST_ACCOUNT_FIELD))) or account_val
                project_val = _stringify_value(_normalize_scalar(_get_request_value(request_obj, settings.CONCUR_REQUEST_PROJECT_FIELD))) or project_val
                employee_val = _stringify_value(_normalize_scalar(_get_request_value(request_obj, settings.CONCUR_REQUEST_EMPLOYEE_FIELD))) or employee_val
                request_trf = _stringify_value(_normalize_scalar(_get_request_value(request_obj, settings.CONCUR_REQUEST_TRF_FIELD)))
                if request_trf:
                    trf_values.add(request_trf)

        if cluster_val:
            clusters.add(cluster_val)
        if cluster_val and account_val:
            accounts.setdefault(cluster_val, set()).add(account_val)
        if cluster_val and account_val and project_val:
            projects.setdefault((cluster_val, account_val), set()).add(project_val)
        if cluster_val and account_val and project_val and employee_val:
            employees.setdefault((cluster_val, account_val, project_val), set()).add(employee_val)
            trfs.setdefault((cluster_val, account_val, project_val, employee_val), set()).add(report_id)
            if trf_values:
                trf_numbers.setdefault(report_id, set()).update(trf_values)

    return {
        "clusters": clusters,
        "accounts": accounts,
        "projects": projects,
        "employees": employees,
        "trfs": trfs,
        "trf_numbers": trf_numbers,
        "report_index": report_index,
        "request_index": request_index,
    }

def _get_entry_index(token_obj, cache_key=None, user_all=None, max_reports=None):
    key = (cache_key, user_all, max_reports, settings.CONCUR_USE_REQUEST_API)
    now = timezone.now().timestamp()
    cached = _entry_index_cache.get(key)
    if cached:
        ts, data = cached
        if now - ts <= _ENTRY_INDEX_TTL_SECONDS:
            return data
    data = _build_entry_index(token_obj, user_all=user_all, max_reports=max_reports)
    _entry_index_cache[key] = (now, data)
    return data

def get_all_reports(token_obj, date_after=None, user_all=None, max_reports=None):
    token = valid_token(token_obj)
    params = {"limit": 100}
    use_user_all = settings.CONCUR_USE_USER_ALL if user_all is None else user_all
    if use_user_all:
        params["user"] = "ALL"
    if date_after:
        params["createDateAfter"] = date_after

    items = []
    offset = 1
    page_size = params["limit"]
    seen_first_id = None
    use_offset = True

    while True:
        page_params = {**params}
        if use_offset:
            page_params["offset"] = offset
        r = _session.get(
            f"{token_obj.geolocation}/api/v3.0/expense/reports",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
            params=page_params,
            timeout=90
        )
        if r.status_code != 200 and use_user_all and _is_user_query_denied(r):
            use_user_all = False
            params.pop("user", None)
            page_params = {**params, "offset": offset}
            r = _session.get(
                f"{token_obj.geolocation}/api/v3.0/expense/reports",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                params=page_params,
                timeout=90
            )
        if r.status_code != 200 and use_offset and _is_invalid_offset(r):
            use_offset = False
            page_params = {**params}
            r = _session.get(
                f"{token_obj.geolocation}/api/v3.0/expense/reports",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                },
                params=page_params,
                timeout=90
            )
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")

        data = _safe_json(r)
        batch = data.get("Items", [])
        if not batch:
            break

        first_id = batch[0].get("ID")
        if first_id and first_id == seen_first_id:
            break
        seen_first_id = first_id

        items.extend(batch)
        if max_reports is not None and len(items) >= max_reports:
            return items[:max_reports]

        if not use_offset:
            break
        if len(batch) < page_size:
            break
        offset += page_size

    return items

def get_all_requests(token_obj, user_all=None, max_requests=None):
    token = valid_token(token_obj)
    params = {"limit": 100}
    if settings.CONCUR_REQUEST_USE_USER_ID:
        if user_all:
            params["view"] = "ALL"
        elif token_obj.user_id and _is_uuid(token_obj.user_id):
            params["userId"] = token_obj.user_id

    items = []
    offset = 0
    limit = params["limit"]

    while True:
        page_params = {**params, "offset": offset}
        r = _session.get(
            f"{_request_api_base(token_obj)}/requests",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
            params=page_params,
            timeout=60,
        )
        if r.status_code != 200:
            raise Exception(f"Concur request error {r.status_code}: {r.text[:500]}")

        data = _safe_json(r)
        batch = _extract_items(data)
        if not batch:
            break

        items.extend(batch)
        if max_requests is not None and len(items) >= max_requests:
            return items[:max_requests]

        if len(batch) < limit:
            break
        offset += limit

    return items

def _get_request_name(req):
    if not isinstance(req, dict):
        return None
    return req.get("name") or req.get("Name") or req.get("requestName") or req.get("RequestName")

def _get_request_status(req):
    if not isinstance(req, dict):
        return None
    return (
        req.get("status")
        or req.get("Status")
        or req.get("approvalStatus")
        or req.get("ApprovalStatus")
        or req.get("approvalStatusName")
        or req.get("ApprovalStatusName")
    )

def _get_request_date(req):
    if not isinstance(req, dict):
        return None
    return (
        req.get("startDate")
        or req.get("StartDate")
        or req.get("createDate")
        or req.get("CreateDate")
        or req.get("submittedDate")
        or req.get("SubmitDate")
    )

def get_all_lists(token_obj):
    # Check cache first
    cache_key = token_obj.geolocation
    now = timezone.now().timestamp()
    cached = _all_lists_cache.get(cache_key)
    if cached:
        ts, data = cached
        if now - ts <= _ALL_LISTS_TTL_SECONDS:
            return data

    token = valid_token(token_obj)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    items = []
    page = 1

    while True:
        r = _session.get(
            f"{token_obj.geolocation}/list/v4/lists",
            headers=headers,
            params={"page": page, "isDeleted": "false"},
            timeout=60
        )
        if r.status_code != 200:
            logger.warning("List v4 fetch failed; trying legacy list lookup. %s", r.text[:500])
            legacy = _session.get(
                f"{token_obj.geolocation}/api/v3.0/common/lists",
                headers=headers,
                params={"limit": 100},
                timeout=60
            )
            if legacy.status_code != 200:
                raise Exception(f"Concur error {legacy.status_code}: {legacy.text[:500]}")
            items = _safe_json(legacy).get("Items", [])
            break

        data = _safe_json(r)
        batch = _extract_items(data)
        items.extend(batch)

        page_info = data.get("page", {})
        total_pages = page_info.get("totalPages")
        if not total_pages or page >= total_pages or not batch:
            break
        page += 1

    _all_lists_cache[cache_key] = (now, items)
    return items

def _normalize_list_name(name):
    if not name:
        return ""
    return " ".join(name.strip().lower().split())

def get_list_by_name(token_obj, list_name):
    lists = get_all_lists(token_obj)
    target = _normalize_list_name(list_name)
    for item in lists:
        if _normalize_list_name(_list_info_name(item)) == target:
            return item
    return None

def get_lists_summary(token_obj):
    lists = get_all_lists(token_obj)
    return [
        {
            "id": _list_info_id(item),
            "name": _list_info_name(item),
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
    use_page_size = bool(settings.CONCUR_LIST_PAGE_SIZE)

    if parent_item_id:
        endpoint = f"{token_obj.geolocation}/list/v4/lists/{list_id}/items/{parent_item_id}/children"
    else:
        endpoint = f"{token_obj.geolocation}/list/v4/lists/{list_id}/children"

    while True:
        params = {"page": page, "isDeleted": "false"}
        if use_page_size:
            params["size"] = settings.CONCUR_LIST_PAGE_SIZE
        r = _session.get(
            endpoint,
            headers=headers,
            params=params,
            timeout=60
        )
        if r.status_code in (400, 403) and "size" in params:
            use_page_size = False
            params.pop("size", None)
            r = _session.get(
                endpoint,
                headers=headers,
                params=params,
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

def _get_cost_object_list_info(token_obj):
    list_id = settings.CONCUR_COST_OBJECT_LIST_ID
    list_name = settings.CONCUR_COST_OBJECT_LIST_NAME or "*UST Cost Object"
    if list_id:
        return {"ID": list_id, "Name": list_name or list_id}

    # Check cache to avoid repeated list lookups
    cache_key = (token_obj.geolocation, list_name)
    now = timezone.now().timestamp()
    cached = _cost_object_info_cache.get(cache_key)
    if cached:
        ts, data = cached
        if now - ts <= _COST_OBJECT_INFO_TTL_SECONDS:
            return data

    list_info = get_list_by_name(token_obj, list_name)
    if not list_info and list_name:
        alt_name = list_name.lstrip("*").strip() if list_name.startswith("*") else f"*{list_name}"
        list_info = get_list_by_name(token_obj, alt_name)

    if list_info:
        _cost_object_info_cache[cache_key] = (now, list_info)
    return list_info

def _get_cached_list_children(token_obj, list_id, parent_item_id=None, start_page=1, max_pages=None):
    key = (
        token_obj.geolocation,
        list_id,
        parent_item_id or "",
        start_page,
        max_pages or "",
    )
    now = timezone.now().timestamp()
    cached = _list_items_cache.get(key)
    if cached:
        ts, data = cached
        if now - ts <= _LIST_ITEMS_TTL_SECONDS:
            return data

    data = _get_list_children(
        token_obj,
        list_id,
        parent_item_id=parent_item_id,
        start_page=start_page,
        max_pages=max_pages,
    )
    _list_items_cache[key] = (now, data)
    return data

def _get_cost_object_accounts(token_obj):
    list_info = _get_cost_object_list_info(token_obj)
    if not list_info:
        return []

    list_id = _list_info_id(list_info)
    items = _get_cached_list_children(token_obj, list_id)
    accounts = []
    for item in items:
        option = _list_item_option(item)
        if option.get("code"):
            option["list_id"] = list_id
            accounts.append(option)

    return sorted(accounts, key=lambda item: (item.get("name") or "").lower())

def _find_cost_object_account(token_obj, account_code):
    selected_key = _option_key(account_code)
    if not selected_key:
        return None

    for option in _get_cost_object_accounts(token_obj):
        option_keys = {
            _option_key(option.get("code")),
            _option_key(option.get("text")),
            _option_key(option.get("name")),
            _option_key(option.get("label")),
            _option_key(option.get("id")),
        }
        if selected_key in option_keys:
            return option
    return None

def _get_cost_object_projects(token_obj, account_code):
    account = _find_cost_object_account(token_obj, account_code)
    if not account or not account.get("id") or not account.get("list_id"):
        return []

    children = _get_cached_list_children(
        token_obj,
        account["list_id"],
        parent_item_id=account["id"],
    )
    projects = []
    for child in children:
        option = _list_item_option(child)
        if option.get("code"):
            projects.append(option)

    return sorted(projects, key=lambda item: (item.get("name") or "").lower())

def get_clusters_from_list(token_obj):
    list_id = settings.CONCUR_CLUSTER_LIST_ID
    list_name = settings.CONCUR_CLUSTER_LIST_NAME
    list_info = None
    if list_id:
        list_info = {"ID": list_id, "Name": list_name or list_id}
    elif list_name:
        list_info = get_list_by_name(token_obj, list_name)
        if not list_info:
            alt_name = f"*{list_name.lstrip('*').strip()}" if list_name else None
            if alt_name:
                list_info = get_list_by_name(token_obj, alt_name)
    if not list_info:
        return []

    items = _get_list_children(token_obj, _list_info_id(list_info))
    clusters = []
    for item in items:
        value = (
            item.get("value")
            or item.get("Value")
            or item.get("shortCode")
            or item.get("code")
            or item.get("name")
            or item.get("Name")
        )
        value = _stringify_value(value)
        if value:
            clusters.append({"name": value, "code": value})

    return sorted(clusters, key=lambda c: c["name"].lower())

def get_clusters(token_obj, user_all=None, max_reports=None, cache_key=None):
    if settings.CONCUR_CLUSTER_LIST_NAME or settings.CONCUR_CLUSTER_LIST_ID:
        try:
            clusters = get_clusters_from_list(token_obj)
            if clusters:
                return clusters
            logger.warning("Cluster list returned no items; falling back to entry index.")
        except Exception as exc:
            logger.warning("Cluster list fetch failed; falling back to entry index. %s", exc)
    index = _get_entry_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    return [{"name": v, "code": v} for v in sorted(index["clusters"])]

def _add_option(bucket, pair, **extra):
    if not _has_pair(pair):
        return None
    option = _pair_option(pair, **extra)
    key = _option_key(option.get("code") or option.get("name"))
    if key and key not in bucket:
        bucket[key] = option
    return key

def _build_cascade_index(token_obj, user_all=None, max_reports=None):
    reports = get_all_reports(
        token_obj,
        date_after=_default_date_after(),
        user_all=user_all,
        max_reports=max_reports,
    )
    report_index = {r.get("ID"): r for r in reports if r.get("ID")}

    request_index = {}
    if settings.CONCUR_USE_REQUEST_API:
        try:
            requests_list = get_all_requests(token_obj, user_all=user_all, max_requests=max_reports)
            for req in requests_list:
                req_id = _get_request_id(req)
                if req_id:
                    request_index[str(req_id)] = req
        except Exception as exc:
            logger.warning("Request API index fetch failed; continuing with expense reports. %s", exc)

    accounts = {}
    projects = {}
    trfs = {}
    employees = {}

    for rep in reports:
        report_id = rep.get("ID")
        if not report_id:
            continue

        owner_login = rep.get("OwnerLoginID") if user_all else None
        report_account = _report_account_pair(rep)
        report_project = _report_project_pair(rep)
        report_employee = _report_employee_pair(rep)
        report_trf = _report_trf_pair(rep)

        entries = get_expense_entries(token_obj, report_id, owner_login=owner_login)
        if not entries:
            entries = [{}]

        for entry in entries:
            account_pair = _prefer_pair(_entry_account_pair(entry), report_account)
            project_pair = _prefer_pair(_entry_project_pair(entry), report_project)
            employee_pair = _prefer_pair(_entry_employee_pair(entry), report_employee)
            trf_pair = _prefer_pair(_entry_trf_pair(entry), report_trf)

            account_key = _add_option(accounts, account_pair)
            project_key = _add_option(projects.setdefault(account_key, {}), project_pair) if account_key else None
            if not account_key or not project_key:
                continue

            account_keys = _pair_keys(account_pair) or {account_key}
            project_keys = _pair_keys(project_pair) or {project_key}
            for key in account_keys:
                accounts.setdefault(key, accounts[account_key])
                for pkey in project_keys:
                    projects.setdefault(key, {}).setdefault(pkey, projects[account_key][project_key])

            request_obj = request_index.get(str(trf_pair.get("code") or trf_pair.get("text"))) if _has_pair(trf_pair) else None
            request_name = _get_request_name(request_obj)
            request_status = _get_request_status(request_obj)
            request_date = _get_request_date(request_obj)

            trf_option = {
                "id": report_id,
                "name": request_name or rep.get("Name") or report_id,
                "report_number": rep.get("ReportNumber"),
                "trf_number": trf_pair.get("code") or trf_pair.get("text") or rep.get("ReportNumber"),
                "total": rep.get("Total"),
                "currency": rep.get("CurrencyCode"),
                "status": request_status or rep.get("ApprovalStatusName"),
                "date": request_date or rep.get("CreateDate"),
                "account_code": accounts[account_key].get("code"),
                "project_code": projects[account_key][project_key].get("code"),
            }
            for akey in account_keys:
                for pkey in project_keys:
                    trfs.setdefault((akey, pkey), {})[report_id] = trf_option
                    _add_option(employees.setdefault((akey, pkey, report_id), {}), employee_pair)

    return {
        "accounts": accounts,
        "projects": projects,
        "trfs": trfs,
        "employees": employees,
        "report_index": report_index,
        "request_index": request_index,
    }

def _get_cascade_index(token_obj, cache_key=None, user_all=None, max_reports=None):
    key = (cache_key, user_all, max_reports, settings.CONCUR_USE_REQUEST_API)
    now = timezone.now().timestamp()
    cached = _cascade_index_cache.get(key)
    if cached:
        ts, data = cached
        if now - ts <= _CASCADE_INDEX_TTL_SECONDS:
            return data

    data = _build_cascade_index(token_obj, user_all=user_all, max_reports=max_reports)
    _cascade_index_cache[key] = (now, data)
    return data

def _build_report_summary_index(token_obj, user_all=None, max_reports=None):
    reports = get_all_reports(
        token_obj,
        date_after=_default_date_after(),
        user_all=user_all,
        max_reports=max_reports,
    )

    accounts = {}
    projects = {}
    trfs = {}
    report_index = {}

    for rep in reports:
        report_id = rep.get("ID")
        if not report_id:
            continue

        report_index[report_id] = rep
        account_pair = _report_account_pair(rep)
        project_pair = _report_project_pair(rep)
        trf_pair = _report_trf_pair(rep)

        account_key = _add_option(accounts, account_pair)
        project_key = _add_option(projects.setdefault(account_key, {}), project_pair) if account_key else None
        if not account_key or not project_key:
            continue

        account_keys = _pair_keys(account_pair) or {account_key}
        project_keys = _pair_keys(project_pair) or {project_key}
        for key in account_keys:
            accounts.setdefault(key, accounts[account_key])
            for pkey in project_keys:
                projects.setdefault(key, {}).setdefault(pkey, projects[account_key][project_key])
                trfs.setdefault((key, pkey), {})[report_id] = {
                    "id": report_id,
                    "name": rep.get("Name") or report_id,
                    "report_number": rep.get("ReportNumber"),
                    "trf_number": trf_pair.get("code") or trf_pair.get("text") or rep.get("ReportNumber"),
                    "total": rep.get("Total"),
                    "currency": rep.get("CurrencyCode"),
                    "status": rep.get("ApprovalStatusName"),
                    "date": rep.get("CreateDate"),
                    "account_code": accounts[account_key].get("code"),
                    "project_code": projects[account_key][project_key].get("code"),
                }

    return {
        "accounts": accounts,
        "projects": projects,
        "trfs": trfs,
        "report_index": report_index,
    }

def _get_report_summary_index(token_obj, cache_key=None, user_all=None, max_reports=None):
    key = (cache_key, user_all, max_reports)
    now = timezone.now().timestamp()
    cached = _report_summary_cache.get(key)
    if cached:
        ts, data = cached
        if now - ts <= _REPORT_SUMMARY_TTL_SECONDS:
            return data

    data = _build_report_summary_index(token_obj, user_all=user_all, max_reports=max_reports)
    _report_summary_cache[key] = (now, data)
    return data

def _sort_options(options):
    unique = {}
    for item in options:
        key = _option_key(item.get("code") or item.get("name"))
        if key and key not in unique:
            unique[key] = item
    return sorted(unique.values(), key=lambda item: (item.get("name") or item.get("code") or "").lower())

def get_accounts(token_obj, user_all=None, max_reports=None, cache_key=None):
    import time
    # Prioritize the *UST Cost Object list from List Management
    t0 = time.time()
    try:
        accounts = _get_cost_object_accounts(token_obj)
        elapsed = time.time() - t0
        if accounts:
            logger.info("Accounts loaded from *UST Cost Object list (%d items) in %.1fs", len(accounts), elapsed)
            return accounts
        else:
            logger.warning("Cost object list returned 0 accounts after %.1fs; falling back to report index.", elapsed)
    except Exception as exc:
        elapsed = time.time() - t0
        logger.warning("Cost object account list fetch failed after %.1fs; falling back to report index. %s", elapsed, exc)

    t1 = time.time()
    summary = _get_report_summary_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    accounts = _sort_options(summary["accounts"].values())
    elapsed = time.time() - t1
    if accounts:
        logger.info("Accounts loaded from report summary (%d items) in %.1fs", len(accounts), elapsed)
        return accounts
    logger.warning("Report summary returned 0 accounts after %.1fs; trying cascade index.", elapsed)

    t2 = time.time()
    index = _get_cascade_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    result = _sort_options(index["accounts"].values())
    elapsed = time.time() - t2
    logger.info("Accounts loaded from cascade index (%d items) in %.1fs", len(result), elapsed)
    return result

def get_projects(token_obj, account_code, user_all=None, max_reports=None, cache_key=None):
    if not account_code:
        return []

    # Prioritize the *UST Cost Object list from List Management
    try:
        projects = _get_cost_object_projects(token_obj, account_code)
        if projects:
            return projects
    except Exception as exc:
        logger.warning("Cost object project list fetch failed; falling back to report index. %s", exc)

    summary = _get_report_summary_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    projects = _sort_options(summary["projects"].get(_option_key(account_code), {}).values())
    if projects:
        return projects

    index = _get_cascade_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    account_key = _option_key(account_code)
    return _sort_options(index["projects"].get(account_key, {}).values())

def get_trfs(token_obj, account_code, project_code, user_all=None, max_reports=None, cache_key=None):
    if not account_code or not project_code:
        return []

    account_key = _option_key(account_code)
    project_key = _option_key(project_code)
    trfs = {}

    try:
        index = _get_cascade_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
        trfs.update(index["trfs"].get((account_key, project_key), {}))
    except Exception as exc:
        logger.warning("Cascade TRF index fetch failed; falling back to report summary. %s", exc)

    summary = _get_report_summary_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    for report_id, item in summary["trfs"].get((account_key, project_key), {}).items():
        trfs.setdefault(report_id, item)

    return sorted(trfs.values(), key=lambda item: (item.get("date") or "", item.get("name") or ""), reverse=True)

def get_employees(token_obj, account_code, project_code, trf_id, user_all=None, max_reports=None, cache_key=None):
    if not account_code or not project_code or not trf_id:
        return []

    employee_options = {}
    try:
        entries = get_expense_entries(token_obj, trf_id)
        for entry in entries:
            account_pair = _entry_account_pair(entry)
            project_pair = _entry_project_pair(entry)
            if _pair_matches(account_pair, account_code) and _pair_matches(project_pair, project_code):
                _add_option(employee_options, _entry_employee_pair(entry))
    except Exception as exc:
        logger.warning("Direct employee fetch failed for report_id=%s; falling back to index. %s", trf_id, exc)

    if employee_options:
        result = []
        for option in _sort_options(employee_options.values()):
            result.append({
                "login_id": option.get("code"),
                "employee_id": option.get("code"),
                "name": option.get("name"),
                "label": option.get("label"),
            })
        return result

    index = _get_cascade_index(token_obj, cache_key=cache_key, user_all=user_all, max_reports=max_reports)
    employee_options = index["employees"].get((_option_key(account_code), _option_key(project_code), trf_id), {})
    result = []
    for option in _sort_options(employee_options.values()):
        result.append({
            "login_id": option.get("code"),
            "employee_id": option.get("code"),
            "name": option.get("name"),
            "label": option.get("label"),
        })
    return result

def get_trfs_grouped(token_obj, user_all=None):
    reports = get_all_reports(token_obj, date_after=_default_date_after(), user_all=user_all)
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
                "employees": {},
            }

        employees = accounts[account_code]["employees"]
        employee_id = rep.get("OwnerLoginID") or "UNKNOWN"
        employee_name = rep.get("OwnerName") or "Unknown"
        if employee_id not in employees:
            employees[employee_id] = {
                "employee_id": employee_id,
                "employee_name": employee_name,
                "trfs": [],
            }

        employees[employee_id]["trfs"].append({
            "id": rep.get("ID"),
            "name": rep.get("Name"),
            "report_number": rep.get("ReportNumber"),
            "trf_number": rep.get("ReportNumber") or rep.get("Name"),
            "total": rep.get("Total"),
            "currency": rep.get("CurrencyCode"),
            "status": rep.get("ApprovalStatusName"),
            "date": rep.get("CreateDate"),
            "project_name": (rep.get("OrgUnit2") or {}).get("Value"),
            "project_code": (rep.get("OrgUnit2") or {}).get("Code"),
            "employee_name": employee_name,
            "employee_login": employee_id,
        })

    result = []
    for cluster in clusters.values():
        accounts_list = []
        for account in cluster["accounts"].values():
            employees_list = list(account["employees"].values())
            account["employees"] = employees_list
            accounts_list.append(account)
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
                "available": [_list_info_name(l) for l in get_all_lists(token_obj)],
            }
        return []

    list_id = _list_info_id(list_info)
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

def _filter_entries_by_employee(entries, employee_id):
    employee_key = _option_key(employee_id)
    if not employee_key:
        return entries

    filtered = [
        entry
        for entry in entries
        if employee_key in _pair_keys(_entry_employee_pair(entry))
    ]
    if not filtered:
        logger.warning("Employee filter matched no entries for employee_id=%s", employee_id)
    return filtered

def get_invoices(token_obj, report_id, owner_login=None, employee_id=None, include_raw=False, raw_limit=None):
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

    r = _session.get(url, headers=headers, params=params, timeout=60)
    if owner_login and _is_user_query_denied(r):
        params.pop("user", None)
        r = _session.get(url, headers=headers, params=params, timeout=60)
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
    entries = _safe_json(r).get("Items", [])

    # Some tenants expect reportId casing; retry once if empty.
    if not entries:
        retry_params = {"reportId": report_id, "limit": 50}
        if owner_login:
            retry_params["user"] = owner_login
        r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if owner_login and _is_user_query_denied(r):
            retry_params.pop("user", None)
            r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
        entries = _safe_json(r).get("Items", [])

    if owner_login and not entries:
        retry_params = {"reportID": report_id, "limit": 50}
        r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
        entries = _safe_json(r).get("Items", [])

    entries = _filter_entries_by_employee(entries, employee_id)

    grouped = {"air_ticket": [], "hotel": [], "taxi": [], "other": []}
    
    if not entries:
        logger.warning("No entries found for report_id=%s", report_id)

    for e in entries:
        exp_type = e.get("ExpenseTypeName", "")
        entry = {
            "id":          e["ID"],
            "expense_id":  e.get("ExpenseID"),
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

    if include_raw:
        limit = raw_limit if raw_limit is not None else len(entries)
        grouped["raw_entries"] = entries[:max(limit, 0)]
        grouped["raw_count"] = len(entries)

    return grouped


def get_expense_entries(token_obj, report_id, owner_login=None):
    token = valid_token(token_obj)
    url = f"{token_obj.geolocation}/api/v3.0/expense/entries"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    params = {"reportID": report_id, "limit": 50}
    if owner_login:
        params["user"] = owner_login

    r = _session.get(url, headers=headers, params=params, timeout=60)
    if owner_login and _is_user_query_denied(r):
        params.pop("user", None)
        r = _session.get(url, headers=headers, params=params, timeout=60)
    if r.status_code != 200:
        raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
    entries = _safe_json(r).get("Items", [])

    if not entries:
        retry_params = {"reportId": report_id, "limit": 50}
        if owner_login:
            retry_params["user"] = owner_login
        r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if owner_login and _is_user_query_denied(r):
            retry_params.pop("user", None)
            r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
        entries = _safe_json(r).get("Items", [])

    if owner_login and not entries:
        retry_params = {"reportID": report_id, "limit": 50}
        r = _session.get(url, headers=headers, params=retry_params, timeout=60)
        if r.status_code != 200:
            raise Exception(f"Concur error {r.status_code}: {r.text[:500]}")
        entries = _safe_json(r).get("Items", [])

    return entries


def _normalize_receipt_url(url):
    if not url:
        return url
    return url.replace("&amp;", "&")

def get_receipt_url(token_obj, report_id):
    token = valid_token(token_obj)
    r = _image_session.get(
        f"{token_obj.geolocation}/api/image/v1.0/report/{report_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=60
    )
    if r.status_code == 404:
        return None
    if r.status_code >= 500:
        logger.warning("Concur image service error %s for report_id=%s", r.status_code, report_id)
        return None
    r.raise_for_status()
    root = ET.fromstring(r.content)
    ns = {"ns": "http://www.concursolutions.com/api/image/2011/02"}
    url = root.find("ns:Url", ns)
    return _normalize_receipt_url(url.text) if url is not None else None

def get_entry_receipt_url(token_obj, entry_id):
    token = valid_token(token_obj)
    r = _image_session.get(
        f"{token_obj.geolocation}/api/image/v1.0/expenseentry/{entry_id}",
        headers={"Authorization": f"Bearer {token}"},
        timeout=60
    )
    if r.status_code == 404:
        return None
    if r.status_code >= 500:
        logger.warning("Concur image service error %s for entry_id=%s", r.status_code, entry_id)
        return None
    r.raise_for_status()
    root = ET.fromstring(r.content)
    ns = {"ns": "http://www.concursolutions.com/api/image/2011/02"}
    url = root.find("ns:Url", ns)
    return _normalize_receipt_url(url.text) if url is not None else None

def fetch_entry_receipt_pdf(token_obj, entry_id, expense_id=None):
    url = get_entry_receipt_url(token_obj, entry_id)
    if not url and expense_id:
        url = get_entry_receipt_url(token_obj, expense_id)
    if not url:
        return None

    token = valid_token(token_obj)
    resp = _image_session.get(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/pdf",
        },
        stream=True,
        timeout=60,
    )
    if resp.status_code == 404:
        return None
    if resp.status_code >= 500:
        logger.warning("Concur entry receipt PDF error %s for entry_id=%s", resp.status_code, entry_id)
        return None
    resp.raise_for_status()
    return resp

def fetch_report_receipt_pdf(token_obj, report_id):
    url = get_receipt_url(token_obj, report_id)
    if not url:
        return None

    token = valid_token(token_obj)
    resp = _image_session.get(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/pdf",
        },
        stream=True,
        timeout=60,
    )
    if resp.status_code == 404:
        return None
    if resp.status_code >= 500:
        logger.warning("Concur report image error %s for report_id=%s", resp.status_code, report_id)
        return None
    resp.raise_for_status()
    return resp

def get_request_detail(token_obj, request_id):
    """Fetch a single travel request by its ID."""
    if not _is_uuid(request_id):
        return None

    token = valid_token(token_obj)
    r = _session.get(
        f"{_request_api_base(token_obj)}/requests/{request_id}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        timeout=60,
    )
    if r.status_code == 404:
        return None
    if r.status_code != 200:
        raise Exception(f"Concur request detail error {r.status_code}: {r.text[:500]}")
    return _safe_json(r)

def _extract_request_summary(req):
    """Build a summary dict from a request object."""
    if not isinstance(req, dict):
        return None
    account_val = _get_request_value(req, settings.CONCUR_REQUEST_ACCOUNT_FIELD)
    project_val = _get_request_value(req, settings.CONCUR_REQUEST_PROJECT_FIELD)
    employee_val = _get_request_value(req, settings.CONCUR_REQUEST_EMPLOYEE_FIELD)
    return {
        "request_id": _get_request_id(req),
        "name": _get_request_name(req),
        "status": _get_request_status(req),
        "start_date": req.get("startDate") or req.get("StartDate"),
        "end_date": req.get("endDate") or req.get("EndDate"),
        "total_amount": req.get("totalApprovedAmount") or req.get("Total"),
        "currency": req.get("currencyCode") or req.get("CurrencyCode"),
        "purpose": req.get("purpose") or req.get("Purpose") or req.get("businessPurpose"),
        "account": _stringify_value(account_val),
        "project": _stringify_value(project_val),
        "approver": _stringify_value(employee_val),
        "creation_date": req.get("creationDate") or req.get("CreateDate"),
    }

def get_request_linked_entries(token_obj, request_id, user_all=None, max_reports=None):
    """
    Given a request ID (e.g. 'FFCR'), find the linked travel request
    and any expense report entries that reference it via Custom15 (TRF Number).
    """
    # 1. Fetch the request detail
    request_detail = None
    try:
        request_detail = get_request_detail(token_obj, request_id)
    except Exception as exc:
        logger.warning("Could not fetch request detail for %s: %s", request_id, exc)

    if not request_detail and settings.CONCUR_USE_REQUEST_API:
        try:
            requests_list = get_all_requests(token_obj, user_all=user_all, max_requests=max_reports)
            request_match = next((req for req in requests_list if _request_matches_id(req, request_id)), None)
            if request_match:
                request_uuid = _get_request_uuid(request_match)
                if request_uuid:
                    try:
                        request_detail = get_request_detail(token_obj, request_uuid)
                    except Exception as exc:
                        logger.warning("Could not fetch request detail for UUID %s: %s", request_uuid, exc)
                if not request_detail:
                    request_detail = request_match
        except Exception as exc:
            logger.warning("Could not find request %s from request list: %s", request_id, exc)

    request_summary = _extract_request_summary(request_detail) if request_detail else None

    # 2. Search expense reports for entries linked via Custom15 (TRF Number)
    reports = get_all_reports(
        token_obj,
        date_after=_default_date_after(),
        user_all=user_all,
        max_reports=max_reports,
    )

    linked_reports = []
    linked_entries = []
    request_key = _option_key(request_id)

    for rep in reports:
        report_id = rep.get("ID")
        if not report_id:
            continue

        owner_login = rep.get("OwnerLoginID") if user_all else None
        entries = get_expense_entries(token_obj, report_id, owner_login=owner_login)

        report_has_linked_entry = False
        for entry in entries:
            trf_pair = _entry_trf_pair(entry)
            entry_trf_keys = _pair_keys(trf_pair)
            if request_key in entry_trf_keys:
                report_has_linked_entry = True
                linked_entries.append({
                    "entry_id": entry.get("ID"),
                    "expense_id": entry.get("ExpenseID"),
                    "report_id": report_id,
                    "report_name": rep.get("Name"),
                    "report_number": rep.get("ReportNumber"),
                    "report_status": rep.get("ApprovalStatusName"),
                    "expense_type": entry.get("ExpenseTypeName"),
                    "amount": entry.get("TransactionAmount"),
                    "currency": entry.get("TransactionCurrencyCode"),
                    "date": entry.get("TransactionDate"),
                    "vendor": entry.get("VendorDescription"),
                    "has_image": entry.get("HasImage"),
                    "payment_type": entry.get("PaymentTypeName"),
                    "description": entry.get("Description"),
                    "trf_number": _stringify_value(trf_pair.get("code") or trf_pair.get("text")),
                })

        if report_has_linked_entry:
            linked_reports.append({
                "report_id": report_id,
                "name": rep.get("Name"),
                "report_number": rep.get("ReportNumber"),
                "status": rep.get("ApprovalStatusName"),
                "total": rep.get("Total"),
                "currency": rep.get("CurrencyCode"),
                "owner_name": rep.get("OwnerName"),
                "create_date": rep.get("CreateDate"),
            })

    return {
        "request": request_summary,
        "linked_reports": linked_reports,
        "linked_entries": linked_entries,
        "total_linked_entries": len(linked_entries),
    }

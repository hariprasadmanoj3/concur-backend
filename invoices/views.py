import requests
import logging
from django.conf import settings
from django.http import StreamingHttpResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.utils import timezone
from datetime import timedelta
from .models import ConcurToken
from . import services

logger = logging.getLogger(__name__)

def get_token(user_id):
    try:
        return ConcurToken.objects.get(user_id=user_id)
    except ConcurToken.DoesNotExist:
        return None

def _report_limit(request):
    raw = request.GET.get("report_limit")
    if not raw:
        return None
    return int(raw)

def _concur_error_payload(resp):
    payload = {
        "status_code": resp.status_code,
    }
    try:
        payload["concur"] = resp.json()
    except ValueError:
        payload["concur"] = {"raw": resp.text[:1000]}

    for key in [
        "x-correlationid",
        "x-concur-correlationid",
        "x-request-id",
        "x-amzn-trace-id",
    ]:
        if key in resp.headers:
            payload["request_id"] = resp.headers.get(key)
            break

    return payload

# ── Auth (Password Grant) ─────────────────────────────────

@api_view(["POST"])
def auth_password(request):
    username = request.data.get("username")
    password = request.data.get("password")
    if not username or not password:
        return Response({"error": "username and password required"}, status=400)

    try:
        data = services.password_grant(username, password)
    except requests.HTTPError as exc:
        resp = exc.response
        if resp is None:
            return Response({"error": "Concur auth failed", "detail": str(exc)}, status=502)
        return Response(_concur_error_payload(resp), status=resp.status_code)
    except requests.RequestException as exc:
        return Response({"error": "Concur auth failed", "detail": str(exc)}, status=502)

    # For password grant, Concur doesn't give id_token. Use username as user_id.
    user_id = username

    ConcurToken.objects.update_or_create(
        user_id=user_id,
        defaults={
            "access_token":  data["access_token"],
            "refresh_token": data["refresh_token"],
            "geolocation":   data["geolocation"],
            "expires_at":    timezone.now() + timedelta(seconds=3600),
        }
    )
    return Response({"user_id": user_id})

# ── Data APIs ─────────────────────────────────────────────

@api_view(["GET"])
def clusters(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    max_reports = request.GET.get("report_limit")
    try:
        max_reports = int(max_reports) if max_reports else None
    except (TypeError, ValueError):
        return Response({"error": "Invalid report_limit"}, status=400)
    try:
        data = services.get_clusters(
            t,
            user_all=user_all,
            max_reports=max_reports,
            cache_key=t.user_id,
        )
    except Exception as exc:
        logger.exception("Cluster fetch failed")
        return Response({"error": "Cluster fetch failed", "detail": str(exc)}, status=502)
    return Response(data)

@api_view(["GET"])
def accounts(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    try:
        return Response(services.get_accounts(
            t,
            user_all=user_all,
            max_reports=_report_limit(request),
            cache_key=t.user_id,
        ))
    except ValueError:
        return Response({"error": "Invalid report_limit"}, status=400)
    except Exception as exc:
        logger.exception("Account fetch failed")
        return Response({"error": "Account fetch failed", "detail": str(exc)}, status=502)

@api_view(["GET"])
def projects(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    try:
        return Response(services.get_projects(
            t,
            request.GET.get("account"),
            user_all=user_all,
            max_reports=_report_limit(request),
            cache_key=t.user_id,
        ))
    except ValueError:
        return Response({"error": "Invalid report_limit"}, status=400)
    except Exception as exc:
        logger.exception("Project fetch failed")
        return Response({"error": "Project fetch failed", "detail": str(exc)}, status=502)

@api_view(["GET"])
def employees(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    try:
        return Response(services.get_employees(
            t,
            request.GET.get("account"),
            request.GET.get("project"),
            request.GET.get("trf"),
            user_all=user_all,
            max_reports=_report_limit(request),
            cache_key=t.user_id,
        ))
    except ValueError:
        return Response({"error": "Invalid report_limit"}, status=400)
    except Exception as exc:
        logger.exception("Employee fetch failed")
        return Response({"error": "Employee fetch failed", "detail": str(exc)}, status=502)

@api_view(["GET"])
def trfs(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    try:
        return Response(services.get_trfs(
            t,
            request.GET.get("account"),
            request.GET.get("project"),
            user_all=user_all,
            max_reports=_report_limit(request),
            cache_key=t.user_id,
        ))
    except ValueError:
        return Response({"error": "Invalid report_limit"}, status=400)
    except Exception as exc:
        logger.exception("TRF fetch failed")
        return Response({"error": "TRF fetch failed", "detail": str(exc)}, status=502)

@api_view(["GET"])
def trfs_grouped(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    return Response(services.get_trfs_grouped(t, user_all=user_all))

@api_view(["GET"])
def account_project_list(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    list_name = request.GET.get("list_name") or settings.CONCUR_COST_OBJECT_LIST_NAME or "Account & Project"
    list_id = request.GET.get("list_id") or settings.CONCUR_COST_OBJECT_LIST_ID
    debug = request.GET.get("debug") == "1"
    start_page = request.GET.get("page")
    max_pages = request.GET.get("max_pages")
    start_page = int(start_page) if start_page else 1
    max_pages = int(max_pages) if max_pages else None
    return Response(services.get_account_project_list_items(
        t,
        list_name=list_name,
        include_debug=debug,
        list_id=list_id,
        start_page=start_page,
        max_pages=max_pages,
    ))

@api_view(["GET"])
def lists_summary(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_lists_summary(t))

@api_view(["GET"])
def reports_sample(request):
    t = get_token(request.GET.get("user_id"))
    if not t:
        return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    limit = int(request.GET.get("limit") or 5)
    include_raw = request.GET.get("raw") == "1"
    reports = services.get_all_reports(
        t,
        date_after=services._default_date_after(),
        user_all=user_all,
        max_reports=limit,
    )
    keys = sorted(list(reports[0].keys())) if reports else []
    sample = []
    for rep in reports[:max(limit, 0)]:
        sample.append({
            "ID": rep.get("ID"),
            "Name": rep.get("Name"),
            "ReportNumber": rep.get("ReportNumber"),
            "OwnerName": rep.get("OwnerName"),
            "OwnerLoginID": rep.get("OwnerLoginID"),
            "OwnerEmployeeID": rep.get("OwnerEmployeeID") or rep.get("OwnerEmpID"),
            "Custom2": rep.get("Custom2"),
            "OrgUnit1": rep.get("OrgUnit1"),
            "OrgUnit2": rep.get("OrgUnit2"),
        })
    response = {"count": len(reports), "keys": keys, "sample": sample}
    if include_raw and reports:
        response["raw"] = reports[0]
    return Response(response)


@api_view(["GET"])
def entries_sample(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t:
        return Response({"error": "Not authenticated"}, status=401)
    limit = int(request.GET.get("limit") or 5)
    owner = request.GET.get("owner")
    entries = services.get_expense_entries(t, report_id, owner_login=owner)
    keys = sorted(list(entries[0].keys())) if entries else []
    sample = entries[:max(limit, 0)]
    return Response({"count": len(entries), "keys": keys, "sample": sample})


@api_view(["GET"])
def entries_mapping_sample(request):
    t = get_token(request.GET.get("user_id"))
    if not t:
        return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    report_limit = request.GET.get("report_limit")
    report_limit = int(report_limit) if report_limit else 10

    clusters = set()
    accounts = set()
    projects = set()
    employees = set()
    trfs = set()

    for entry in services._iter_entries_for_reports(
        t,
        date_after=services._default_date_after(),
        user_all=user_all,
        max_reports=report_limit,
    ):
        clusters.add(services._get_entry_value(entry, settings.CONCUR_ENTRY_CLUSTER_FIELD))
        accounts.add(services._get_entry_value(entry, settings.CONCUR_ENTRY_ACCOUNT_FIELD))
        projects.add(services._get_entry_value(entry, settings.CONCUR_ENTRY_PROJECT_FIELD))
        employees.add(services._get_entry_value(entry, settings.CONCUR_ENTRY_EMPLOYEE_FIELD))
        trfs.add(services._get_entry_value(entry, settings.CONCUR_ENTRY_TRF_FIELD))

    def _clean(values):
        return sorted([v for v in values if v])

    return Response({
        "mapping": {
            "cluster": settings.CONCUR_ENTRY_CLUSTER_FIELD,
            "account": settings.CONCUR_ENTRY_ACCOUNT_FIELD,
            "project": settings.CONCUR_ENTRY_PROJECT_FIELD,
            "employee": settings.CONCUR_ENTRY_EMPLOYEE_FIELD,
            "trf": settings.CONCUR_ENTRY_TRF_FIELD,
        },
        "samples": {
            "clusters": _clean(clusters)[:20],
            "accounts": _clean(accounts)[:20],
            "projects": _clean(projects)[:20],
            "employees": _clean(employees)[:20],
            "trfs": _clean(trfs)[:20],
        },
    })

@api_view(["GET"])
def invoices(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    owner = request.GET.get("owner")
    employee = request.GET.get("employee")
    include_raw = request.GET.get("raw") == "1"
    raw_limit = request.GET.get("raw_limit")
    raw_limit = int(raw_limit) if raw_limit is not None else None
    if include_raw and raw_limit is None:
        raw_limit = 5
    data = services.get_invoices(
        t,
        report_id,
        owner_login=owner,
        employee_id=employee,
        include_raw=include_raw,
        raw_limit=raw_limit,
    )
    if request.GET.get("debug") == "1":
        data["_debug"] = {
            "report_id": report_id,
            "owner": owner,
        }
    return Response(data)

@api_view(["GET"])
def receipt_url(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    url = services.get_receipt_url(t, report_id)
    if url:
        return Response({"url": url})
    return Response({"error": "No receipt found"}, status=404)

@api_view(["GET"])
def entry_receipt_url(request, entry_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    url = services.get_entry_receipt_url(t, entry_id)
    if url:
        return Response({"url": url})
    return Response({"error": "No receipt found"}, status=404)

@api_view(["GET"])
def entry_receipt_pdf(request, entry_id):
    t = get_token(request.GET.get("user_id"))
    if not t:
        return Response({"error": "Not authenticated"}, status=401)

    expense_id = request.GET.get("expense_id")
    report_id = request.GET.get("report_id")
    try:
        resp = services.fetch_entry_receipt_pdf(t, entry_id, expense_id=expense_id)
        if resp is None and report_id:
            resp = services.fetch_report_receipt_pdf(t, report_id)
    except requests.RequestException as exc:
        return Response({"error": "Receipt fetch failed", "detail": str(exc)}, status=502)
    if resp is None:
        return Response({"error": "No receipt found"}, status=404)

    content_type = resp.headers.get("Content-Type", "application/pdf")
    response = StreamingHttpResponse(resp.iter_content(chunk_size=8192), content_type=content_type)
    response["Content-Disposition"] = f'inline; filename="receipt-{entry_id}.pdf"'
    return response

@api_view(["GET"])
def request_linked(request, request_id):
    t = get_token(request.GET.get("user_id"))
    if not t:
        return Response({"error": "Not authenticated"}, status=401)
    user_all = request.GET.get("user_all") == "1"
    try:
        max_reports = _report_limit(request)
    except (TypeError, ValueError):
        return Response({"error": "Invalid report_limit"}, status=400)
    try:
        data = services.get_request_linked_entries(
            t,
            request_id,
            user_all=user_all,
            max_reports=max_reports,
        )
    except Exception as exc:
        logger.exception("Request linked fetch failed for %s", request_id)
        return Response({"error": "Request linked fetch failed", "detail": str(exc)}, status=502)
    return Response(data)

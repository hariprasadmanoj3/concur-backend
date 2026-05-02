from rest_framework.decorators import api_view
from rest_framework.response import Response
from django.utils import timezone
from datetime import timedelta
from .models import ConcurToken
from . import services

def get_token(user_id):
    try:
        return ConcurToken.objects.get(user_id=user_id)
    except ConcurToken.DoesNotExist:
        return None

# ── Auth (Password Grant) ─────────────────────────────────

@api_view(["POST"])
def auth_password(request):
    username = request.data.get("username")
    password = request.data.get("password")
    if not username or not password:
        return Response({"error": "username and password required"}, status=400)

    data = services.password_grant(username, password)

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
    return Response(services.get_clusters(t))

@api_view(["GET"])
def accounts(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_accounts(t, request.GET.get("cluster")))

@api_view(["GET"])
def projects(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_projects(
        t, request.GET.get("cluster"), request.GET.get("account")
    ))

@api_view(["GET"])
def employees(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_employees(
        t, request.GET.get("cluster"),
        request.GET.get("account"), request.GET.get("project")
    ))

@api_view(["GET"])
def trfs(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_trfs(
        t, request.GET.get("cluster"), request.GET.get("account"),
        request.GET.get("project"), request.GET.get("employee")
    ))

@api_view(["GET"])
def trfs_grouped(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_trfs_grouped(t))

@api_view(["GET"])
def account_project_list(request):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    list_name = request.GET.get("list_name") or "Account & Project"
    list_id = request.GET.get("list_id")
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
def invoices(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    owner = request.GET.get("owner")
    data = services.get_invoices(t, report_id, owner_login=owner)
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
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
def invoices(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    return Response(services.get_invoices(t, report_id))

@api_view(["GET"])
def receipt_url(request, report_id):
    t = get_token(request.GET.get("user_id"))
    if not t: return Response({"error": "Not authenticated"}, status=401)
    url = services.get_receipt_url(t, report_id)
    if url:
        return Response({"url": url})
    return Response({"error": "No receipt found"}, status=404)
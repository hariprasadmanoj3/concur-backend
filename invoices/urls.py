from django.urls import path
from . import views

urlpatterns = [
    path("clusters/", views.clusters),
    path("accounts/", views.accounts),
    path("projects/", views.projects),
    path("employees/", views.employees),
    path("trfs/", views.trfs),
    path("trfs/grouped/", views.trfs_grouped),
    path("lists/account-project/", views.account_project_list),
    path("lists/", views.lists_summary),
    path("reports/sample/", views.reports_sample),
    path("entries/sample/<str:report_id>/", views.entries_sample),
    path("entries/mapping-sample/", views.entries_mapping_sample),
    path("invoices/<str:report_id>/", views.invoices),
    path("invoices/<str:report_id>/receipt/", views.receipt_url),
    path("invoices/entries/<str:entry_id>/receipt/", views.entry_receipt_url),
    path("receipts/entries/<str:entry_id>/", views.entry_receipt_pdf),
    path("requests/<str:request_id>/linked/", views.request_linked),
    path("auth/password/", views.auth_password),
]
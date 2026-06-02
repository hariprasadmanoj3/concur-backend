from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from . import services


class DummyToken:
    user_id = "user@example.com"
    geolocation = "https://example.concursolutions.com"


class CostObjectAndRequestLinkingTests(SimpleTestCase):
    def test_cost_object_accounts_use_v4_list_id_shape(self):
        token = DummyToken()
        list_info = {"id": "80edb3fa-c15e-a34a-b97f-f2ec291ab44f", "value": "*UST Cost Object"}
        list_items = [{"id": "63b7fbd9-ae08-0840-abdb-62b0b9160081", "code": "1000005288", "value": "Digital Transformation (DT)"}]

        with (
            patch.object(services, "_get_cost_object_list_info", return_value=list_info),
            patch.object(services, "_get_cached_list_children", return_value=list_items) as list_children,
        ):
            accounts = services._get_cost_object_accounts(token)

        list_children.assert_called_once_with(token, list_info["id"])
        self.assertEqual(accounts[0]["code"], "1000005288")
        self.assertEqual(accounts[0]["list_id"], list_info["id"])

    def test_accounts_and_projects_prefer_cost_object_list(self):
        account_option = {"name": "Digital Transformation (DT)", "code": "1000005288"}
        project_option = {"name": "PRJ001", "code": "PRJ001"}

        with (
            patch.object(services, "_get_cost_object_accounts", return_value=[account_option]),
            patch.object(services, "_get_cost_object_projects", return_value=[project_option]),
            patch.object(services, "_get_report_summary_index") as summary_index,
            patch.object(services, "_get_cascade_index") as cascade_index,
        ):
            self.assertEqual(services.get_accounts(DummyToken()), [account_option])
            self.assertEqual(services.get_projects(DummyToken(), "1000005288"), [project_option])

        summary_index.assert_not_called()
        cascade_index.assert_not_called()

    def test_get_trfs_merges_cascade_with_summary_and_prefers_cascade(self):
        summary_index = {
            "accounts": {},
            "projects": {},
            "report_index": {},
            "trfs": {
                ("1000005288", "prj001"): {
                    "R1": {
                        "id": "R1",
                        "name": "Summary report name",
                        "trf_number": "OLD",
                        "date": "2026-05-01",
                    },
                    "R2": {
                        "id": "R2",
                        "name": "Summary-only report",
                        "trf_number": "SUMMARY",
                        "date": "2026-05-02",
                    },
                }
            },
        }
        cascade_index = {
            "accounts": {},
            "projects": {},
            "employees": {},
            "report_index": {},
            "request_index": {},
            "trfs": {
                ("1000005288", "prj001"): {
                    "R1": {
                        "id": "R1",
                        "name": "FFCR Travel Request",
                        "trf_number": "FFCR",
                        "date": "2026-05-03",
                    }
                }
            },
        }

        with (
            patch.object(services, "_get_cascade_index", return_value=cascade_index),
            patch.object(services, "_get_report_summary_index", return_value=summary_index),
        ):
            result = services.get_trfs(DummyToken(), "1000005288", "PRJ001")

        by_id = {item["id"]: item for item in result}
        self.assertEqual(by_id["R1"]["trf_number"], "FFCR")
        self.assertEqual(by_id["R1"]["name"], "FFCR Travel Request")
        self.assertEqual(by_id["R2"]["trf_number"], "SUMMARY")

    @override_settings(
        CONCUR_REQUEST_ACCOUNT_FIELD="custom_label:Account",
        CONCUR_REQUEST_PROJECT_FIELD="custom_label:Project ID",
        CONCUR_REQUEST_EMPLOYEE_FIELD="custom_label:Approver's UID",
    )
    def test_request_linked_entries_match_entry_custom15_code(self):
        request_uuid = "80edb3fa-c15e-a34a-b97f-f2ec291ab44f"
        request_list_item = {
            "id": request_uuid,
            "requestId": "FFCR",
            "requestName": "FFCR Travel Request",
            "approvalStatusName": "Approved",
        }
        request_detail = {
            "id": request_uuid,
            "requestId": "FFCR",
            "requestName": "FFCR Travel Request",
            "approvalStatusName": "Approved",
            "customFields": [
                {"label": "Account", "value": "Digital Transformation (DT)"},
                {"label": "Project ID", "value": "PRJ001"},
                {"label": "Approver's UID", "value": "manager@example.com"},
            ],
        }
        reports = [
            {"ID": "R1", "Name": "Expense Report 1", "ReportNumber": "ER-1", "ApprovalStatusName": "Approved"},
            {"ID": "R2", "Name": "Expense Report 2", "ReportNumber": "ER-2", "ApprovalStatusName": "Submitted"},
        ]

        def expense_entries(_token, report_id, owner_login=None):
            if report_id == "R1":
                return [{
                    "ID": "E1",
                    "ExpenseID": "X1",
                    "Custom15": {"Code": "FFCR"},
                    "ExpenseTypeName": "Hotel",
                    "TransactionAmount": 123,
                    "TransactionCurrencyCode": "USD",
                    "HasImage": True,
                }]
            return [{"ID": "E2", "ExpenseID": "X2", "Custom15": {"Value": "OTHER"}}]

        def request_detail_lookup(_token, lookup_id):
            if lookup_id == request_uuid:
                return request_detail
            return None

        with (
            patch.object(services, "get_request_detail", side_effect=request_detail_lookup),
            patch.object(services, "get_all_requests", return_value=[request_list_item]),
            patch.object(services, "get_all_reports", return_value=reports),
            patch.object(services, "get_expense_entries", side_effect=expense_entries),
        ):
            result = services.get_request_linked_entries(DummyToken(), "FFCR")

        self.assertEqual(result["request"]["request_id"], "FFCR")
        self.assertEqual(result["request"]["account"], "Digital Transformation (DT)")
        self.assertEqual(result["request"]["project"], "PRJ001")
        self.assertEqual(result["request"]["approver"], "manager@example.com")
        self.assertEqual(result["total_linked_entries"], 1)
        self.assertEqual(result["linked_entries"][0]["report_id"], "R1")

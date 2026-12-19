import frappe
from frappe.custom.doctype.custom_field.custom_field import create_custom_fields

ROLE = "Van Sales User"
DOCTYPES = ("Sales Invoice", "Payment Entry", "Material Request", "POS Opening Entry", "POS Closing Entry",
            "Stock Entry", "Stock Reconciliation")


def setup():
    """Idempotent: safe to run on every migrate."""
    field = {
        "fieldname": "van_sales_id",
        "label": "Van Sales ID",
        "fieldtype": "Data",
        "insert_after": "amended_from",
        "read_only": 1,
        "no_copy": 1,
        "unique": 1,
        "print_hide": 1,
        "search_index": 1,
        "description": "Set by the Van Sales mobile app; prevents duplicates when a sync is retried.",
    }
    create_custom_fields({dt: [dict(field)] for dt in DOCTYPES}, update=True)

    # links each van document to the driver's shift (POS Opening Entry)
    shift = {
        "fieldname": "van_pos_opening_entry",
        "label": "Van Shift (POS Opening Entry)",
        "fieldtype": "Link",
        "options": "POS Opening Entry",
        "insert_after": "van_sales_id",
        "read_only": 1,
        "no_copy": 1,
        "print_hide": 1,
        "search_index": 1,
    }
    create_custom_fields({dt: [dict(shift)] for dt in ("Sales Invoice", "Payment Entry")}, update=True)

    # customers added from the phone (prevents duplicates when a sync is retried)
    create_custom_fields({"Customer": [dict(field, insert_after="customer_group")]}, update=True)

    # footer printed at the bottom of van receipts (e.g. return policy, thank-you line, Arabic text)
    create_custom_fields({"POS Profile": [{
        "fieldname": "van_receipt_footer",
        "label": "Van Receipt Footer",
        "fieldtype": "Small Text",
        "insert_after": "print_format",
        "description": "Printed at the bottom of receipts from the Van Sales app.",
    }]}, update=True)

    # where damaged stock goes (van damage and damaged customer returns), and how
    # the end-of-day stock count is handled
    create_custom_fields({"POS Profile": [
        {
            "fieldname": "van_damaged_warehouse",
            "label": "Van Damaged Warehouse",
            "fieldtype": "Link",
            "options": "Warehouse",
            "insert_after": "van_receipt_footer",
            "description": "Damaged / expired stock from the van and damaged customer returns go here. "
                           "Empty: van damage is written off (Material Issue) and damaged returns are refused.",
        },
        {
            "fieldname": "van_stock_count_mode",
            "label": "Van Stock Count Variance",
            "fieldtype": "Select",
            "options": "Adjust stock\nSupervisor review\nRecord only",
            "default": "Supervisor review",
            "insert_after": "van_damaged_warehouse",
            "description": "End-of-day count from the app. Adjust stock: submits a Stock Reconciliation. "
                           "Supervisor review: saves it as Draft to approve. Record only: keeps the count, no stock change.",
        },
    ]}, update=True)

    if not frappe.db.exists("Role", ROLE):
        frappe.get_doc({"doctype": "Role", "role_name": ROLE, "desk_access": 0}).insert(ignore_permissions=True)

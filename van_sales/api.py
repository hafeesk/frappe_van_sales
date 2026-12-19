"""REST API for the Van Sales mobile app.

All endpoints are called as /api/method/van_sales.api.<name> with token auth
(Authorization: token <api_key>:<api_secret>).

Access rule: the user needs the "Van Sales User" role (or System Manager) and,
if the POS Profile lists "Applicable for Users", must be one of them. Documents
are then created with ignore_permissions, so drivers don't need broad
Sales/Accounts/Stock roles on the desk.
"""


import json
import frappe
from frappe import _
from frappe.core.doctype.user.user import User
from frappe.rate_limiter import rate_limit
from frappe.utils import cint, cstr, flt, get_datetime, getdate, add_days, now_datetime, nowdate, nowtime, strip_html

from van_sales import license
from erpnext.accounts.party import get_party_account
from erpnext.controllers.accounts_controller import get_taxes_and_charges

ROLE = "Van Sales User"
TAX_FIELDS = ("charge_type", "account_head", "description", "rate", "cost_center", "included_in_print_rate", "row_id")


# ----------------------------------------------------------------- helpers
def _is_admin():
    return "System Manager" in frappe.get_roles()


def _check_role():
    if ROLE not in frappe.get_roles() and not _is_admin():
        frappe.throw(_("You need the {0} role to use the van sales app.").format(ROLE), frappe.PermissionError)


def _profile(pos_profile):
    """Validate access and return the POS Profile doc."""
    if ROLE not in frappe.get_roles() and not _is_admin():
        frappe.throw(_("You need the {0} role to use the van sales app.").format(ROLE), frappe.PermissionError)
    if not pos_profile or not frappe.db.exists("POS Profile", pos_profile):
        frappe.throw(_("POS Profile {0} not found").format(pos_profile))
    p = frappe.get_cached_doc("POS Profile", pos_profile)
    if p.disabled:
        frappe.throw(_("POS Profile {0} is disabled").format(pos_profile))
    users = [u.user for u in (p.get("applicable_for_users") or [])]
    if users and frappe.session.user not in users and not _is_admin():
        frappe.throw(_("You are not assigned to POS Profile {0}").format(pos_profile), frappe.PermissionError)
    if not p.warehouse:
        frappe.throw(_("Set a warehouse (the van) on POS Profile {0}").format(pos_profile))
    return p


def _modes(p):
    rows = []
    for row in p.get("payments") or []:
        account = frappe.db.get_value(
            "Mode of Payment Account",
            {"parent": row.mode_of_payment, "parenttype": "Mode of Payment", "company": p.company},
            "default_account",
        )
        if account:
            rows.append({
                "mode": row.mode_of_payment,
                "type": frappe.db.get_value("Mode of Payment", row.mode_of_payment, "type"),
                "account": account,
                "default": row.get("default") or 0,
            })
    return rows


def _taxes(p):
    if not p.taxes_and_charges:
        return []
    rows = get_taxes_and_charges("Sales Taxes and Charges Template", p.taxes_and_charges) or []
    return [{k: r.get(k) for k in TAX_FIELDS if r.get(k) is not None} for r in rows]


def _existing(doctype, local_id):
    return frappe.db.get_value(
        doctype,
        {"van_sales_id": local_id, "docstatus": ["!=", 2]},
        ["name", "docstatus"],
        as_dict=True,
    )


def _error_text(e):
    msg = cstr(e) or e.__class__.__name__
    return strip_html(msg).strip()


def _item_groups(used):
    """Item groups used by the van's items, each with an image: its own, else
    the nearest parent group's image (so items without a picture still show one)."""
    rows = {g.name: g for g in frappe.get_all("Item Group", fields=["name", "parent_item_group", "image", "lft"])}

    def image_of(name, depth=0):
        g = rows.get(name)
        if not g or depth > 20:
            return ""
        return g.image or image_of(g.parent_item_group, depth + 1)

    out = [{"name": n, "image": image_of(n), "lft": rows[n].lft if n in rows else 0} for n in used]
    out.sort(key=lambda g: (g["lft"] or 0, g["name"]))
    for g in out:
        g.pop("lft")
    return out


@frappe.whitelist()
def file(url):
    """Streams an item / item group image to the app, so private files
    (/private/files/...) also work with token auth."""
    _check_role()
    url = cstr(url)
    if not (url.startswith("/files/") or url.startswith("/private/files/")):
        frappe.throw(_("Not an attached file"))
    name = frappe.db.get_value("File", {"file_url": url}, "name")
    if not name:
        frappe.throw(_("File not found"), frappe.DoesNotExistError)
    f = frappe.get_doc("File", name)
    if f.attached_to_doctype and f.attached_to_doctype not in ("Item", "Item Group"):
        frappe.throw(_("Not permitted"), frappe.PermissionError)
    frappe.local.response.filename = f.file_name
    frappe.local.response.filecontent = f.get_content()
    frappe.local.response.type = "download"
    frappe.local.response.display_content_as = "inline"


# ----------------------------------------------------------------- endpoints
@frappe.whitelist(allow_guest=True, methods=["POST"])
@rate_limit(limit=10, seconds=300)
def login(usr, pwd):
    """Sign in with the normal ERPNext username/email and password.

    Returns API credentials for this user (created on first login, reused
    afterwards so several devices keep working) plus the POS Profiles the
    user may use. The app then talks to the API with token auth, which does
    not expire like a browser session, so it keeps working offline for days.
    """
    # same lookup as the ERPNext login page: email, username or mobile (per System Settings)
    found = User.find_by_credentials(usr, pwd) if usr and pwd else None
    if not found or not found.get("is_authenticated"):
        frappe.throw(_("Incorrect username or password"), frappe.AuthenticationError)
    if not found.get("enabled"):
        frappe.throw(_("User {0} is disabled").format(found.name), frappe.AuthenticationError)
    user = found.name

    roles = frappe.get_roles(user)
    if ROLE not in roles and "System Manager" not in roles:
        frappe.throw(_("You need the {0} role to use the van sales app.").format(ROLE), frappe.PermissionError)

    doc = frappe.get_doc("User", user)
    changed = False
    if not doc.api_key:
        doc.api_key = frappe.generate_hash(length=15)
        changed = True
    secret = doc.get_password("api_secret", raise_exception=False) if doc.api_secret else None
    if not secret:
        secret = frappe.generate_hash(length=15)
        doc.api_secret = secret
        changed = True
    if changed:
        doc.flags.ignore_permissions = True
        doc.save()
        frappe.db.commit()

    return {
        "user": user,
        "full_name": doc.full_name,
        "api_key": doc.api_key,
        "api_secret": secret,
        "pos_profiles": _profiles_for(user, "System Manager" in roles),
    }


def _profiles_for(user, is_admin=False):
    profiles = frappe.get_all("POS Profile", filters={"disabled": 0}, fields=["name", "warehouse", "company"], order_by="name asc")
    assigned = {}
    for r in frappe.get_all("POS Profile User", filters={"parenttype": "POS Profile"}, fields=["parent", "user"]):
        assigned.setdefault(r.parent, set()).add(r.user)
    return [
        p for p in profiles
        if p.warehouse and (is_admin or not assigned.get(p.name) or user in assigned[p.name])
    ]


@frappe.whitelist()
def ping(pos_profile=None):
    """Login check used by the app's setup screen."""
    if pos_profile:
        _profile(pos_profile)
    return {"user": frappe.session.user, "full_name": frappe.utils.get_fullname(frappe.session.user)}


@frappe.whitelist()
def bootstrap(pos_profile, territory=None, device_id=None, app_version=None):
    """Everything the app caches offline, in one call."""
    p = _profile(pos_profile)
    lic = license.check(device_id, frappe.session.user, app_version)
    company = p.company

    # customers: the driver's own (Sales Person) or the route's territory
    filters = _customer_filters(p, territory)
    customers = frappe.get_all(
        "Customer",
        filters=filters,
        fields=["name", "customer_name", "mobile_no", "territory", "customer_group", "tax_id"],
        order_by="customer_name asc",
    )
    names = [c.name for c in customers]
    limits = {}
    if names:
        for r in frappe.get_all(
            "Customer Credit Limit",
            filters={"parenttype": "Customer", "parent": ["in", names], "company": company},
            fields=["parent", "credit_limit"],
        ):
            limits[r.parent] = flt(r.credit_limit)
    for c in customers:
        c["credit_limit"] = limits.get(c.name, 0)

    # items
    item_filters = {"disabled": 0, "is_sales_item": 1, "has_variants": 0}
    # all sales items (the POS Profile's item group list is not used as a filter)
    items = frappe.get_all(
        "Item",
        filters=item_filters,
        fields=["name as item_code", "item_name", "stock_uom as uom", "item_group", "image"],
        order_by="item_name asc",
    )
    groups = _item_groups({i.item_group for i in items if i.item_group})

    prices = {}
    if p.selling_price_list:
        for r in frappe.get_all(
            "Item Price",
            filters={"price_list": p.selling_price_list, "selling": 1, "customer": ["is", "not set"]},
            fields=["item_code", "price_list_rate"],
        ):
            prices[r.item_code] = flt(r.price_list_rate)

    barcodes = {
        r.barcode: r.parent
        for r in frappe.get_all("Item Barcode", filters={"parenttype": "Item"}, fields=["parent", "barcode"])
    }
    bin_qty = {
        r.item_code: flt(r.actual_qty)
        for r in frappe.get_all("Bin", filters={"warehouse": p.warehouse}, fields=["item_code", "actual_qty"])
    }

    open_invoices = []
    if names:
        open_invoices = frappe.get_all(
            "Sales Invoice",
            filters={"docstatus": 1, "company": company, "outstanding_amount": [">", 0], "customer": ["in", names]},
            fields=["name", "customer", "posting_date", "due_date", "outstanding_amount"],
            order_by="posting_date asc",
        )
        for r in open_invoices:
            r["posting_date"] = cstr(r.posting_date)
            r["due_date"] = cstr(r.due_date)

    shift = _open_shift(p)
    return {
        "user": frappe.session.user,
        "server_time": cstr(now_datetime()),
        "shift": _shift_payload(shift.name) if shift else None,
        "profile": {
            "name": p.name,
            "company": company,
            "warehouse": p.warehouse,
            "price_list": p.selling_price_list,
            "currency": p.currency or frappe.get_cached_value("Company", company, "default_currency"),
            # for the printed receipt
            "company_tax_id": frappe.get_cached_value("Company", company, "tax_id") or "",
            "company_phone": frappe.get_cached_value("Company", company, "phone_no") or "",
            "company_address": _company_address(company),
            "receipt_footer": cstr(p.get("van_receipt_footer")) or "",
            "damaged_warehouse": cstr(p.get("van_damaged_warehouse")) or "",
            "stock_count_mode": cstr(p.get("van_stock_count_mode")) or "Supervisor review",
            "taxes_and_charges": p.taxes_and_charges or "",
            "taxes": _taxes(p),
            "modes": _modes(p),
            # POS Profile › "Allow User to Edit Rate": driver may type a different price
            "allow_rate_change": 1 if p.get("allow_rate_change") else 0,
        },
        "license": lic,
        "most_sold": _most_sold(p.company),
        "customers": customers,
        "items": items,
        "item_groups": groups,
        "prices": prices,
        "barcodes": barcodes,
        "bin": bin_qty,
        "open_invoices": open_invoices,
    }



def _company_address(company):
    """One short line for the receipt header, e.g. 'Mussafah - Shabiya 12, Abu Dhabi'."""
    name = frappe.db.get_value(
        "Dynamic Link",
        {"link_doctype": "Company", "link_name": company, "parenttype": "Address"},
        "parent",
    )
    if not name:
        return ""
    a = frappe.db.get_value("Address", name, ["address_line1", "address_line2", "city"], as_dict=True) or {}
    return ", ".join(x for x in (a.get("address_line1"), a.get("address_line2"), a.get("city")) if x)

@frappe.whitelist(methods=["POST"])
def push(pos_profile, docs, device_id=None, app_version=None):
    """Create queued documents in order. Each succeeds or fails on its own;
    processing stops at the first failure so payments never get ahead of the
    invoices they settle. Safe to retry: van_sales_id makes it idempotent.

    docs: [{kind: invoice|payment|reload, localId, ...}]
    returns: [{localId, status: synced|error|skipped, name?, error?, grand_total?}]
    """
    p = _profile(pos_profile)
    if isinstance(docs, str):
        docs = json.loads(docs)
    lic = license.check(device_id, frappe.session.user, app_version)

    handlers = {
        "customer": _make_customer,
        "open_shift": _make_open_shift,
        "invoice": _make_invoice,
        "payment": _make_payment,
        "reload": _make_reload,
        "return": _make_return,
        "damage": _make_damage,
        "stock_count": _make_stock_count,
        "close_shift": _make_close_shift,
        "visit": _make_visit,
        "gps": _make_gps,
    }
    results, stopped = [], False
    for d in docs or []:
        local_id = d.get("localId")
        if stopped:
            results.append({"localId": local_id, "status": "skipped"})
            continue
        try:
            frappe.db.savepoint("van_sales_push")
            if not local_id or d.get("kind") not in handlers:
                frappe.throw(_("Invalid document"))
            if not license.allows(lic, d.get("created")):
                frappe.throw(lic.get("message") or _("Van Sales licence is not valid"))
            if cstr(d.get("customer")).startswith("local:"):
                d["customer"] = _local_customer(d["customer"])
            out = handlers[d["kind"]](p, d)
            frappe.db.commit()
            results.append({"localId": local_id, "status": "synced", **out})
        except Exception as e:
            frappe.db.rollback(save_point="van_sales_push")
            frappe.clear_messages()
            results.append({"localId": local_id, "status": "error", "error": _error_text(e)})
            frappe.log_error(title=f"Van Sales push failed: {d.get('kind')} {local_id}")
            stopped = True
    return results


# ----------------------------------------------------------------- invoice changes (ERPNext -> app)
INVOICE_FIELDS = [
    "name", "customer", "customer_name", "posting_date", "posting_time", "due_date",
    "net_total", "total_taxes_and_charges", "grand_total", "outstanding_amount",
    "docstatus", "status", "is_return", "return_against", "amended_from",
    "van_sales_id", "van_pos_opening_entry", "owner", "modified",
]


def _sales_person(user=None):
    """Sales Person of the signed-in user: User -> Employee (User ID) -> Sales Person (Employee)."""
    user = user or frappe.session.user
    employee = frappe.db.get_value("Employee", {"user_id": user, "status": "Active"}, "name")
    if not employee:
        return None
    return frappe.db.get_value("Sales Person", {"employee": employee, "enabled": 1, "is_group": 0}, "name")


def _customer_filters(p, territory=None):
    """Which customers the driver gets:
    - user linked to a Sales Person -> only customers with that Sales Person in their Sales Team
    - otherwise -> customers of the route's territory (as before)
    The POS Profile's customer groups, if set, still apply."""
    filters = {"disabled": 0}
    sp = _sales_person()
    if sp:
        names = frappe.get_all("Sales Team", filters={"parenttype": "Customer", "sales_person": sp}, pluck="parent")
        filters["name"] = ["in", names or ["__none__"]]
    elif territory:
        filters["territory"] = territory
    groups = [g.customer_group for g in (p.get("customer_groups") or [])]
    if groups:
        filters["customer_group"] = ["in", groups]
    return filters


def _route_customer_names(p, territory=None):
    return frappe.get_all("Customer", filters=_customer_filters(p, territory), pluck="name")


@frappe.whitelist()
def changes(pos_profile, since=None, territory=None, days=30):
    """Sales Invoices created or changed in ERPNext since `since` (a server
    datetime returned as `cursor` by the previous call). Covers invoices made
    by the app (van_sales_id) and invoices made in ERPNext for the route's
    customers, including cancellations (docstatus 2), amendments and returns.
    First call (no `since`): the last `days` days."""
    p = _profile(pos_profile)
    cursor = cstr(now_datetime())  # taken before the query so nothing slips between calls
    since = since or cstr(add_days(now_datetime(), -int(days)))
    invoices = _invoice_changes(p, since, _route_customer_names(p, territory))
    return {"cursor": cursor, "invoices": invoices, "more": len(invoices) >= 1000, **_removed(p, since)}


def _removed(p, since):
    """Van documents taken away in ERPNext since `since`, so the app can drop
    them from its reports and dashboard:
    - deleted: Sales Invoices / Payment Entries deleted (from Deleted Document)
    - cancelled_payments: Payment Entries cancelled (docstatus 2)
    Only documents that came from the app (they carry van_sales_id)."""
    deleted = []
    for r in frappe.get_all(
        "Deleted Document",
        filters=[["deleted_doctype", "in", ["Sales Invoice", "Payment Entry"]], ["creation", ">", since]],
        fields=["deleted_doctype", "deleted_name", "data"],
        limit_page_length=1000,
    ):
        try:
            data = json.loads(r.data or "{}")
        except Exception:
            data = {}
        if data.get("company") not in (None, p.company) or not data.get("van_sales_id"):
            continue
        deleted.append({"doctype": r.deleted_doctype, "name": r.deleted_name, "van_sales_id": data.get("van_sales_id")})
    cancelled = frappe.get_all(
        "Payment Entry",
        filters=[["company", "=", p.company], ["docstatus", "=", 2], ["modified", ">", since], ["van_sales_id", "is", "set"]],
        fields=["name", "van_sales_id"],
        limit_page_length=1000,
    )
    return {"deleted": deleted, "cancelled_payments": cancelled}


def _invoice_changes(p, since, customers):
    or_filters = [["owner", "=", frappe.session.user]]
    if customers:
        or_filters.append(["customer", "in", customers])
    invoices = frappe.get_all(
        "Sales Invoice",
        filters=[["company", "=", p.company], ["docstatus", "in", [1, 2]], ["modified", ">", since]],
        or_filters=or_filters,
        fields=INVOICE_FIELDS,
        order_by="modified asc",
        limit_page_length=1000,
    )
    names = [i.name for i in invoices]
    items = {}
    if names:
        for r in frappe.get_all(
            "Sales Invoice Item",
            filters={"parenttype": "Sales Invoice", "parent": ["in", names]},
            fields=["parent", "item_code", "item_name", "qty", "rate", "amount"],
            order_by="idx asc",
        ):
            items.setdefault(r.parent, []).append({k: r[k] for k in ("item_code", "item_name", "qty", "rate", "amount")})
    for i in invoices:
        for k in ("posting_date", "due_date", "posting_time", "modified"):
            i[k] = cstr(i.get(k))
        i["source"] = "van" if i.get("van_sales_id") else "erpnext"
        i["items"] = items.get(i.name, [])
    return invoices


@frappe.whitelist()
def delta(pos_profile, since, territory=None, device_id=None, app_version=None):
    """Live sync: everything that changed in ERPNext since `since` (the cursor
    from the previous call) - invoices, van stock, prices, customers, items
    and the user's shift. Small enough to call every few seconds."""
    p = _profile(pos_profile)
    cursor = cstr(now_datetime())
    since = cstr(since)
    customers = _route_customer_names(p, territory)

    bins = frappe.get_all(
        "Bin",
        filters=[["warehouse", "=", p.warehouse], ["modified", ">", since]],
        fields=["item_code", "actual_qty"],
    )
    prices = []
    if p.selling_price_list:
        prices = frappe.get_all(
            "Item Price",
            filters=[["price_list", "=", p.selling_price_list], ["selling", "=", 1], ["customer", "is", "not set"], ["modified", ">", since]],
            fields=["item_code", "price_list_rate"],
        )
    items = frappe.get_all(
        "Item",
        filters=[["modified", ">", since]],
        fields=["name as item_code", "item_name", "stock_uom as uom", "item_group", "image", "disabled", "is_sales_item", "has_variants"],
    )
    changed_customers = []
    if customers:
        changed_customers = frappe.get_all(
            "Customer",
            filters=[["name", "in", customers], ["modified", ">", since]],
            fields=["name", "customer_name", "mobile_no", "territory", "customer_group", "tax_id"],
        )
        limits = {
            r.parent: flt(r.credit_limit)
            for r in frappe.get_all(
                "Customer Credit Limit",
                filters={"parenttype": "Customer", "parent": ["in", [c.name for c in changed_customers] or [""]], "company": p.company},
                fields=["parent", "credit_limit"],
            )
        }
        for c in changed_customers:
            c["credit_limit"] = limits.get(c.name, 0)

    shift = _open_shift(p)
    return {
        "cursor": cursor,
        "invoices": _invoice_changes(p, since, customers),
        "bin": {b.item_code: flt(b.actual_qty) for b in bins},
        "prices": {r.item_code: flt(r.price_list_rate) for r in prices},
        "items": items,
        "customers": changed_customers,
        "route": customers,
        "shift": _shift_payload(shift.name) if shift else None,
        "license": license.check(device_id, frappe.session.user, app_version),
        **_removed(p, since),
    }


# ----------------------------------------------------------------- item stock lookup
@frappe.whitelist()
def item_stock(pos_profile, item_code):
    """Live stock of one item in every (non-group) warehouse of the profile's
    company, van warehouse flagged, highest stock first."""
    p = _profile(pos_profile)
    if not frappe.db.exists("Item", item_code):
        frappe.throw(_("Item {0} not found").format(item_code))
    warehouses = set(frappe.get_all("Warehouse", filters={"company": p.company, "is_group": 0, "disabled": 0}, pluck="name"))
    rows = frappe.get_all(
        "Bin",
        filters={"item_code": item_code},
        fields=["warehouse", "actual_qty", "reserved_qty", "projected_qty"],
    )
    out = [
        {
            "warehouse": r.warehouse,
            "actual_qty": flt(r.actual_qty),
            "reserved_qty": flt(r.reserved_qty),
            "projected_qty": flt(r.projected_qty),
            "is_van": r.warehouse == p.warehouse,
        }
        for r in rows
        if r.warehouse in warehouses
    ]
    if not any(r["is_van"] for r in out):
        out.append({"warehouse": p.warehouse, "actual_qty": 0, "reserved_qty": 0, "projected_qty": 0, "is_van": True})
    out.sort(key=lambda r: (not r["is_van"], -r["actual_qty"]))
    return {
        "item_code": item_code,
        "stock_uom": frappe.get_cached_value("Item", item_code, "stock_uom"),
        "warehouses": out,
    }


# ----------------------------------------------------------------- driver reports
def _most_sold(company, days=30, limit=30):
    """Best-selling items of the whole company over the last `days` days
    (all invoices, not only van ones), cached for an hour."""
    key = f"van_sales_most_sold:{company}:{days}:{limit}"
    hit = frappe.cache().get_value(key)
    if hit is not None:
        return hit
    rows = frappe.db.sql(
        """
        select sii.item_code, sum(sii.stock_qty) as qty
        from `tabSales Invoice Item` sii
        join `tabSales Invoice` si on si.name = sii.parent
        where si.docstatus = 1 and si.is_return = 0 and si.company = %s and si.posting_date >= %s
        group by sii.item_code
        order by qty desc
        limit %s
        """,
        (company, add_days(nowdate(), -days), limit),
        as_dict=True,
    )
    out = [{"item_code": r.item_code, "qty": flt(r.qty)} for r in rows]
    frappe.cache().set_value(key, out, expires_in_sec=3600)
    return out


def _my_invoices(p, start, end, fields, extra=None):
    """Invoices for My reports: only those made in the van app (van_sales_id),
    and only the driver's own — made by this user, or with the user's Sales
    Person in the invoice's Sales Team."""
    user = frappe.session.user
    filters = {
        "company": p.company, "docstatus": 1, "is_return": 0,
        "posting_date": ["between", [start, end]], "van_sales_id": ["is", "set"],
    }
    filters.update(extra or {})
    rows = frappe.get_all("Sales Invoice", filters=filters, fields=list({*fields, "name", "owner"}), limit_page_length=0)
    sp = _sales_person(user)
    mine_sp = set()
    if sp and rows:
        mine_sp = set(frappe.get_all(
            "Sales Team",
            filters={"parenttype": "Sales Invoice", "sales_person": sp, "parent": ["in", [r.name for r in rows]]},
            pluck="parent",
        ))
    return [r for r in rows if r.owner == user or r.name in mine_sp]


def _my_payment_filters(p, start, end):
    """Payments for My reports: made in the van app by this user."""
    return {
        "owner": frappe.session.user, "company": p.company, "docstatus": 1, "payment_type": "Receive",
        "posting_date": ["between", [start, end]], "van_sales_id": ["is", "set"],
    }


def _period_range(period):
    from frappe.utils import get_first_day

    today = getdate(nowdate())
    if period == "week":
        return add_days(today, -6), today
    if period == "month":
        return get_first_day(today), today
    return today, today


@frappe.whitelist()
def my_report_details(pos_profile, period="today", kind="sold", item_code=None):
    """Rows behind a number on My reports (the signed-in driver's own documents).
    kind: sold | collected | credit | visits | no_sale | item"""
    p = _profile(pos_profile)
    user = frappe.session.user
    start, today = _period_range(period)
    rows = []
    if kind in ("sold", "credit"):
        extra = {"outstanding_amount": [">", 0]} if kind == "credit" else None
        inv = _my_invoices(
            p, start, today,
            ["name", "customer", "customer_name", "posting_date", "posting_time", "grand_total", "outstanding_amount", "status", "van_sales_id"],
            extra,
        )
        inv.sort(key=lambda i: (cstr(i.posting_date), cstr(i.posting_time)), reverse=True)
        for i in inv[:500]:
            rows.append({
                "title": i.customer_name or i.customer, "ref": i.name, "date": cstr(i.posting_date),
                "time": cstr(i.posting_time)[:5], "amount": flt(i.grand_total), "outstanding": flt(i.outstanding_amount),
                "status": i.status, "van_sales_id": i.van_sales_id, "doctype": "Sales Invoice",
            })
    elif kind == "collected":
        for pe in frappe.get_all(
            "Payment Entry",
            filters=_my_payment_filters(p, start, today),
            fields=["name", "party", "party_name", "posting_date", "paid_amount", "mode_of_payment", "reference_no", "unallocated_amount", "van_sales_id"],
            order_by="posting_date desc, creation desc", limit_page_length=500,
        ):
            rows.append({
                "title": pe.party_name or pe.party, "ref": pe.name, "date": cstr(pe.posting_date), "amount": flt(pe.paid_amount),
                "mode": pe.mode_of_payment, "reference_no": pe.reference_no, "on_account": flt(pe.unallocated_amount),
                "van_sales_id": pe.van_sales_id, "doctype": "Payment Entry",
            })
    elif kind in ("visits", "no_sale"):
        filters = {"user": user, "visited_at": ["between", [cstr(start) + " 00:00:00", cstr(today) + " 23:59:59"]]}
        if kind == "no_sale":
            filters["outcome"] = "No sale"
        for v in frappe.get_all(
            "Van Visit", filters=filters,
            fields=["customer", "outcome", "reason", "amount", "visited_at"], order_by="visited_at desc", limit_page_length=500,
        ):
            rows.append({
                "title": frappe.db.get_value("Customer", v.customer, "customer_name") or v.customer if v.customer else "",
                "date": cstr(v.visited_at)[:10], "time": cstr(v.visited_at)[11:16], "amount": flt(v.amount),
                "outcome": v.outcome, "reason": v.reason,
            })
    elif kind == "item" and item_code:
        names = [i.name for i in _my_invoices(p, start, today, ["name"])]
        if names:
            inv = {i.name: i for i in frappe.get_all(
                "Sales Invoice", filters={"name": ["in", names]}, fields=["name", "customer", "customer_name", "posting_date"])}
            for it in frappe.get_all(
                "Sales Invoice Item",
                filters={"parenttype": "Sales Invoice", "parent": ["in", names], "item_code": item_code},
                fields=["parent", "qty", "rate", "amount"], order_by="creation desc",
            ):
                i = inv[it.parent]
                rows.append({
                    "title": i.customer_name or i.customer, "ref": i.name, "date": cstr(i.posting_date),
                    "qty": flt(it.qty), "rate": flt(it.rate), "amount": flt(it.amount), "doctype": "Sales Invoice",
                })
            rows.sort(key=lambda x: x["date"], reverse=True)
    return {"period": period, "from": cstr(start), "to": cstr(today), "kind": kind, "rows": rows}


@frappe.whitelist()
def my_report(pos_profile, period="today"):
    """The signed-in driver's own numbers for today / week (last 7 days) /
    month (this calendar month), compared with the period before."""
    from frappe.utils import date_diff

    p = _profile(pos_profile)
    user = frappe.session.user
    start, today = _period_range(period)
    days = date_diff(today, start) + 1
    prev_start, prev_end = add_days(start, -days), add_days(start, -1)

    def invoices(a, b):
        return _my_invoices(p, a, b, ["name", "customer", "posting_date", "grand_total", "outstanding_amount"])

    inv = invoices(start, today)
    prev_sold = sum(flt(i.grand_total) for i in invoices(prev_start, prev_end))
    sold = sum(flt(i.grand_total) for i in inv)
    by_day = {}
    for i in inv:
        k = cstr(i.posting_date)
        by_day[k] = by_day.get(k, 0) + flt(i.grand_total)
    collected = sum(
        flt(r.paid_amount)
        for r in frappe.get_all(
            "Payment Entry",
            filters=_my_payment_filters(p, start, today),
            fields=["paid_amount"],
        )
    )
    visits = frappe.get_all(
        "Van Visit",
        filters={"user": user, "visited_at": ["between", [cstr(start) + " 00:00:00", cstr(today) + " 23:59:59"]]},
        fields=["customer", "outcome"],
    )
    shops = {i.customer for i in inv} | {v.customer for v in visits if v.customer}

    items = {}
    names = [i.name for i in inv]
    if names:
        for r in frappe.get_all(
            "Sales Invoice Item",
            filters={"parenttype": "Sales Invoice", "parent": ["in", names]},
            fields=["item_code", "item_name", "qty", "amount"],
        ):
            it = items.setdefault(r.item_code, {"item_code": r.item_code, "item_name": r.item_name, "qty": 0, "amount": 0})
            it["qty"] += flt(r.qty)
            it["amount"] += flt(r.amount)
    best = sorted(items.values(), key=lambda x: -x["amount"])[:5]

    return {
        "period": period,
        "from": cstr(start),
        "to": cstr(today),
        "sold": sold,
        "sold_change": ((sold - prev_sold) / prev_sold * 100) if prev_sold else None,
        "collected": collected,
        "credit_given": sum(flt(i.outstanding_amount) for i in inv),
        "invoices": len(inv),
        "on_account": len([i for i in inv if flt(i.outstanding_amount) > 0]),
        "shops_visited": len(shops),
        "no_sale_visits": len([v for v in visits if v.outcome == "No sale"]),
        "by_day": [{"date": cstr(add_days(start, n)), "amount": by_day.get(cstr(add_days(start, n)), 0)} for n in range(days)],
        "best_sellers": best,
    }


# ----------------------------------------------------------------- date-range reports (mobile)
def _range(from_date, to_date):
    from frappe.utils import date_diff

    start = getdate(from_date or nowdate())
    end = getdate(to_date or from_date or nowdate())
    if end < start:
        start, end = end, start
    if date_diff(end, start) > 366:
        frappe.throw(_("Pick a range of one year or less."))
    return start, end


@frappe.whitelist()
def daily_sales_report(pos_profile, from_date=None, to_date=None):
    """The driver's own van invoices between two dates, totalled per day,
    split into paid now and on credit."""
    p = _profile(pos_profile)
    start, end = _range(from_date, to_date)
    inv = _my_invoices(
        p, start, end,
        ["name", "customer", "customer_name", "posting_date", "posting_time", "net_total",
         "total_taxes_and_charges", "grand_total", "outstanding_amount", "total_qty", "status", "van_sales_id"],
    )
    inv.sort(key=lambda i: (cstr(i.posting_date), cstr(i.posting_time)))
    days = {}
    for i in inv:
        d = days.setdefault(cstr(i.posting_date), {"date": cstr(i.posting_date), "invoices": 0, "net": 0, "tax": 0, "grand": 0, "credit": 0, "qty": 0})
        d["invoices"] += 1
        d["net"] += flt(i.net_total)
        d["tax"] += flt(i.total_taxes_and_charges)
        d["grand"] += flt(i.grand_total)
        d["credit"] += flt(i.outstanding_amount)
        d["qty"] += flt(i.total_qty)
    for d in days.values():
        d["paid"] = d["grand"] - d["credit"]
    rows = [{
        "title": i.customer_name or i.customer, "ref": i.name, "date": cstr(i.posting_date), "time": cstr(i.posting_time)[:5],
        "net": flt(i.net_total), "tax": flt(i.total_taxes_and_charges), "amount": flt(i.grand_total),
        "outstanding": flt(i.outstanding_amount), "status": i.status, "van_sales_id": i.van_sales_id, "doctype": "Sales Invoice",
    } for i in inv]
    tot = {k: sum(d[k] for d in days.values()) for k in ("invoices", "net", "tax", "grand", "credit", "paid", "qty")}
    return {"from": cstr(start), "to": cstr(end), "days": sorted(days.values(), key=lambda d: d["date"]), "rows": rows, "totals": tot}


@frappe.whitelist()
def stock_sales_report(pos_profile, from_date=None, to_date=None):
    """Item-wise movement of the van warehouse between two dates:
    opening, loaded (in), sold, other out, closing — from the Stock Ledger."""
    p = _profile(pos_profile)
    start, end = _range(from_date, to_date)
    wh = p.warehouse
    opening = dict(frappe.db.sql(
        """select item_code, sum(actual_qty) from `tabStock Ledger Entry`
           where warehouse=%s and is_cancelled=0 and posting_date < %s group by item_code""",
        (wh, start),
    ))
    moves = frappe.db.sql(
        """select item_code, voucher_type,
                  sum(case when actual_qty > 0 then actual_qty else 0 end) as qty_in,
                  sum(case when actual_qty < 0 then -actual_qty else 0 end) as qty_out
           from `tabStock Ledger Entry`
           where warehouse=%s and is_cancelled=0 and posting_date between %s and %s
           group by item_code, voucher_type""",
        (wh, start, end), as_dict=True,
    )
    sold_amt = dict(frappe.db.sql(
        """select sii.item_code, sum(sii.amount) from `tabSales Invoice Item` sii
           join `tabSales Invoice` si on si.name = sii.parent
           where si.docstatus=1 and si.update_stock=1 and sii.warehouse=%s and si.posting_date between %s and %s
           group by sii.item_code""",
        (wh, start, end),
    ))
    items = {}

    def row(code):
        return items.setdefault(code, {"item_code": code, "opening": flt(opening.get(code)), "loaded": 0, "sold": 0, "returned": 0, "other_out": 0})

    for m in moves:
        r = row(m.item_code)
        if m.voucher_type == "Sales Invoice":
            r["sold"] += flt(m.qty_out)
            r["returned"] += flt(m.qty_in)  # sales returns back into the van
        else:
            r["loaded"] += flt(m.qty_in)
            r["other_out"] += flt(m.qty_out)
    for code, q in opening.items():
        if flt(q):
            row(code)
    if items:
        info = {i.name: i for i in frappe.get_all(
            "Item", filters={"name": ["in", list(items)]}, fields=["name", "item_name", "stock_uom", "item_group"])}
    else:
        info = {}
    out = []
    for code, r in items.items():
        r["closing"] = r["opening"] + r["loaded"] + r["returned"] - r["sold"] - r["other_out"]
        r["sold_amount"] = flt(sold_amt.get(code))
        i = info.get(code) or {}
        r.update({"item_name": i.get("item_name") or code, "uom": i.get("stock_uom"), "item_group": i.get("item_group")})
        out.append(r)
    out.sort(key=lambda r: (-r["sold"], r["item_name"]))
    tot = {k: sum(r[k] for r in out) for k in ("opening", "loaded", "sold", "returned", "other_out", "closing", "sold_amount")}
    return {"from": cstr(start), "to": cstr(end), "warehouse": wh, "rows": out, "totals": tot}


@frappe.whitelist()
def collection_report(pos_profile, from_date=None, to_date=None):
    """Payments the driver collected in the van app between two dates,
    with totals per payment mode and per day."""
    p = _profile(pos_profile)
    start, end = _range(from_date, to_date)
    pes = frappe.get_all(
        "Payment Entry",
        filters=_my_payment_filters(p, start, end),
        fields=["name", "party", "party_name", "posting_date", "creation", "paid_amount", "mode_of_payment",
                "reference_no", "unallocated_amount", "van_sales_id"],
        order_by="posting_date asc, creation asc", limit_page_length=0,
    )
    modes, days, rows = {}, {}, []
    for pe in pes:
        amt = flt(pe.paid_amount)
        modes[pe.mode_of_payment] = modes.get(pe.mode_of_payment, 0) + amt
        d = days.setdefault(cstr(pe.posting_date), {"date": cstr(pe.posting_date), "count": 0, "amount": 0})
        d["count"] += 1
        d["amount"] += amt
        rows.append({
            "title": pe.party_name or pe.party, "ref": pe.name, "date": cstr(pe.posting_date), "time": cstr(pe.creation)[11:16],
            "amount": amt, "mode": pe.mode_of_payment, "reference_no": pe.reference_no,
            "on_account": flt(pe.unallocated_amount), "van_sales_id": pe.van_sales_id, "doctype": "Payment Entry",
        })
    return {
        "from": cstr(start), "to": cstr(end), "rows": rows,
        "modes": [{"mode": k, "amount": v} for k, v in sorted(modes.items(), key=lambda x: -x[1])],
        "days": sorted(days.values(), key=lambda d: d["date"]),
        "totals": {"count": len(rows), "amount": sum(modes.values())},
    }


# ----------------------------------------------------------------- shifts (POS Opening / Closing Entry)
def _open_shift(p, user=None):
    """The user's open POS Opening Entry for this profile, if any."""
    return frappe.db.get_value(
        "POS Opening Entry",
        {"pos_profile": p.name, "user": user or frappe.session.user, "docstatus": 1, "status": "Open"},
        ["name", "period_start_date"],
        as_dict=True,
        order_by="period_start_date desc",
    )


def _shift_payload(name):
    op = frappe.get_doc("POS Opening Entry", name)
    return {
        "name": op.name,
        "start": cstr(op.period_start_date),
        "status": op.status,
        "opening": [{"mode": b.mode_of_payment, "amount": flt(b.opening_amount)} for b in op.balance_details],
    }


def _shift_for(p, d):
    """Shift to link a pushed document to. Documents made offline keep the shift
    they were made in, even if it has been closed since."""
    name = d.get("shift")
    if name and str(name).startswith("local:"):
        # shift opened offline: find the POS Opening Entry made from it
        name = frappe.db.get_value("POS Opening Entry", {"van_sales_id": str(name)[6:], "docstatus": 1}, "name")
    if name:
        owner = frappe.db.get_value("POS Opening Entry", {"name": name, "docstatus": 1}, "user")
        if owner and (owner == frappe.session.user or _is_admin()):
            return name
    current = _open_shift(p)
    if not current:
        frappe.throw(_("Open a shift (POS Opening Entry) before selling."))
    return current.name


def _summary(op):
    invoices = frappe.get_all(
        "Sales Invoice",
        filters={"van_pos_opening_entry": op.name, "docstatus": 1},
        fields=["name", "grand_total", "net_total", "total_qty", "is_return"],
    )
    payments = frappe.get_all(
        "Payment Entry",
        filters={"van_pos_opening_entry": op.name, "docstatus": 1, "payment_type": ["in", ["Receive", "Pay"]]},
        fields=["mode_of_payment", "paid_amount", "payment_type"],
    )
    received = {}
    for pe in payments:  # refunds of returns (Pay) come out of the drawer
        sign = -1 if pe.payment_type == "Pay" else 1
        received[pe.mode_of_payment] = received.get(pe.mode_of_payment, 0) + sign * flt(pe.paid_amount)
    modes = []
    seen = set()
    for b in op.balance_details:
        seen.add(b.mode_of_payment)
        r = received.get(b.mode_of_payment, 0)
        modes.append({"mode": b.mode_of_payment, "opening": flt(b.opening_amount), "received": r, "expected": flt(b.opening_amount) + r})
    for mode, r in received.items():
        if mode not in seen:
            modes.append({"mode": mode, "opening": 0, "received": r, "expected": r})
    sales = sum(flt(i.grand_total) for i in invoices)
    return {
        "shift": op.name,
        "start": cstr(op.period_start_date),
        "invoice_count": len(invoices),
        "sales_total": sales,
        "net_total": sum(flt(i.net_total) for i in invoices),
        "total_qty": sum(flt(i.total_qty) for i in invoices),
        "collected_total": sum(received.values()),
        "credit_total": max(sales - sum(received.values()), 0),
        "return_count": sum(1 for i in invoices if i.is_return),
        "returns_total": -sum(flt(i.grand_total) for i in invoices if i.is_return),
        "modes": modes,
    }


def _own_open_shift(p, opening_entry):
    op = frappe.get_doc("POS Opening Entry", opening_entry)
    if op.docstatus != 1 or op.status != "Open":
        frappe.throw(_("Shift {0} is not open").format(op.name))
    if op.pos_profile != p.name or (op.user != frappe.session.user and not _is_admin()):
        frappe.throw(_("Shift {0} belongs to another user or van").format(op.name), frappe.PermissionError)
    return op


@frappe.whitelist()
def current_shift(pos_profile):
    p = _profile(pos_profile)
    s = _open_shift(p)
    return _shift_payload(s.name) if s else None


@frappe.whitelist(methods=["POST"])
def open_shift(pos_profile, balances=None):
    """Create + submit a POS Opening Entry for the signed-in user.
    balances: [{mode, amount}] opening cash/float per payment mode."""
    p = _profile(pos_profile)
    existing = _open_shift(p)
    if existing:
        return _shift_payload(existing.name)
    if isinstance(balances, str):
        balances = json.loads(balances)
    op = frappe.new_doc("POS Opening Entry")
    op.update({
        "company": p.company,
        "pos_profile": p.name,
        "user": frappe.session.user,
        "period_start_date": now_datetime(),
        "posting_date": nowdate(),
    })
    given = {b.get("mode"): flt(b.get("amount")) for b in (balances or [])}
    for row in p.get("payments") or []:
        op.append("balance_details", {"mode_of_payment": row.mode_of_payment, "opening_amount": given.get(row.mode_of_payment, 0)})
    op.flags.ignore_permissions = True
    op.insert()
    op.submit()
    frappe.db.commit()
    return _shift_payload(op.name)


@frappe.whitelist()
def shift_summary(pos_profile, opening_entry):
    p = _profile(pos_profile)
    return _summary(_own_open_shift(p, opening_entry))


@frappe.whitelist(methods=["POST"])
def close_shift(pos_profile, opening_entry, closing=None):
    """Create a POS Closing Entry for the shift with the counted amounts.
    closing: [{mode, amount}] counted per payment mode.
    Submits it (which closes the Opening Entry); if ERPNext refuses the
    submit, the entry is kept as a draft for the accounts team."""
    p = _profile(pos_profile)
    op = _own_open_shift(p, opening_entry)
    if isinstance(closing, str):
        closing = json.loads(closing)
    return _close(p, op, closing)


def _close(p, op, closing, local_id=None, end=None):
    counted = {c.get("mode"): flt(c.get("amount")) for c in (closing or [])}
    s = _summary(op)

    ce = frappe.new_doc("POS Closing Entry")
    ce.update({
        "pos_opening_entry": op.name,
        "company": op.company,
        "pos_profile": op.pos_profile,
        "user": op.user,
        "period_start_date": op.period_start_date,
        "period_end_date": end or now_datetime(),
        "posting_date": getdate(end) if end else nowdate(),
        "posting_time": nowtime(),
        "grand_total": s["sales_total"],
        "net_total": s["net_total"],
        "total_quantity": s["total_qty"],
        "van_sales_id": local_id,
    })
    for m in s["modes"]:
        closing_amount = counted.get(m["mode"], m["expected"])
        ce.append("payment_reconciliation", {
            "mode_of_payment": m["mode"],
            "opening_amount": m["opening"],
            "expected_amount": m["expected"],
            "closing_amount": closing_amount,
            "difference": closing_amount - m["expected"],
        })
    ce.flags.ignore_permissions = True
    ce.insert()
    frappe.db.commit()

    status, error = "Submitted", None
    try:
        frappe.db.savepoint("van_close")
        ce.reload()
        ce.flags.ignore_permissions = True
        ce.submit()
        frappe.db.commit()
    except Exception as e:
        frappe.db.rollback(save_point="van_close")
        frappe.clear_messages()
        frappe.log_error(title=f"Van Sales close shift {op.name}")
        status, error = "Draft", _error_text(e)
    return {"closing_entry": ce.name, "status": status, "error": error, "summary": s}


# ----------------------------------------------------------------- document builders
def _local_customer(ref):
    """'local:<id>' (customer added on the phone) -> Customer name in ERPNext."""
    name = frappe.db.get_value("Customer", {"van_sales_id": ref.split(":", 1)[1]}, "name")
    if not name:
        frappe.throw(_("The new customer is not in ERPNext yet"))
    return name


def _make_customer(p, d):
    """New customer added by the driver on the phone."""
    found = frappe.db.get_value("Customer", {"van_sales_id": d["localId"]}, ["name", "customer_name"], as_dict=True)
    if found:
        return {"name": found.name, "customer_name": found.customer_name}
    name = cstr(d.get("customer_name")).strip()
    if not name:
        frappe.throw(_("Customer name is required"))
    group = (
        cstr(d.get("customer_group"))
        or next((g.customer_group for g in (p.get("customer_groups") or [])), None)
        or frappe.db.get_single_value("Selling Settings", "customer_group")
        or frappe.db.get_value("Customer Group", {"is_group": 0}, "name")
    )
    territory = (
        cstr(d.get("territory"))
        or frappe.db.get_single_value("Selling Settings", "territory")
        or frappe.db.get_value("Territory", {"is_group": 0}, "name")
    )
    c = frappe.new_doc("Customer")
    c.update({
        "customer_name": name,
        "customer_type": "Company",
        "customer_group": group,
        "territory": territory,
        "tax_id": cstr(d.get("tax_id")).strip() or None,
        "van_sales_id": d["localId"],
        # ERPNext makes the primary contact / address from these on insert
        "mobile_no": cstr(d.get("mobile_no")).strip() or None,
        "address_line1": cstr(d.get("address_line1")).strip() or None,
        "city": cstr(d.get("city")).strip() or None,
        "country": frappe.get_cached_value("Company", p.company, "country"),
    })
    if not c.address_line1 or not c.city:
        c.address_line1 = c.city = None  # an address needs both
    sp = _sales_person()
    if sp:
        c.append("sales_team", {"sales_person": sp, "allocated_percentage": 100})
    c.insert(ignore_permissions=True)
    return {"name": c.name, "customer_name": c.customer_name}


@frappe.whitelist(methods=["POST"])
def submit_draft(pos_profile, name):
    """Submit a draft Sales Invoice that was made in the van app."""
    p = _profile(pos_profile)
    si = frappe.get_doc("Sales Invoice", name)
    if not si.get("van_sales_id") or si.company != p.company:
        frappe.throw(_("Only draft invoices made in the van app can be submitted here"))
    if si.docstatus == 0:
        if si.owner != frappe.session.user and "System Manager" not in frappe.get_roles():
            frappe.throw(_("Only the driver who made this draft can submit it"))
        si.flags.ignore_permissions = True
        si.submit()
    elif si.docstatus == 2:
        frappe.throw(_("This invoice is cancelled"))
    si.reload()
    return {
        "name": si.name, "docstatus": si.docstatus, "status": si.status,
        "grand_total": flt(si.grand_total), "outstanding_amount": flt(si.outstanding_amount), "modified": cstr(si.modified),
    }


@frappe.whitelist(methods=["POST"])
def update_draft(pos_profile, name, lines, submit=0):
    """Replace the items of a van-app draft invoice (edited on the phone);
    submit it too when `submit` is set."""
    p = _profile(pos_profile)
    if isinstance(lines, str):
        lines = json.loads(lines)
    si = frappe.get_doc("Sales Invoice", name)
    if not si.get("van_sales_id") or si.company != p.company:
        frappe.throw(_("Only draft invoices made in the van app can be edited here"))
    if si.docstatus != 0:
        frappe.throw(_("This invoice is already submitted or cancelled"))
    if si.owner != frappe.session.user and "System Manager" not in frappe.get_roles():
        frappe.throw(_("Only the driver who made this draft can change it"))
    if not lines:
        frappe.throw(_("Invoice has no items"))
    si.set("items", [])
    for line in lines:
        si.append("items", {
            "item_code": line["item_code"],
            "qty": flt(line["qty"]),
            "rate": flt(line["rate"]),
            "warehouse": p.warehouse,
            "cost_center": p.cost_center,
        })
    si.flags.ignore_permissions = True
    si.save()
    if cint(submit):
        si.submit()
    si.reload()
    return {
        "name": si.name, "docstatus": si.docstatus, "status": si.status,
        "grand_total": flt(si.grand_total), "net_total": flt(si.net_total),
        "total_taxes_and_charges": flt(si.total_taxes_and_charges),
        "outstanding_amount": flt(si.outstanding_amount), "modified": cstr(si.modified),
    }


def _set_sales_team(si):
    """Sales Person on the invoice = the customer's Sales Team; if the customer
    has none, the driver's own Sales Person (100%)."""
    rows = frappe.get_all(
        "Sales Team",
        filters={"parenttype": "Customer", "parent": si.customer},
        fields=["sales_person", "allocated_percentage", "commission_rate"],
        order_by="idx asc",
    )
    if not rows:
        sp = _sales_person()
        rows = [frappe._dict(sales_person=sp, allocated_percentage=100, commission_rate=0)] if sp else []
    si.set("sales_team", [])
    for r in rows:
        si.append("sales_team", {
            "sales_person": r.sales_person,
            "allocated_percentage": flt(r.allocated_percentage) or (100 if len(rows) == 1 else 0),
            "commission_rate": flt(r.commission_rate),
        })


def _make_invoice(p, d):
    found = _existing("Sales Invoice", d["localId"])
    if found:
        return {"name": found.name, "grand_total": flt(frappe.db.get_value("Sales Invoice", found.name, "grand_total"))}
    if not d.get("lines"):
        frappe.throw(_("Invoice has no items"))

    si = frappe.new_doc("Sales Invoice")
    si.update({
        "customer": d["customer"],
        "company": p.company,
        "posting_date": getdate(d.get("date")),
        "set_posting_time": 1,
        "update_stock": 1,
        "set_warehouse": p.warehouse,
        "selling_price_list": p.selling_price_list,
        "currency": p.currency,
        "disable_rounded_total": 1,
        "cost_center": p.cost_center,
        "van_sales_id": d["localId"],
        "van_pos_opening_entry": _shift_for(p, d),
        "remarks": _("Van sales app · {0}").format(p.name),
    })
    for line in d["lines"]:
        si.append("items", {
            "item_code": line["item_code"],
            "qty": flt(line["qty"]),
            "rate": flt(line["rate"]),
            "warehouse": p.warehouse,
            "cost_center": p.cost_center,
        })
    if p.taxes_and_charges:
        si.taxes_and_charges = p.taxes_and_charges
        for t in get_taxes_and_charges("Sales Taxes and Charges Template", p.taxes_and_charges) or []:
            si.append("taxes", t)
    _set_sales_team(si)
    si.flags.ignore_permissions = True
    si.insert()
    if not d.get("draft"):
        si.submit()  # a draft from the app stays Draft until submitted in ERPNext
    return {"name": si.name, "grand_total": flt(si.grand_total), "docstatus": si.docstatus}


def _make_payment(p, d):
    found = _existing("Payment Entry", d["localId"])
    if found:
        return {"name": found.name}
    amount = flt(d.get("amount"))
    if amount <= 0:
        frappe.throw(_("Payment amount must be positive"))
    paid_to = frappe.db.get_value(
        "Mode of Payment Account",
        {"parent": d.get("mode"), "parenttype": "Mode of Payment", "company": p.company},
        "default_account",
    )
    if not paid_to:
        frappe.throw(_("Mode of Payment {0} has no default account for {1}").format(d.get("mode"), p.company))

    pe = frappe.new_doc("Payment Entry")
    posting_date = getdate(d.get("date"))
    pe.update({
        "payment_type": "Receive",
        "company": p.company,
        "posting_date": posting_date,
        "mode_of_payment": d.get("mode"),
        "party_type": "Customer",
        "party": d["customer"],
        "paid_from": get_party_account("Customer", d["customer"], p.company),
        "paid_to": paid_to,
        "paid_amount": amount,
        "received_amount": amount,
        "source_exchange_rate": 1,
        "target_exchange_rate": 1,
        "reference_no": d.get("reference_no") or d["localId"][:8],
        "reference_date": posting_date,
        "cost_center": p.cost_center,
        "van_sales_id": d["localId"],
        "van_pos_opening_entry": _shift_for(p, d),
        "custom_remarks": 1,
        "remarks": _("Van sales app · {0}").format(p.name),
    })

    for a in d.get("allocations") or []:
        ref = cstr(a.get("ref"))
        if ref.startswith("local:"):
            ref = frappe.db.get_value("Sales Invoice", {"van_sales_id": ref[6:], "docstatus": 1}, "name")
            if not ref:
                frappe.throw(_("The invoice this payment settles has not synced yet"))
        inv = frappe.db.get_value("Sales Invoice", ref, ["customer", "outstanding_amount", "docstatus"], as_dict=True)
        if not inv or inv.docstatus != 1 or inv.customer != d["customer"]:
            frappe.throw(_("Invoice {0} is not an open invoice of {1}").format(ref, d["customer"]))
        allocated = min(flt(a.get("amount")), flt(inv.outstanding_amount))
        if allocated > 0:
            pe.append("references", {
                "reference_doctype": "Sales Invoice",
                "reference_name": ref,
                "allocated_amount": allocated,
            })
    # anything not allocated stays on the customer as an advance
    pe.flags.ignore_permissions = True
    pe.setup_party_account_field()
    pe.set_missing_values()
    pe.insert()
    pe.submit()
    return {"name": pe.name}


def _make_open_shift(p, d):
    """Shift opened while offline -> POS Opening Entry (or the one already open)."""
    found = frappe.db.get_value("POS Opening Entry", {"van_sales_id": d["localId"], "docstatus": 1}, "name")
    if found:
        return {"name": found}
    existing = _open_shift(p)
    if existing:
        return {"name": existing.name, "note": "A shift was already open"}
    start = get_datetime(d.get("start")) if d.get("start") else now_datetime()
    op = frappe.new_doc("POS Opening Entry")
    op.update({
        "company": p.company,
        "pos_profile": p.name,
        "user": frappe.session.user,
        "period_start_date": start,
        "posting_date": getdate(start),
        "van_sales_id": d["localId"],
    })
    given = {b.get("mode"): flt(b.get("amount")) for b in (d.get("balances") or [])}
    for row in p.get("payments") or []:
        op.append("balance_details", {"mode_of_payment": row.mode_of_payment, "opening_amount": given.get(row.mode_of_payment, 0)})
    op.flags.ignore_permissions = True
    op.insert()
    op.submit()
    return {"name": op.name}


def _make_close_shift(p, d):
    """Shift closed while offline -> POS Closing Entry with the counted amounts."""
    found = frappe.db.get_value("POS Closing Entry", {"van_sales_id": d["localId"], "docstatus": ["!=", 2]}, "name")
    if found:
        return {"name": found}
    ref = cstr(d.get("shift"))
    if ref.startswith("local:"):
        ref = frappe.db.get_value("POS Opening Entry", {"van_sales_id": ref[6:], "docstatus": 1}, "name")
    if not ref or not frappe.db.exists("POS Opening Entry", ref):
        frappe.throw(_("Shift to close was not found"))
    op = frappe.get_doc("POS Opening Entry", ref)
    if op.user != frappe.session.user and not _is_admin():
        frappe.throw(_("Shift {0} belongs to another user").format(op.name), frappe.PermissionError)
    if op.status != "Open":
        closing = op.get("pos_closing_entry") or frappe.db.get_value("POS Closing Entry", {"pos_opening_entry": op.name, "docstatus": ["!=", 2]}, "name")
        if closing:
            return {"name": closing}
        frappe.throw(_("Shift {0} is already closed").format(op.name))
    res = _close(p, op, d.get("counted") or [], local_id=d["localId"], end=get_datetime(d.get("end")) if d.get("end") else None)
    return {"name": res["closing_entry"], "closing_status": res["status"]}


def _resolve_ref(kind, ref):
    """'local:<id>' made on the phone -> (doctype, name) in ERPNext."""
    ref = cstr(ref)
    doctype = {"invoice": "Sales Invoice", "payment": "Payment Entry"}.get(kind)
    if not doctype or not ref:
        return None, None
    if ref.startswith("local:"):
        ref = frappe.db.get_value(doctype, {"van_sales_id": ref[6:]}, "name")
    return (doctype, ref) if ref else (None, None)


def _shift_name(ref):
    ref = cstr(ref)
    if ref.startswith("local:"):
        return frappe.db.get_value("POS Opening Entry", {"van_sales_id": ref[6:]}, "name")
    return ref if ref and frappe.db.exists("POS Opening Entry", ref) else None


def _make_visit(p, d):
    """A customer visit (sale, payment or no-sale) with where it happened."""
    found = frappe.db.get_value("Van Visit", {"van_sales_id": d["localId"]}, "name")
    if found:
        return {"name": found}
    ref_doctype, ref_name = _resolve_ref(d.get("ref_kind"), d.get("ref"))
    v = frappe.get_doc({
        "doctype": "Van Visit",
        "customer": d.get("customer"),
        "outcome": {"Draft order": "Sale"}.get(d.get("outcome"), d.get("outcome")) or "Sale",
        "reason": d.get("reason"),
        "amount": flt(d.get("amount")),
        "visited_at": get_datetime(d.get("visited_at")) if d.get("visited_at") else now_datetime(),
        "user": frappe.session.user,
        "pos_profile": p.name,
        "shift": _shift_name(d.get("shift")),
        "reference_doctype": ref_doctype,
        "reference_name": ref_name,
        "latitude": d.get("lat"),
        "longitude": d.get("lng"),
        "accuracy": d.get("acc"),
        "van_sales_id": d["localId"],
    })
    v.flags.ignore_permissions = True
    v.insert()
    return {"name": v.name}


def _make_gps(p, d):
    """A batch of route points recorded during the shift."""
    batch = d["localId"]
    if frappe.db.exists("Van GPS Point", {"batch": batch}):
        return {"name": batch}
    shift = _shift_name(d.get("shift"))
    for pt in d.get("points") or []:
        frappe.get_doc({
            "doctype": "Van GPS Point",
            "recorded_at": get_datetime(pt.get("t")),
            "user": frappe.session.user,
            "pos_profile": p.name,
            "shift": shift,
            "latitude": pt.get("lat"),
            "longitude": pt.get("lng"),
            "accuracy": pt.get("acc"),
            "speed": pt.get("spd"),
            "batch": batch,
        }).insert(ignore_permissions=True)
    return {"name": batch}


def _make_reload(p, d):
    found = _existing("Material Request", d["localId"])
    if found:
        return {"name": found.name}
    schedule = add_days(getdate(d.get("date")), 1)
    mr = frappe.new_doc("Material Request")
    mr.update({
        "material_request_type": "Material Transfer",
        "company": p.company,
        "transaction_date": getdate(d.get("date")),
        "schedule_date": schedule,
        "set_warehouse": p.warehouse,
        "van_sales_id": d["localId"],
    })
    for line in d.get("lines") or []:
        if flt(line.get("qty")) > 0:
            mr.append("items", {
                "item_code": line["item_code"],
                "qty": flt(line["qty"]),
                "schedule_date": schedule,
                "warehouse": p.warehouse,
            })
    if not mr.get("items"):
        frappe.throw(_("Nothing to request"))
    mr.flags.ignore_permissions = True
    mr.insert()
    mr.submit()
    return {"name": mr.name}


# ----------------------------------------------------------------- sales return / damage / stock count
def _damaged_wh(p, needed_for):
    wh = p.get("van_damaged_warehouse")
    if not wh:
        frappe.throw(_("Set Van Damaged Warehouse on POS Profile {0} to {1}").format(p.name, needed_for))
    return wh


def _make_return(p, d):
    """Customer return as a Sales Invoice return (credit note) with stock.
    Good items go back into the van; damaged ones into the damaged warehouse.
    refund: credit (reduces what the customer owes) or a Mode of Payment (cash
    paid back to the customer: a Pay Payment Entry against the credit note)."""
    found = _existing("Sales Invoice", d["localId"])
    if found:
        return {"name": found.name, "grand_total": flt(frappe.db.get_value("Sales Invoice", found.name, "grand_total"))}
    lines = [l for l in d.get("lines") or [] if flt(l.get("qty")) > 0]
    if not lines:
        frappe.throw(_("Return has no items"))
    if any(l.get("condition") == "damaged" for l in lines):
        damaged_wh = _damaged_wh(p, _("take back damaged items"))
    else:
        damaged_wh = None
    against = cstr(d.get("against"))
    if against.startswith("local:"):
        against = frappe.db.get_value("Sales Invoice", {"van_sales_id": against[6:], "docstatus": 1}, "name") or ""
        if not against:
            frappe.throw(_("The invoice being returned has not synced yet"))
    refund = cstr(d.get("refund")) or "credit"
    reason = cstr(d.get("reason"))

    if against:
        from erpnext.accounts.doctype.sales_invoice.sales_invoice import make_sales_return

        orig = frappe.db.get_value("Sales Invoice", against, ["customer", "docstatus", "is_return"], as_dict=True)
        if not orig or orig.docstatus != 1 or orig.is_return or orig.customer != d["customer"]:
            frappe.throw(_("{0} is not a submitted invoice of {1}").format(against, d["customer"]))
        si = make_sales_return(against)
        want = {}
        for l in lines:
            want.setdefault(l["item_code"], []).append(l)
        keep = []
        for row in si.items:
            queue = want.get(row.item_code)
            if not queue:
                continue
            l = queue[0]
            can = -flt(row.qty)  # what is still returnable on this row
            take = min(can, flt(l["qty"]))
            if take <= 0:
                continue
            l["qty"] = flt(l["qty"]) - take
            if l["qty"] <= 0:
                queue.pop(0)
            row.qty = -take
            row.stock_qty = -take * flt(row.conversion_factor or 1)
            row.warehouse = damaged_wh if l.get("condition") == "damaged" else p.warehouse
            keep.append(row)
        left = [l["item_code"] for q in want.values() for l in q if flt(l["qty"]) > 0]
        if left:
            frappe.throw(_("More returned than sold on {0}: {1}").format(against, ", ".join(left)))
        si.items = keep
        if si.meta.has_field("update_outstanding_for_self"):
            si.update_outstanding_for_self = 0 if refund == "credit" else 1
    else:
        si = frappe.new_doc("Sales Invoice")
        si.update({
            "customer": d["customer"],
            "is_return": 1,
            "selling_price_list": p.selling_price_list,
            "currency": p.currency,
            "disable_rounded_total": 1,
        })
        for l in lines:
            si.append("items", {
                "item_code": l["item_code"],
                "qty": -flt(l["qty"]),
                "rate": flt(l.get("rate")),
                "warehouse": damaged_wh if l.get("condition") == "damaged" else p.warehouse,
                "cost_center": p.cost_center,
            })
        if p.taxes_and_charges:
            si.taxes_and_charges = p.taxes_and_charges
            for t in get_taxes_and_charges("Sales Taxes and Charges Template", p.taxes_and_charges) or []:
                si.append("taxes", t)
    si.update({
        "company": p.company,
        "posting_date": getdate(d.get("date")),
        "set_posting_time": 1,
        "update_stock": 1,
        "cost_center": p.cost_center,
        "van_sales_id": d["localId"],
        "van_pos_opening_entry": _shift_for(p, d),
        "remarks": _("Van sales return · {0}{1}").format(p.name, f" · {reason}" if reason else ""),
    })
    _set_sales_team(si)
    si.flags.ignore_permissions = True
    si.insert()
    si.submit()

    out = {"name": si.name, "grand_total": flt(si.grand_total)}
    if refund != "credit":
        from erpnext.accounts.doctype.payment_entry.payment_entry import get_payment_entry

        paid_from = frappe.db.get_value(
            "Mode of Payment Account", {"parent": refund, "parenttype": "Mode of Payment", "company": p.company}, "default_account")
        if not paid_from:
            frappe.throw(_("Mode of Payment {0} has no default account for {1}").format(refund, p.company))
        si.reload()
        if flt(si.outstanding_amount) < 0:
            pe = get_payment_entry("Sales Invoice", si.name)
            pe.update({
                "mode_of_payment": refund,
                "paid_from": paid_from,
                "posting_date": getdate(d.get("date")),
                "reference_no": si.name,
                "reference_date": getdate(d.get("date")),
                "van_pos_opening_entry": _shift_for(p, d),
                "remarks": _("Van sales refund · {0}").format(si.name),
            })
            pe.flags.ignore_permissions = True
            pe.insert()
            pe.submit()
            out["refund_entry"] = pe.name
    return out


def _make_damage(p, d):
    """Damaged / expired stock found in the van: moved to the damaged
    warehouse, or written off (Material Issue) when none is set."""
    found = _existing("Stock Entry", d["localId"])
    if found:
        return {"name": found.name}
    lines = [l for l in d.get("lines") or [] if flt(l.get("qty")) > 0]
    if not lines:
        frappe.throw(_("Nothing to mark as damaged"))
    damaged_wh = p.get("van_damaged_warehouse")
    se = frappe.new_doc("Stock Entry")
    se.update({
        "stock_entry_type": "Material Transfer" if damaged_wh else "Material Issue",
        "purpose": "Material Transfer" if damaged_wh else "Material Issue",
        "company": p.company,
        "posting_date": getdate(d.get("date")),
        "set_posting_time": 1,
        "from_warehouse": p.warehouse,
        "to_warehouse": damaged_wh or None,
        "van_sales_id": d["localId"],
        "remarks": _("Van damage · {0}{1}").format(p.name, f" · {d.get('reason')}" if d.get("reason") else ""),
    })
    for l in lines:
        se.append("items", {
            "item_code": l["item_code"],
            "qty": flt(l["qty"]),
            "s_warehouse": p.warehouse,
            "t_warehouse": damaged_wh or None,
            "cost_center": p.cost_center,
            "description": cstr(l.get("reason")) or None,
        })
    se.flags.ignore_permissions = True
    se.insert()
    se.submit()
    return {"name": se.name}


def _make_stock_count(p, d):
    """End-of-day physical count of the van. Rows whose counted qty differs
    from ERPNext's go on a Stock Reconciliation: submitted (Adjust stock),
    left as Draft for a supervisor (Supervisor review), or not made at all
    (Record only — the variance is only returned)."""
    from erpnext.stock.utils import get_stock_balance

    found = _existing("Stock Reconciliation", d["localId"])
    if found:
        return {"name": found.name}
    mode = cstr(p.get("van_stock_count_mode")) or "Supervisor review"
    date = getdate(d.get("date"))
    time = nowtime() if date == getdate(nowdate()) else "23:59:59"
    rows, variance = [], []
    for l in d.get("lines") or []:
        code, counted = l["item_code"], flt(l.get("counted"))
        qty, rate = get_stock_balance(code, p.warehouse, date, time, with_valuation_rate=True)[:2]
        diff = counted - flt(qty)
        if abs(diff) < 1e-6:
            continue
        rate = flt(rate) or flt(frappe.db.get_value("Item", code, "valuation_rate"))
        variance.append({"item_code": code, "system": flt(qty), "counted": counted, "diff": diff, "value": diff * rate})
        rows.append({"item_code": code, "warehouse": p.warehouse, "qty": counted, "valuation_rate": rate,
                     "cost_center": p.cost_center})
    total = sum(v["value"] for v in variance)
    if not rows:
        return {"name": _("No difference"), "variance": [], "variance_value": 0}
    if mode == "Record only":
        text = "<br>".join(f"{v['item_code']}: system {v['system']:g}, counted {v['counted']:g}, diff {v['diff']:+g}" for v in variance)
        shift = _shift_for(p, d)
        if shift:
            frappe.get_doc("POS Opening Entry", shift).add_comment(
                "Comment", _("Van stock count {0} ({1}):<br>{2}").format(date, frappe.session.user, text))
        else:
            frappe.log_error(title=f"Van stock count variance: {p.name} {date}", message=text)
        return {"name": _("Recorded · {0} items differ").format(len(rows)), "variance": variance, "variance_value": total}
    sr = frappe.new_doc("Stock Reconciliation")
    sr.update({
        "company": p.company,
        "purpose": "Stock Reconciliation",
        "posting_date": date,
        "posting_time": time,
        "set_posting_time": 1,
        "cost_center": p.cost_center,
        "van_sales_id": d["localId"],
    })
    for r in rows:
        sr.append("items", r)
    sr.flags.ignore_permissions = True
    sr.insert()
    if d.get("note"):
        sr.add_comment("Comment", _("Van count note: {0}").format(cstr(d["note"])))
    if mode == "Adjust stock":
        sr.submit()
    return {"name": sr.name, "variance": variance, "variance_value": total, "docstatus": sr.docstatus}


"""Licence check against the app provider's licence server (app van_license).

The server answers with a token signed by its Ed25519 key. This site keeps the
latest token and verifies it with the public key from Van Sales Settings, so a
licence can't be made or extended here.

- check(device_id, ...): used by bootstrap / push. Asks the server again when the
  phone's last answer is older than 6 hours; if the server can't be reached it
  keeps using the last signed answer until its `valid_until` (offline days).
- daily refresh() from the scheduler.
"""
import base64
import json

import frappe
import requests
from frappe.utils import cstr, date_diff, get_datetime, get_url, getdate, now_datetime, nowdate

SETTINGS = "Van Sales Settings"
RECHECK_HOURS = 6
CACHE = "van_sales_license_devices"  # device_id -> {"token": ..., "at": ...}


def _settings():
    return frappe.get_single(SETTINGS)


def _verify(token, public_key):
    """Payload dict if the token was signed by the licence server, else None."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        body, sig = cstr(token).split(".", 1)
        Ed25519PublicKey.from_public_bytes(base64.b64decode(cstr(public_key).strip())).verify(base64.b64decode(sig), body.encode())
        return json.loads(base64.b64decode(body))
    except Exception:
        return None


def _ask_server(s, device_id=None, user=None, app_version=None):
    """Signed payload from the licence server, or None if it can't be reached / verified."""
    url = cstr(s.license_server).rstrip("/")
    if not url:
        return None, None
    if "://" not in url:
        url = "https://" + url
    try:
        r = requests.post(
            url + "/api/method/van_license.api.check",
            data={
                "license_key": cstr(s.license_key).strip(),
                "site": get_url(),
                "site_name": cstr(getattr(frappe.local, "site", "")),
                "device_id": cstr(device_id),
                "user": cstr(user),
                "app_version": cstr(app_version),
            },
            timeout=10,
        )
        if r.status_code != 200:
            frappe.local.van_license_error = f"Licence server answered HTTP {r.status_code}: {r.text[:300]}"
            frappe.log_error(title="Van Sales: licence server error", message=frappe.local.van_license_error)
            return None, None
        token = (r.json().get("message") or {}).get("token")
    except Exception as e:
        frappe.local.van_license_error = f"Licence server not reachable: {e}"
        frappe.log_error(title="Van Sales: licence server not reachable")
        return None, None
    payload = _verify(token, s.public_key)
    if payload is None:
        frappe.local.van_license_error = "The licence server's answer does not match the public key. Copy the public key again."
        frappe.log_error(title="Van Sales: licence answer has a bad signature (check the public key)")
    return payload, token


def refresh(save=True):  # noqa: ARG001 (save kept for the settings hook)
    """Site-level check (no phone): updates the status shown in Van Sales Settings."""
    frappe.cache().delete_key(CACHE)  # phones ask again on their next sync
    s = frappe.get_single(SETTINGS)
    payload, token = _ask_server(s)
    if payload is not None:
        _store(payload, token)
    elif not s.license_key:
        frappe.db.set_value(SETTINGS, SETTINGS, "license_status", "Not set up", update_modified=False)


def _store(payload, token):
    values = {
        "license_status": cstr(payload.get("status")).title(),
        "license_message": cstr(payload.get("message")),
        "plan": cstr(payload.get("plan")),
        "expiry_date": payload.get("expiry") or None,
        "devices": f"{payload.get('devices_used', 0)} of {payload.get('max_devices', 0)}",
        "last_check": now_datetime(),
        "token": token,
    }
    for k, v in values.items():
        frappe.db.set_value(SETTINGS, SETTINGS, k, v, update_modified=False)


@frappe.whitelist()
def check_now():
    frappe.only_for("System Manager")
    frappe.cache().delete_key(CACHE)  # phones ask again on their next sync
    s = frappe.get_single(SETTINGS)
    payload, token = _ask_server(s)
    if payload is None:
        frappe.throw(getattr(frappe.local, "van_license_error", None) or "Fill in the licence server, licence key and public key.")
    _store(payload, token)
    return payload


def check(device_id=None, user=None, app_version=None):
    """Licence state for this phone, as sent to the app:
    {status, read_only, message, plan, features, expiry, days_left, offline}"""
    s = _settings()
    if not s.license_key or not s.public_key or not s.license_server:
        return _state(None, "Licence not set up. Enter it in Van Sales Settings.")

    device_id = cstr(device_id)
    cache = frappe.cache()
    hit = cache.hget(CACHE, device_id or "_site") or {}
    payload = _verify(hit.get("token"), s.public_key) if hit else None
    # a good answer is kept 6 hours; a bad one only 5 minutes, so fixes show quickly
    keep = RECHECK_HOURS * 3600 if payload and payload.get("status") == "active" and payload.get("device_status") in ("ok", "none") else 300
    fresh = payload and (now_datetime() - get_datetime(hit.get("at"))).total_seconds() < keep
    offline = False
    if not fresh:
        new, token = _ask_server(s, device_id, user, app_version)
        if new is not None:
            payload = new
            cache.hset(CACHE, device_id or "_site", {"token": token, "at": cstr(now_datetime())})
            if not device_id or new.get("device_status") == "ok":
                _store(new, token)
        else:
            offline = True
            payload = payload or _verify(s.token, s.public_key)
    return _state(payload, None, offline, device_id)


def _state(p, message=None, offline=False, device_id=""):
    if not p:
        return {"status": "unlicensed", "read_only": True, "message": message or "Licence could not be checked.", "features": []}
    status = p.get("status")
    msg = p.get("message") or ""
    # (the licence server already checked that the licence belongs to this site)
    if device_id and p.get("device_id") == device_id and p.get("device_status") in ("blocked", "limit"):
        status = p.get("device_status")
    if offline and get_datetime(p.get("valid_until")) < now_datetime():
        status, msg = "offline", "Licence server not reached for too long. Connect to the internet."
    if status == "active" and p.get("expiry") and getdate(p["expiry"]) < getdate(nowdate()):
        status, msg = "expired", f"Licence expired on {p['expiry']}"
    days_left = date_diff(p["expiry"], nowdate()) if p.get("expiry") else None
    if status == "active" and days_left is not None and days_left <= 7:
        msg = msg or f"Licence ends in {days_left} day{'s' if days_left != 1 else ''}. Contact your app provider."
    return {
        "status": status,
        "read_only": status != "active",
        "message": msg,
        "plan": p.get("plan"),
        "features": p.get("features") or [],
        "expiry": p.get("expiry"),
        "days_left": days_left,
        "offline": offline,
    }


def allows(state, created):
    """Push rule: with a valid licence everything is accepted. When it has
    expired, sales made on the phone before the expiry date still go through
    (so no sale is lost); anything else is refused."""
    if not state.get("read_only"):
        return True
    if state.get("status") == "expired" and state.get("expiry") and created:
        return getdate(cstr(created)[:10]) <= getdate(state["expiry"])
    return False

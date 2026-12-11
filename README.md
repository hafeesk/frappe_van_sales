# van_sales — Frappe app

The backend for the Van Sales Flutter app. It works with ERPNext v15 and v16.

## What it adds
- **API** (`van_sales/api.py`), called as `/api/method/van_sales.api.<name>` with token auth:
  - `login(usr, pwd)` (guest, POST, rate-limited to 10 tries per 5 minutes): checks the normal ERPNext username/email and password. It returns the user's API key and secret (created on first login and reused on every device) and the POS Profiles the user may use.
  - `ping(pos_profile)`: checks the login and POS Profile access.
  - `bootstrap(pos_profile, territory=None)`: one call that returns item images, item groups (each with its own image or its nearest parent group's image), the profile (warehouse, price list, taxes, payment modes and their accounts), customers with credit limits, items, prices, barcodes, van `Bin` quantities and open invoices.
  - `changes(pos_profile, since, territory)`: Sales Invoices created or changed in ERPNext since the last call, with their items. It covers invoices made by the app and invoices made in ERPNext for the route's customers, including cancellations, amendments and returns. Each call returns a `cursor` to pass as `since` next time.
  - `delta(pos_profile, since, territory)`: live sync. Returns everything changed since the last call: invoices, van stock (Bin), prices, items, the route's customers (with credit limits) and the user's open shift. The app calls it every 20 seconds while it is open.
  - `my_report(pos_profile, period)`: the driver's own report for today, the last 7 days or this month. Includes sold (with % change against the previous period), collected, credit given, shops visited, no-sale visits, sales by day and best sellers.
  - `item_stock(pos_profile, item_code)`: live stock of one item in every warehouse of the company, with the van warehouse flagged.
  - `file(url)`: streams an Item or Item Group image (public or private) to the app with token auth.
  - `push(pos_profile, docs)` (POST): creates the queued documents in order and returns a result for each one.
    - Sales Invoice: submitted, with update stock from the van warehouse and the profile's tax template.
    - Payment Entry: Receive, allocated to the given invoices. It can refer to an invoice in the same batch as `local:<id>`.
    - Material Request: a Material Transfer into the van warehouse.
- **Shifts:**
  - `current_shift(pos_profile)`: returns the user's open shift, if any.
  - `open_shift(pos_profile, balances)` (POST): creates and submits a POS Opening Entry for the signed-in user.
  - `shift_summary(pos_profile, opening_entry)`: totals for the shift's invoices and payments, with expected amounts per payment mode.
  - `close_shift(pos_profile, opening_entry, closing)` (POST): creates a POS Closing Entry with the counted amounts and submits it. If the submit is refused, it's kept as a draft and the reason is recorded in Error Log.
  - Invoices and payments are linked to the shift through the custom field `van_pos_opening_entry`.
  - **Offline shifts:** a shift opened or closed without signal is queued on the phone. It arrives through `push` as `open_shift` or `close_shift` and creates the POS Opening Entry or POS Closing Entry, with the phone's start and end times. A `van_sales_id` field on both doctypes prevents duplicates. Invoices made in an offline shift are linked to it automatically.
- **Custom field** `van_sales_id` (unique) on Sales Invoice, Payment Entry and Material Request. A retried sync finds the existing document, so nothing is created twice.
- **Role** `Van Sales User`.
- **DocTypes:**
  - **Van Visit:** every sale, payment and no-sale visit, with its outcome, reason, amount, link to the invoice or payment, and GPS location.
  - **Van GPS Point:** the route recorded during each shift, a point every couple of minutes.
  - Both are filterable by user, van and shift, so managers can build reports or maps from them.
- **Receipt:** the bootstrap call sends the company VAT number and phone, and the custom field **POS Profile › Van Receipt Footer**, for the printed receipt.
- **Price change:** tick **POS Profile › Allow User to Edit Rate** to let drivers type a different price for an item in the app (quantity can always be typed).

## Security
- The user needs the **Van Sales User** role (or System Manager).
- If the POS Profile has **Applicable for Users** filled in, the user must be listed there.
- Once those checks pass, documents are created with `ignore_permissions`. Drivers don't need the broader Sales, Accounts or Stock roles.
- ERPNext's own checks still apply: credit limits, stock availability, closed accounting periods and so on.
- Failed pushes are recorded in **Error Log**.
- **Signing a driver out of every device:** regenerate or clear their API secret on the User record (API Access). They then just sign in again.
- **Two-factor authentication:** the app login does not ask for a 2FA code. If 2FA is turned on for drivers, review whether that's acceptable for this app.

## Install
```bash
cd ~/frappe-bench
bench get-app https://github.com/hafeesk/frappe_van_sales.git
bench --site your.site install-app van_sales
bench restart
```

**Packaging:** the app ships with both `setup.py` (with `requirements.txt` and `MANIFEST.in`) and a setuptools-based `pyproject.toml`. That way the same folder installs on v14 benches (setup.py) and on v15/v16 benches (pyproject).

## Notes
- **Batch-tracked items:** in Stock Settings, turn on automatic serial/batch bundle creation for outward transactions, so van invoices can pick batches automatically.
- **Negative stock:** keep it disabled, so the van can't sell more than it holds.
- **Unallocated payments:** any part of a payment not allocated to an invoice stays on the customer as an advance.


## Licence

The app needs a licence from your app provider's licence server (app `van_license`).

1. Open **Van Sales Settings** and fill *Licence server*, *Licence key* and *Public key*
   (your provider gives you these three lines), then **Save**. **Check licence now** shows
   status, plan, expiry and phones in use.
2. Each phone is checked at sign-in and every 6 hours (and the site once a day).
3. If the licence expires, is switched off, or a phone is blocked / over the limit, the
   app shows a red banner and stops new sales and collections. Sales already saved on the
   phone before the expiry date are still accepted, so nothing is lost.
4. If the licence server can't be reached the site keeps working on the last signed answer
   for the provider's offline days (default 7).

Without a licence set up, pushes from the app are refused.


## New customers from the app

Drivers can add a customer on the phone (works offline). The push creates the **Customer** (customer group from the POS Profile's customer groups or Selling Settings, territory = the van's route), with a primary contact (mobile) and address when given. The custom field `van_sales_id` on Customer prevents duplicates; invoices and payments made for the new customer before it synced are linked to it automatically.


## Customers per salesman

If the signed-in user is linked to a **Sales Person** (User → Employee *User ID* → Sales Person *Employee*), the app gets only the customers that have that Sales Person in their **Sales Team**. Users without a Sales Person keep getting the customers of the route's territory. The POS Profile's customer groups still apply. Customers added on the phone get the driver's Sales Person (100%) in their Sales Team, and every invoice from the app gets the customer's Sales Team (or, if the customer has none, the driver's own Sales Person at 100%).

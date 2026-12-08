app_name = "van_sales"
app_title = "Van Sales"
app_publisher = "VKR"
app_description = "Backend API for the Van Sales Flutter app"
app_email = "admin@example.com"
app_license = "mit"

required_apps = ["erpnext"]

# creates the Van Sales ID custom fields and the Van Sales User role
after_install = "van_sales.install.setup"
after_migrate = "van_sales.install.setup"

# re-checks the licence with the app provider's licence server once a day
scheduler_events = {"daily": ["van_sales.license.refresh"]}

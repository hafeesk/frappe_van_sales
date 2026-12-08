from frappe.model.document import Document


class VanSalesSettings(Document):
    def on_update(self):
        if self.has_value_changed("license_key") or self.has_value_changed("license_server") or self.has_value_changed("public_key"):
            from van_sales.license import refresh

            refresh(save=False)

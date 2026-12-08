frappe.ui.form.on("Van Sales Settings", {
	refresh(frm) {
		frm.add_custom_button(__("Check licence now"), () =>
			frappe.call({ method: "van_sales.license.check_now", freeze: true }).then(() => frm.reload_doc())
		);
	},
});

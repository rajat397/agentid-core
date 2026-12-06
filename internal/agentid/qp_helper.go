package agentid

// qp is ExampleProfile with consequential-approval opt-out for non-production trial.
func qp() Profile { p := ExampleProfile(); p.RequireApprovalForSideEffect = false; return p }

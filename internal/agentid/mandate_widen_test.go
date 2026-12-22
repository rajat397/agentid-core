package agentid

import "testing"

// TestClassifyMandateWidening pins the conservative widening rule: every
// authority-bearing dimension that grows is a widening, every dimension that
// shrinks is not, and an incomparable change is a widening (fail closed).
func TestClassifyMandateWidening(t *testing.T) {
	fresh := func() *Mandate { return v1MandateStruct(t, nil) }
	cases := []struct {
		name   string
		prev   func(*Mandate)
		next   func(*Mandate)
		widens bool
	}{
		{"identical mandate", nil, nil, false},
		{"version bump alone is not authority", nil, func(m *Mandate) { m.Version = 9; m.PrevVersionHash = "abc" }, false},
		{"purpose is descriptive", nil, func(m *Mandate) { m.Purpose = "a different purpose" }, false},

		{"added grant", nil, func(m *Mandate) {
			m.Allow.Permissions = append(m.Allow.Permissions, Grant{Effect: "read", Action: "ticket.read", System: "zendesk"})
		}, true},
		{"removed grant", nil, func(m *Mandate) { m.Allow.Permissions = m.Allow.Permissions[:0] }, false},
		{"legacy system added", nil, func(m *Mandate) { m.Allow.Systems = []string{"stripe"} }, true},
		{"legacy effect added", nil, func(m *Mandate) { m.Allow.Effects = []string{"spend"} }, true},

		{"cap raised", func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "USD"}}
		}, func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 60000, Unit: "USD"}}
		}, true},
		{"cap lowered", func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "USD"}}
		}, func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 40000, Unit: "USD"}}
		}, false},
		{"cap removed", func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "USD"}}
		}, nil, true},
		{"cap added", nil, func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "USD"}}
		}, false},
		{"cap unit changed is incomparable", func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "USD"}}
		}, func(m *Mandate) {
			m.Allow.Caps.List = []Cap{{Key: "ads", Amount: 50000, Unit: "EUR"}}
		}, true},

		{"window extended", func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T00:00:00Z", Until: "2030-01-01T12:00:00Z", TZ: "UTC"}}
		}, func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T00:00:00Z", Until: "2030-01-01T13:00:00Z", TZ: "UTC"}}
		}, true},
		{"window narrowed", func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T00:00:00Z", Until: "2030-01-01T12:00:00Z", TZ: "UTC"}}
		}, func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T02:00:00Z", Until: "2030-01-01T03:00:00Z", TZ: "UTC"}}
		}, false},
		{"window removed", func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T00:00:00Z", Until: "2030-01-01T12:00:00Z", TZ: "UTC"}}
		}, nil, true},
		{"window added to unbounded predecessor", nil, func(m *Mandate) {
			m.Allow.Windows = []Window{{From: "2030-01-01T00:00:00Z", Until: "2030-01-01T12:00:00Z", TZ: "UTC"}}
		}, false},

		{"deny removed", func(m *Mandate) { m.Deny = DenyList{{Action: "refund"}} }, nil, true},
		{"deny added", nil, func(m *Mandate) { m.Deny = DenyList{{Action: "refund"}} }, false},

		{"approval removed", func(m *Mandate) {
			m.RequireApproval = []MandateApproval{{System: "zendesk", ApproverRole: "finance"}}
		}, nil, true},
		{"approval added", nil, func(m *Mandate) {
			m.RequireApproval = []MandateApproval{{System: "zendesk", ApproverRole: "finance"}}
		}, false},

		{"stage ceiling raised", func(m *Mandate) { m.StageCeiling = "plan" }, nil, true},
		{"stage ceiling lowered", nil, func(m *Mandate) { m.StageCeiling = "read" }, false},
		{"stage ceiling unknown", nil, func(m *Mandate) { m.StageCeiling = "bogus" }, true},

		{"expiry extended", nil, func(m *Mandate) { m.ExpiresAt = "2031-01-01T00:00:00Z" }, true},
		{"expiry shortened", nil, func(m *Mandate) { m.ExpiresAt = "2029-01-01T00:00:00Z" }, false},

		{"data class added", nil, func(m *Mandate) { m.DataClasses = []string{"pii"} }, true},
		{"data class removed", func(m *Mandate) { m.DataClasses = []string{"pii"} }, nil, false},

		{"session scope longer", func(m *Mandate) { m.SessionScope = "session" }, nil, true},
		{"session scope shorter", nil, func(m *Mandate) { m.SessionScope = "per_call" }, false},

		{"principal changed", nil, func(m *Mandate) { m.Principal.Subject = "oidc|acme|usr_2" }, true},
		{"agent changed", nil, func(m *Mandate) { m.AgentID = "other-agent" }, true},
		{"environment changed", nil, func(m *Mandate) { m.Environment = "staging" }, true},

		{"break glass added", nil, func(m *Mandate) {
			m.BreakGlass = &BreakGlassRule{Role: "incident", ReviewRequired: true}
		}, true},
		{"unknown effect rule added", nil, func(m *Mandate) {
			m.UnknownEffectRule = &UnknownEffectRule{ApproverRole: "security"}
		}, true},
		{"approver registry changed", nil, func(m *Mandate) { m.ApproverRegistry.Digest = "sha256:def" }, true},

		{"recertify interval longer", nil, func(m *Mandate) { m.RecertifyEvery = "1440h" }, true},
		{"evidence retention shorter", nil, func(m *Mandate) { m.EvidenceRetention = "1h" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prev, next := fresh(), fresh()
			if tc.prev != nil {
				tc.prev(prev)
			}
			if tc.next != nil {
				tc.next(next)
			}
			delta := ClassifyMandateWidening(prev, next)
			if delta.Widens != tc.widens {
				t.Fatalf("widens=%v want %v (reasons %v)", delta.Widens, tc.widens, delta.Reasons)
			}
			if tc.widens && len(delta.Reasons) == 0 {
				t.Fatal("widening reported with no reason")
			}
			if !tc.widens && len(delta.Reasons) != 0 {
				t.Fatalf("non-widening reported reasons %v", delta.Reasons)
			}
		})
	}
}

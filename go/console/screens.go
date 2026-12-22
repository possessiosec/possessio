// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

// Where the code of a screen's component stands.
const (
	CodeMain   = "main"   // tested code on main
	CodeBranch = "branch" // code on a branch, not merged
	CodeSpec   = "spec"   // specified only
)

// Screen is one screen of the console design. Available is true only when
// the console reads that component for real; otherwise the interface shows
// the screen as unavailable and no data at all.
type Screen struct {
	ID        string `json:"id"`
	Group     string `json:"group"`
	Component string `json:"component"`
	Code      string `json:"code"`
	Available bool   `json:"available"`
	// Reason says, for an unavailable screen, what is missing and where the work stands.
	Reason string `json:"reason,omitempty"`
}

// Why each unavailable screen is off: what the product is missing. No flag
// or mount of the installer turns these on; a screen is switched on only
// together with the view that reads its component.
var unavailableReason = map[string]string{
	"install":     "The console does not show the installation yet.",
	"parameters":  "Component parameters are not carried by the signed policy bundle yet.",
	"guard":       "possessio-guard is not wired into the installed gate yet, so there is nothing for the console to read.",
	"challenge":   "The console does not show the challenge and bot score yet; the first-run assistant prepares the challenge.",
	"egress":      "possessio-egress is not part of the installation yet, so there is nothing for the console to read.",
	"devices":     "The console does not show device enrollment yet.",
	"pki":         "The console does not show the PKI and the CRL yet.",
	"containment": "Egress lock and web root healing are not part of the product yet.",
	"policy":      "The console does not show bundle sync yet; the Protections screen shows the policy in force.",
}

// Screens is the catalog, in the order of the design.
func Screens() []Screen {
	out := catalog()
	for i := range out {
		if !out[i].Available {
			out[i].Reason = unavailableReason[out[i].ID]
		}
	}
	return out
}

func catalog() []Screen {
	return []Screen{
		{"login", "access", "possessio-console (passkey)", CodeMain, true, ""},
		{"install", "access", "command-line installer (updates, hardens, then installs); read-only here", CodeMain, false, ""},
		{"setup", "access", "first-run assistant: application, protection in front, anti-robot challenge (prepared here, applied on the server)", CodeMain, true, ""},
		{"apps", "access", "installer apps.env + deploy/container/apps.sh: prepared here, applied on the server", CodeMain, true, ""},
		{"front", "access", "optional provider in front of the edge (CDN, DDoS, first WAF): apps.env + provider.sh, prepared here, applied on the server", CodeBranch, true, ""},
		{"protections", "access", "signed policy bundle (cpsync): route modes and requirements", CodeMain, true, ""},
		{"parameters", "access", "component parameters: not carried by the signed bundle yet", CodeSpec, false, ""},
		{"overview", "overview", "gate decision log + WAF log + sensors + posture", CodeMain, true, ""},
		{"map", "overview", "gate configuration + flows observed by each sensor", CodeMain, true, ""},
		{"routes", "protection", "possessio-gate configuration + decision log (per-route modes)", CodeMain, true, ""},
		{"waf", "protection", "possessio-waf log (Coraza + CRS)", CodeMain, true, ""},
		{"csp", "protection", "possessio-csp: browser policy (CSP) and script integrity (go/csp)", CodeMain, true, ""},
		{"ban", "protection", "fail2ban + Cloudflare (go/ban, deploy/container/ban.sh): prepared here, applied on the server", CodeBranch, true, ""},
		{"guard", "protection", "possessio-guard", CodeMain, false, ""},
		{"challenge", "protection", "challenge and bot score (go/challenge)", CodeMain, false, ""},
		{"l7", "protection", "L7 traffic limits (go/l7): edge configuration and posture layer, read-only", CodeMain, true, ""},
		{"egress", "protection", "possessio-egress", CodeMain, false, ""},
		{"devices", "devices", "enrollment and PKI (go/enroll, go/pki)", CodeMain, false, ""},
		{"pki", "devices", "PKI and CRL (go/pki)", CodeMain, false, ""},
		{"posture", "devices", "signed policy bundle (cpsync): posture and re-onboarding device policy (go/reonboard)", CodeMain, true, ""},
		{"accounts", "devices", "re-onboarding: devices, passkeys and accounts from the gate audit trail; time-limited grants in the signed policy bundle (go/reonboard)", CodeMain, true, ""},
		{"history", "devices", "possessio-history (device timeline, go/history)", CodeMain, true, ""},
		{"sensors", "legacy", "possessio-sensor + possessio-collector", CodeMain, true, ""},
		{"enroll", "legacy", "agent enrollment (possessio-sensor enroll + collector -enroll-dir)", CodeMain, true, ""},
		{"fence", "legacy", "possessio-fence", CodeMain, true, ""},
		{"profile", "legacy", "learned profile (possessio-tracer: AppArmor complain + auditd; the console builds, the administrator applies)", CodeBranch, true, ""},
		{"containment", "legacy", "egress lock and web root healing", CodeSpec, false, ""},
		{"deception", "deception", "possessio-trap: decoy name and fake sensitive files, sent by the edge (apps.env, prepared here, applied on the server)", CodeMain, true, ""},
		{"policy", "control", "control-plane sync (go/cpsync)", CodeMain, false, ""},
		{"updates", "control", "possessio-ops update guard: canary, health rollback, bad versions (go/ops/rollout)", CodeBranch, true, ""},
		{"advisor", "control", "possessio-advisor: optional AI advisor (go/advisor), prepared here, applied on the server; the API key is typed on the server, never here", CodeBranch, true, ""},
		{"keys", "control", "signing keys (go/keys): software-key risk, migration to KMS or HSM", CodeBranch, true, ""},
		{"backup", "control", "encrypted copies of the configuration, made by the server every hour when something changed (go/backup, deploy/container/backup.sh)", CodeBranch, true, ""},
		{"siem", "audit", "possessio-telemetry (SIEM, syslog)", CodeMain, true, ""},
		{"audit", "audit", "audit trail (go/audit)", CodeMain, true, ""},
		{"operators", "audit", "console accounts + operator keys reported by each fence", CodeMain, true, ""},
		{"support", "audit", "support package: main logs of the application and of the suite, redacted, with a summary for an AI (go/console/support)", CodeBranch, true, ""},
		{"remote-support", "audit", "remote support: time-boxed SSH over HTTPS for the support team, recorded and shown live (possessio-support-bridge, go/rsupport)", CodeBranch, true, ""},
		{"home", "overview", "possessio-ops status: health, latency, versions, alarms (go/ops)", CodeBranch, true, ""},
		{"storage", "overview", "possessio-ops disk shares per kind, oldest record, rotation (go/ops/quota)", CodeBranch, true, ""},
	}
}

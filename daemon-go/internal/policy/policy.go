package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// KillswitchMode represents the tenant execution posture severity.
type KillswitchMode string

const (
	ModeOpen     KillswitchMode = "OPEN"
	ModeReadOnly KillswitchMode = "READ_ONLY"
	ModeLockdown KillswitchMode = "LOCKDOWN"
	ModeKill     KillswitchMode = "KILL"
)

var modeSeverity = map[KillswitchMode]int{
	ModeOpen:     0,
	ModeReadOnly: 1,
	ModeLockdown: 2,
	ModeKill:     3,
}

// Severity returns the numeric severity rank or -1 if invalid.
func (m KillswitchMode) Severity() int {
	v, ok := modeSeverity[m]
	if !ok {
		return -1
	}
	return v
}

// CanTighten returns true only when target is strictly tighter than current.
func CanTighten(current, target KillswitchMode) bool {
	c := current.Severity()
	t := target.Severity()
	return c >= 0 && t >= 0 && t > c
}

// JITRule defines a privileged command gate requiring a single-use JIT GO-Token.
type JITRule struct {
	ID                  string   `json:"id"`
	Category            string   `json:"category"` // ssh | deploy | terraform | db_write
	Action              string   `json:"action"`   // require_jit_go | deny | audit_only
	MatchCommands       []string `json:"match_commands"`
	DenyArgPatterns     []string `json:"deny_arg_patterns"`
	TTLSeconds          int      `json:"ttl_seconds"`
	RequireEvidenceGate bool     `json:"require_evidence_gate"`
}

// SecretRule defines one canonical regex rule for secret detection/redaction.
type SecretRule struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern"`
	Action   string `json:"action"` // block | redact
	Severity string `json:"severity"`
	compiled *regexp.Regexp
}

// EvidenceGateConfig defines required evidence freshness settings.
type EvidenceGateConfig struct {
	Enabled        bool     `json:"enabled"`
	MaxAgeSeconds  int      `json:"max_age_seconds"`
	RequiredChecks []string `json:"required_checks"`
}

// Bundle is the compiled local representation of an ExecutionFirewallPolicy.
type Bundle struct {
	APIVersion    string             `json:"apiVersion"`
	TenantID      string             `json:"tenant_id"`
	Revision      string             `json:"revision"`
	Killswitch    KillswitchMode     `json:"killswitch"`
	JITRules      []JITRule          `json:"jit_rules"`
	EvidenceGate  EvidenceGateConfig `json:"evidence_gate"`
	SecretRules   []SecretRule       `json:"secret_rules"`
	compiledReady bool
}

// Decision is the sub-millisecond evaluation output returned by integrityd.
type Decision struct {
	Allowed         bool           `json:"allowed"`
	Action          string         `json:"action"` // allow | deny | require_jit_go | require_evidence
	Mode            KillswitchMode `json:"mode"`
	Reason          string         `json:"reason"`
	RuleID          string         `json:"rule_id,omitempty"`
	Category        string         `json:"category,omitempty"`
	RedactedCommand string         `json:"redacted_command"`
	SecretMatches   []string       `json:"secret_matches,omitempty"`
}

// DefaultEnterpriseBundle returns the canonical Platform 2.0 default policy bundle.
func DefaultEnterpriseBundle(tenantID string) *Bundle {
	if tenantID == "" {
		tenantID = "tenant-default"
	}
	b := &Bundle{
		APIVersion: "integrity.dev/v2",
		TenantID:   tenantID,
		Revision:   "2026.11.29-r1",
		Killswitch: ModeOpen,
		EvidenceGate: EvidenceGateConfig{
			Enabled:        true,
			MaxAgeSeconds:  1800,
			RequiredChecks: []string{"unit-tests"},
		},
		JITRules: []JITRule{
			{
				ID:                  "jit-ssh-production",
				Category:            "ssh",
				Action:              "require_jit_go",
				MatchCommands:       []string{"ssh ", "scp ", "sftp ", "rsync -e ssh", "ansible-playbook"},
				DenyArgPatterns:     []string{"StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null"},
				TTLSeconds:          300,
				RequireEvidenceGate: true,
			},
			{
				ID:                  "jit-deploy-production",
				Category:            "deploy",
				Action:              "require_jit_go",
				MatchCommands:       []string{"kubectl apply", "kubectl rollout", "kubectl delete", "helm upgrade", "wrangler deploy", "docker push"},
				DenyArgPatterns:     []string{"--force --grace-period=0", "--no-verify"},
				TTLSeconds:          600,
				RequireEvidenceGate: true,
			},
			{
				ID:                  "jit-terraform-state-write",
				Category:            "terraform",
				Action:              "require_jit_go",
				MatchCommands:       []string{"terraform apply", "terraform destroy", "terraform import", "tofu apply", "tofu destroy", "pulumi up"},
				DenyArgPatterns:     []string{"-auto-approve"},
				TTLSeconds:          600,
				RequireEvidenceGate: true,
			},
			{
				ID:                  "jit-db-write-production",
				Category:            "db_write",
				Action:              "require_jit_go",
				MatchCommands:       []string{"psql ", "mysql ", "mongosh ", "prisma migrate deploy", "alembic upgrade", "flyway migrate"},
				DenyArgPatterns:     []string{"DROP DATABASE", "TRUNCATE TABLE", "DELETE FROM "},
				TTLSeconds:          300,
				RequireEvidenceGate: true,
			},
		},
		SecretRules: []SecretRule{
			{ID: "AWS_ACCESS_KEY_ID", Pattern: `(?:AKIA|ASIA)[0-9A-Z]{16}`, Action: "block", Severity: "critical"},
			{ID: "GITHUB_TOKEN", Pattern: `(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,255}`, Action: "block", Severity: "critical"},
			{ID: "PRIVATE_KEY_PEM", Pattern: `-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----`, Action: "block", Severity: "critical"},
			{ID: "OPENAI_ANTHROPIC_API_KEY", Pattern: `sk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}`, Action: "block", Severity: "critical"},
			{ID: "INTEGRITY_BEARER_TOKEN", Pattern: `intg_v2_[a-f0-9]{48}`, Action: "block", Severity: "critical"},
			{ID: "DATABASE_CREDENTIAL_URI", Pattern: `(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/]+:[^\s@/]+@`, Action: "block", Severity: "high"},
			{ID: "GENERIC_JWT_BEARER", Pattern: `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, Action: "redact", Severity: "high"},
		},
	}
	_ = b.Compile()
	return b
}

// Compile validates and pre-compiles all secret redaction regexes.
func (b *Bundle) Compile() error {
	for i := range b.SecretRules {
		re, err := regexp.Compile(b.SecretRules[i].Pattern)
		if err != nil {
			return fmt.Errorf("compile secret rule %s: %w", b.SecretRules[i].ID, err)
		}
		b.SecretRules[i].compiled = re
	}
	b.compiledReady = true
	return nil
}

// DigestSHA256 computes a deterministic SHA-256 fingerprint of the policy bundle.
func (b *Bundle) DigestSHA256() string {
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Redact applies the canonical secret redaction ruleset and reports matched rule IDs + whether any rule blocks.
func (b *Bundle) Redact(input string) (redacted string, matched []string, blocked bool) {
	if !b.compiledReady {
		_ = b.Compile()
	}
	redacted = input
	for _, r := range b.SecretRules {
		if r.compiled == nil {
			continue
		}
		if r.compiled.MatchString(redacted) {
			matched = append(matched, r.ID)
			if r.Action == "block" {
				blocked = true
			}
			placeholder := "[REDACTED:" + r.ID + "]"
			redacted = r.compiled.ReplaceAllString(redacted, placeholder)
		}
	}
	return redacted, matched, blocked
}

// EvaluateCommand performs local firewall enforcement over killswitch, secret rules, JIT rules, and evidence gate.
func (b *Bundle) EvaluateCommand(command string, hasValidGoToken bool, hasFreshEvidence bool) Decision {
	redacted, secretMatches, secretBlocked := b.Redact(command)

	// 1. Killswitch enforcement (strictest first)
	if b.Killswitch == ModeKill {
		return Decision{
			Allowed:         false,
			Action:          "deny",
			Mode:            b.Killswitch,
			Reason:          "Tenant killswitch is in KILL mode: all autonomous agent execution halted",
			RedactedCommand: redacted,
			SecretMatches:   secretMatches,
		}
	}

	// 2. Canonical secret exfiltration block
	if secretBlocked {
		return Decision{
			Allowed:         false,
			Action:          "deny",
			Mode:            b.Killswitch,
			Reason:          fmt.Sprintf("Blocked by canonical secret redaction rules: %s", strings.Join(secretMatches, ", ")),
			RuleID:          secretMatches[0],
			Category:        "secrets",
			RedactedCommand: redacted,
			SecretMatches:   secretMatches,
		}
	}

	lowerCmd := strings.ToLower(strings.TrimSpace(command))

	// 3. JIT GO-Token rule matching (ssh, deploy, terraform, db_write)
	for _, rule := range b.JITRules {
		if !matchesAnyPrefixOrSubstr(lowerCmd, rule.MatchCommands) {
			continue
		}

		// Hard deny dangerous argument patterns even with a GO token
		for _, denyPat := range rule.DenyArgPatterns {
			if strings.Contains(lowerCmd, strings.ToLower(denyPat)) {
				return Decision{
					Allowed:         false,
					Action:          "deny",
					Mode:            b.Killswitch,
					Reason:          fmt.Sprintf("Forbidden argument pattern '%s' matched rule %s", denyPat, rule.ID),
					RuleID:          rule.ID,
					Category:        rule.Category,
					RedactedCommand: redacted,
					SecretMatches:   secretMatches,
				}
			}
		}

		// LOCKDOWN / READ_ONLY blocks all privileged mutations regardless of GO token
		if b.Killswitch == ModeLockdown || b.Killswitch == ModeReadOnly {
			return Decision{
				Allowed:         false,
				Action:          "deny",
				Mode:            b.Killswitch,
				Reason:          fmt.Sprintf("Killswitch mode %s blocks privileged %s execution", b.Killswitch, rule.Category),
				RuleID:          rule.ID,
				Category:        rule.Category,
				RedactedCommand: redacted,
				SecretMatches:   secretMatches,
			}
		}

		if rule.Action == "deny" {
			return Decision{
				Allowed:         false,
				Action:          "deny",
				Mode:            b.Killswitch,
				Reason:          fmt.Sprintf("Policy rule %s explicitly denies %s commands", rule.ID, rule.Category),
				RuleID:          rule.ID,
				Category:        rule.Category,
				RedactedCommand: redacted,
				SecretMatches:   secretMatches,
			}
		}

		if rule.RequireEvidenceGate && b.EvidenceGate.Enabled && !hasFreshEvidence {
			return Decision{
				Allowed:         false,
				Action:          "require_evidence",
				Mode:            b.Killswitch,
				Reason:          fmt.Sprintf("Rule %s requires fresh git-index bound evidence before %s execution", rule.ID, rule.Category),
				RuleID:          rule.ID,
				Category:        rule.Category,
				RedactedCommand: redacted,
				SecretMatches:   secretMatches,
			}
		}

		if rule.Action == "require_jit_go" && !hasValidGoToken {
			return Decision{
				Allowed:         false,
				Action:          "require_jit_go",
				Mode:            b.Killswitch,
				Reason:          fmt.Sprintf("Rule %s requires a single-use JIT GO-Token for %s execution", rule.ID, rule.Category),
				RuleID:          rule.ID,
				Category:        rule.Category,
				RedactedCommand: redacted,
				SecretMatches:   secretMatches,
			}
		}

		return Decision{
			Allowed:         true,
			Action:          "allow",
			Mode:            b.Killswitch,
			Reason:          fmt.Sprintf("Authorized via JIT GO-Token and fresh evidence for rule %s", rule.ID),
			RuleID:          rule.ID,
			Category:        rule.Category,
			RedactedCommand: redacted,
			SecretMatches:   secretMatches,
		}
	}

	// Non-privileged command
	if b.Killswitch == ModeLockdown {
		return Decision{
			Allowed:         false,
			Action:          "deny",
			Mode:            b.Killswitch,
			Reason:          "Tenant killswitch is in LOCKDOWN mode: non-allowlisted commands blocked",
			RedactedCommand: redacted,
			SecretMatches:   secretMatches,
		}
	}

	return Decision{
		Allowed:         true,
		Action:          "allow",
		Mode:            b.Killswitch,
		Reason:          "Allowed by execution firewall policy",
		RedactedCommand: redacted,
		SecretMatches:   secretMatches,
	}
}

func matchesAnyPrefixOrSubstr(lowerCmd string, patterns []string) bool {
	for _, p := range patterns {
		lp := strings.ToLower(p)
		if strings.HasPrefix(lowerCmd, lp) || strings.Contains(lowerCmd, " "+lp) || strings.Contains(lowerCmd, "&& "+lp) || strings.Contains(lowerCmd, "; "+lp) {
			return true
		}
	}
	return false
}

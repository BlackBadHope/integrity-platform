package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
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
	Enabled               bool     `json:"enabled"`
	MaxAgeSeconds         int      `json:"max_age_seconds"`
	RequiredChecks        []string `json:"required_checks"`
	FailClosedOnDirtyTree bool     `json:"fail_closed_on_dirty_tree,omitempty"`
}

// Bundle is the compiled local representation of an ExecutionFirewallPolicy.
type Bundle struct {
	APIVersion          string             `json:"apiVersion"`
	TenantID            string             `json:"tenant_id"`
	Revision            string             `json:"revision"`
	Killswitch          KillswitchMode     `json:"killswitch"`
	OfflineFallbackMode KillswitchMode     `json:"offline_fallback_mode,omitempty"`
	LeaseTTLSeconds     int                `json:"lease_ttl_seconds,omitempty"`
	JITRules            []JITRule          `json:"jit_rules"`
	EvidenceGate        EvidenceGateConfig `json:"evidence_gate"`
	SecretRules         []SecretRule       `json:"secret_rules"`
	compiledReady       bool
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

type bundleProbe struct {
	Kind       string          `json:"kind"`
	Spec       json.RawMessage `json:"spec"`
	Killswitch json.RawMessage `json:"killswitch"`
}

type schemaMetadata struct {
	Name     string `json:"name"`
	TenantID string `json:"tenant_id"`
	Revision string `json:"revision"`
}

type schemaKillswitch struct {
	DefaultMode         KillswitchMode `json:"default_mode"`
	OfflineFallbackMode KillswitchMode `json:"offline_fallback_mode"`
	LeaseTTLSeconds     int            `json:"lease_ttl_seconds"`
}

type schemaJITSection struct {
	Rules []JITRule `json:"rules"`
}

type schemaEvidenceTier struct {
	Name           string   `json:"name"`
	AppliesTo      []string `json:"applies_to_categories"`
	RequiredChecks []string `json:"required_checks"`
	MaxAgeSeconds  int      `json:"max_age_seconds"`
}

type schemaEvidenceGate struct {
	Enabled               bool                 `json:"enabled"`
	MaxAgeSeconds         int                  `json:"max_age_seconds"`
	FailClosedOnDirtyTree bool                 `json:"fail_closed_on_dirty_tree"`
	RequiredChecks        []string             `json:"required_checks"`
	Tiers                 []schemaEvidenceTier `json:"tiers"`
}

type schemaSecretRedaction struct {
	Mode  string       `json:"mode"`
	Rules []SecretRule `json:"rules"`
}

type schemaSpec struct {
	Killswitch      schemaKillswitch      `json:"killswitch"`
	JITGoTokens     schemaJITSection      `json:"jit_go_tokens"`
	JITSudoGate     schemaJITSection      `json:"jit_sudo_gate"`
	EvidenceGate    schemaEvidenceGate    `json:"evidence_gate"`
	SecretRedaction schemaSecretRedaction `json:"secret_redaction"`
}

type schemaPolicyDoc struct {
	APIVersion      string                `json:"apiVersion"`
	Kind            string                `json:"kind"`
	Metadata        schemaMetadata        `json:"metadata"`
	Spec            *schemaSpec           `json:"spec"`
	Killswitch      schemaKillswitch      `json:"killswitch"`
	JITGoTokens     schemaJITSection      `json:"jit_go_tokens"`
	JITSudoGate     schemaJITSection      `json:"jit_sudo_gate"`
	EvidenceGate    schemaEvidenceGate    `json:"evidence_gate"`
	SecretRedaction schemaSecretRedaction `json:"secret_redaction"`
}

// LoadBundleBytes parses either the flat compiled Bundle JSON format or the nested
// ExecutionFirewallPolicy JSON format (both top-level policy/integrity.schema.json
// and spec-wrapped manifests) and compiles all regex rules.
func LoadBundleBytes(raw []byte) (*Bundle, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("policy bundle JSON is empty")
	}

	var probe bundleProbe
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, fmt.Errorf("parse policy bundle JSON: %w", err)
	}

	ksTrimmed := bytes.TrimSpace(probe.Killswitch)
	specTrimmed := bytes.TrimSpace(probe.Spec)
	isNested := probe.Kind == "ExecutionFirewallPolicy" ||
		(len(specTrimmed) > 0 && !bytes.Equal(specTrimmed, []byte("null"))) ||
		(len(ksTrimmed) > 0 && ksTrimmed[0] == '{')

	if !isNested {
		var flat Bundle
		if err := json.Unmarshal(trimmed, &flat); err != nil {
			return nil, fmt.Errorf("parse flat policy bundle: %w", err)
		}
		if flat.APIVersion == "" {
			flat.APIVersion = "integrity.dev/v2"
		}
		if flat.TenantID == "" {
			flat.TenantID = "tenant-default"
		}
		if flat.Killswitch == "" {
			flat.Killswitch = ModeOpen
		}
		if flat.Killswitch.Severity() < 0 {
			return nil, fmt.Errorf("invalid killswitch mode %q", flat.Killswitch)
		}
		if flat.OfflineFallbackMode != "" && flat.OfflineFallbackMode.Severity() < 0 {
			return nil, fmt.Errorf("invalid offline_fallback_mode %q", flat.OfflineFallbackMode)
		}
		if err := flat.Compile(); err != nil {
			return nil, err
		}
		return &flat, nil
	}

	var doc schemaPolicyDoc
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("parse ExecutionFirewallPolicy JSON: %w", err)
	}

	ks := doc.Killswitch
	ev := doc.EvidenceGate
	sr := doc.SecretRedaction
	var jitRules []JITRule
	jitRules = append(jitRules, doc.JITGoTokens.Rules...)
	jitRules = append(jitRules, doc.JITSudoGate.Rules...)

	if doc.Spec != nil {
		ks = doc.Spec.Killswitch
		ev = doc.Spec.EvidenceGate
		sr = doc.Spec.SecretRedaction
		jitRules = nil
		jitRules = append(jitRules, doc.Spec.JITGoTokens.Rules...)
		jitRules = append(jitRules, doc.Spec.JITSudoGate.Rules...)
	}

	mode := ks.DefaultMode
	if mode == "" {
		mode = ModeOpen
	}
	if mode.Severity() < 0 {
		return nil, fmt.Errorf("invalid killswitch.default_mode %q", mode)
	}
	if ks.OfflineFallbackMode != "" && ks.OfflineFallbackMode.Severity() < 0 {
		return nil, fmt.Errorf("invalid killswitch.offline_fallback_mode %q", ks.OfflineFallbackMode)
	}

	requiredChecks := make([]string, 0, len(ev.RequiredChecks))
	seenChecks := make(map[string]bool)
	for _, c := range ev.RequiredChecks {
		c = strings.TrimSpace(c)
		if c != "" && !seenChecks[c] {
			seenChecks[c] = true
			requiredChecks = append(requiredChecks, c)
		}
	}
	if len(requiredChecks) == 0 {
		for _, tier := range ev.Tiers {
			for _, c := range tier.RequiredChecks {
				c = strings.TrimSpace(c)
				if c != "" && !seenChecks[c] {
					seenChecks[c] = true
					requiredChecks = append(requiredChecks, c)
				}
			}
		}
	}

	apiVersion := strings.TrimSpace(doc.APIVersion)
	if apiVersion == "" {
		apiVersion = "integrity.dev/v2"
	}
	tenantID := strings.TrimSpace(doc.Metadata.TenantID)
	if tenantID == "" {
		tenantID = "tenant-default"
	}

	b := &Bundle{
		APIVersion:          apiVersion,
		TenantID:            tenantID,
		Revision:            strings.TrimSpace(doc.Metadata.Revision),
		Killswitch:          mode,
		OfflineFallbackMode: ks.OfflineFallbackMode,
		LeaseTTLSeconds:     ks.LeaseTTLSeconds,
		JITRules:            jitRules,
		EvidenceGate: EvidenceGateConfig{
			Enabled:               ev.Enabled,
			MaxAgeSeconds:         ev.MaxAgeSeconds,
			RequiredChecks:        requiredChecks,
			FailClosedOnDirtyTree: ev.FailClosedOnDirtyTree,
		},
		SecretRules: sr.Rules,
	}
	if err := b.Compile(); err != nil {
		return nil, err
	}
	return b, nil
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
		if !matchesJITCommands(command, rule.MatchCommands) {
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

// NeedsGoToken reports whether executing `command` currently reaches a `require_jit_go`
// gate (after killswitch, secret-block, deny-arg, and evidence-gate checks), so single-use
// GO-Tokens are verified and consumed only when actually required.
func (b *Bundle) NeedsGoToken(command string, hasFreshEvidence bool) (*JITRule, bool) {
	if b.Killswitch != ModeOpen {
		return nil, false
	}
	if _, _, secretBlocked := b.Redact(command); secretBlocked {
		return nil, false
	}
	lowerCmd := strings.ToLower(strings.TrimSpace(command))
	for i := range b.JITRules {
		rule := &b.JITRules[i]
		if !matchesJITCommands(command, rule.MatchCommands) {
			continue
		}
		for _, denyPat := range rule.DenyArgPatterns {
			if strings.Contains(lowerCmd, strings.ToLower(denyPat)) {
				return nil, false
			}
		}
		if rule.Action != "require_jit_go" {
			return nil, false
		}
		if rule.RequireEvidenceGate && b.EvidenceGate.Enabled && !hasFreshEvidence {
			return nil, false
		}
		return rule, true
	}
	return nil, false
}

var shellSeparatorRe = regexp.MustCompile(`(&&|\|\||[;\n\r|&()` + "`" + `]|\$\()`)

var wrapperCommands = map[string]bool{
	"sudo":    true,
	"env":     true,
	"command": true,
	"exec":    true,
	"nohup":   true,
	"time":    true,
	"xargs":   true,
	"nice":    true,
	"timeout": true,
}

var subshellExecutors = map[string]bool{
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"dash":       true,
	"ash":        true,
	"ksh":        true,
	"eval":       true,
	"pwsh":       true,
	"powershell": true,
	"cmd":        true,
}

// matchesJITCommands parses shell segments (handling chained operators without spaces like
// `&&ssh`, `;ssh`, `|ssh`, command substitutions `$(ssh ...)`, full executable paths like
// `/usr/bin/ssh` or `C:\...\ssh.exe`, wrappers like `sudo`/`env`, and `bash -c "..."`).
func matchesJITCommands(command string, patterns []string) bool {
	segments := extractCommandSegments(command, 0)
	for _, seg := range segments {
		norm := normalizeCommandSegment(seg)
		if norm == "" {
			continue
		}
		for _, p := range patterns {
			lp := strings.TrimSpace(strings.ToLower(p))
			if lp == "" {
				continue
			}
			if norm == lp || strings.HasPrefix(norm, lp+" ") {
				return true
			}
		}
	}
	return false
}

func extractCommandSegments(command string, depth int) []string {
	if depth > 3 || strings.TrimSpace(command) == "" {
		return nil
	}
	rawParts := shellSeparatorRe.Split(command, -1)
	out := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)

		// Inspect nested payloads inside `bash -c "..."`, `sh -c '...'`, `eval "..."`, `cmd /c "..."`
		tokens := tokenizeShellLite(trimmed)
		if len(tokens) >= 2 {
			first := canonicalExeName(tokens[0])
			if subshellExecutors[first] {
				for _, tok := range tokens[1:] {
					unq := unquoteLite(tok)
					if unq != tok || first == "eval" {
						out = append(out, extractCommandSegments(unq, depth+1)...)
					}
				}
			}
		}
	}
	return out
}

func normalizeCommandSegment(seg string) string {
	tokens := tokenizeShellLite(seg)
	if len(tokens) == 0 {
		return ""
	}

	i := 0
	for i < len(tokens) {
		tok := unquoteLite(tokens[i])
		// Skip leading env assignments (e.g. FOO=bar)
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "/") {
			eq := strings.IndexByte(tok, '=')
			if eq > 0 && isEnvIdent(tok[:eq]) {
				i++
				continue
			}
		}
		exe := canonicalExeName(tok)
		if wrapperCommands[exe] {
			i++
			// Skip wrapper flags (and option argument for common flags like sudo -u user / env -u VAR / timeout 10)
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				flagTok := tokens[i]
				i++
				if (exe == "sudo" && (flagTok == "-u" || flagTok == "-g" || flagTok == "-h" || flagTok == "-p")) ||
					(exe == "env" && flagTok == "-u") ||
					(exe == "timeout" && (flagTok == "-s" || flagTok == "-k")) {
					if i < len(tokens) {
						i++
					}
				}
				if flagTok == "--" {
					break
				}
			}
			if exe == "timeout" && i < len(tokens) && isDurationLike(tokens[i]) {
				i++
			}
			continue
		}
		break
	}
	if i >= len(tokens) {
		return ""
	}

	normalized := make([]string, 0, len(tokens)-i)
	normalized = append(normalized, canonicalExeName(unquoteLite(tokens[i])))
	for _, t := range tokens[i+1:] {
		normalized = append(normalized, strings.ToLower(unquoteLite(t)))
	}
	return strings.Join(normalized, " ")
}

func canonicalExeName(tok string) string {
	t := strings.TrimSpace(tok)
	// Handle both POSIX '/' and Windows '\' path separators regardless of host OS
	if idx := strings.LastIndexAny(t, `/\`); idx >= 0 {
		t = t[idx+1:]
	} else {
		t = filepath.Base(t)
	}
	t = strings.ToLower(t)
	t = strings.TrimSuffix(t, ".exe")
	return t
}

func tokenizeShellLite(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func unquoteLite(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func isEnvIdent(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && i > 0) || c == '_') {
			return false
		}
	}
	return len(s) > 0
}

func isDurationLike(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '.' || c == 's' || c == 'm' || c == 'h' {
			continue
		}
		return false
	}
	return true
}

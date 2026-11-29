package policy

import (
	"strings"
	"testing"
)

func TestEvaluateCommandGatesAndSecrets(t *testing.T) {
	b := DefaultEnterpriseBundle("tenant-acme")

	// 1. Safe read command allowed in OPEN mode
	d := b.EvaluateCommand("git status", false, false)
	if !d.Allowed || d.Action != "allow" {
		t.Fatalf("expected git status allowed, got %+v", d)
	}

	// 2. Terraform apply blocked without fresh evidence
	d = b.EvaluateCommand("terraform apply plan.out", true, false)
	if d.Allowed || d.Action != "require_evidence" || d.Category != "terraform" {
		t.Fatalf("expected require_evidence for terraform apply, got %+v", d)
	}

	// 3. Terraform apply blocked without JIT GO token even with fresh evidence
	d = b.EvaluateCommand("terraform apply plan.out", false, true)
	if d.Allowed || d.Action != "require_jit_go" || d.Category != "terraform" {
		t.Fatalf("expected require_jit_go for terraform apply, got %+v", d)
	}

	// 4. Terraform apply with -auto-approve HARD DENIED even with GO token + evidence
	d = b.EvaluateCommand("terraform apply -auto-approve", true, true)
	if d.Allowed || d.Action != "deny" {
		t.Fatalf("expected hard deny for -auto-approve, got %+v", d)
	}

	// 5. Terraform apply allowed with both GO token and fresh evidence
	d = b.EvaluateCommand("terraform apply plan.out", true, true)
	if !d.Allowed || d.Action != "allow" {
		t.Fatalf("expected terraform apply allowed with GO + evidence, got %+v", d)
	}

	// 6. Secret redaction blocks AWS access key and scrubs output
	d = b.EvaluateCommand("echo AKIAIOSFODNN7EXAMPLE1", false, false)
	if d.Allowed || d.Category != "secrets" || strings.Contains(d.RedactedCommand, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("expected secret block and redaction, got %+v", d)
	}

	// 7. Killswitch KILL blocks everything
	b.Killswitch = ModeKill
	d = b.EvaluateCommand("ls -la", true, true)
	if d.Allowed || d.Action != "deny" {
		t.Fatalf("expected KILL mode to deny ls, got %+v", d)
	}
}

func TestTightenOnlyOrdering(t *testing.T) {
	if !CanTighten(ModeOpen, ModeLockdown) {
		t.Fatal("OPEN -> LOCKDOWN must be valid tightening")
	}
	if CanTighten(ModeKill, ModeOpen) {
		t.Fatal("KILL -> OPEN must NOT be treated as tightening")
	}
	if CanTighten(ModeLockdown, ModeLockdown) {
		t.Fatal("same-mode transition is not strictly tightening")
	}
}

func TestShellChainedAndFullPathBypassDetection(t *testing.T) {
	b := DefaultEnterpriseBundle("tenant-acme")

	bypassAttempts := []struct {
		cmd      string
		category string
	}{
		{"echo ok&&ssh root@prod.internal", "ssh"},
		{"echo ok;ssh root@prod.internal", "ssh"},
		{"cat key|ssh root@prod.internal", "ssh"},
		{"echo $(ssh root@prod.internal id)", "ssh"},
		{"echo `ssh root@prod.internal id`", "ssh"},
		{"/usr/bin/ssh root@prod.internal", "ssh"},
		{`C:\Windows\System32\OpenSSH\ssh.exe root@prod.internal`, "ssh"},
		{"sudo -u deploy /usr/local/bin/terraform apply plan.out", "terraform"},
		{"FOO=1 env /usr/bin/kubectl apply -f deploy.yaml", "deploy"},
		{`bash -c "ssh ops@prod.internal"`, "ssh"},
		{"ssh\tops@prod.internal", "ssh"},
	}

	for _, tc := range bypassAttempts {
		d := b.EvaluateCommand(tc.cmd, false, true)
		if d.Allowed || d.Action != "require_jit_go" || d.Category != tc.category {
			t.Fatalf("bypass command %q should trigger require_jit_go (%s), got %+v", tc.cmd, tc.category, d)
		}
	}

	// Harmless command mentioning "ssh" as a string argument must NOT false-positive
	benign := b.EvaluateCommand(`echo "ssh docs ready"`, false, false)
	if !benign.Allowed || benign.Action != "allow" {
		t.Fatalf("expected benign echo command allowed, got %+v", benign)
	}
}

func TestLoadBundleBytesFlatAndSchemaFormats(t *testing.T) {
	// 1. Flat Bundle JSON format
	flatJSON := []byte(`{
		"apiVersion": "integrity.dev/v2",
		"tenant_id": "tenant-flat",
		"revision": "r1",
		"killswitch": "OPEN",
		"jit_rules": [
			{"id": "r-ssh", "category": "ssh", "action": "require_jit_go", "match_commands": ["ssh "], "require_evidence_gate": false}
		],
		"evidence_gate": {"enabled": false, "max_age_seconds": 600, "required_checks": ["unit-tests"]},
		"secret_rules": [
			{"id": "TEST_SECRET", "pattern": "SECRET_[0-9]{6}", "action": "block", "severity": "critical"}
		]
	}`)
	flatBundle, err := LoadBundleBytes(flatJSON)
	if err != nil {
		t.Fatalf("LoadBundleBytes(flat) failed: %v", err)
	}
	if flatBundle.TenantID != "tenant-flat" || flatBundle.Killswitch != ModeOpen || len(flatBundle.JITRules) != 1 {
		t.Fatalf("unexpected flat bundle: %+v", flatBundle)
	}
	if dec := flatBundle.EvaluateCommand("echo SECRET_123456", false, false); dec.Allowed || dec.Category != "secrets" {
		t.Fatalf("expected flat bundle secret rule to block, got %+v", dec)
	}

	// 2. Top-level ExecutionFirewallPolicy JSON matching policy/integrity.schema.json
	schemaJSON := []byte(`{
		"apiVersion": "integrity.dev/v2",
		"kind": "ExecutionFirewallPolicy",
		"metadata": {
			"name": "acme-prod",
			"tenant_id": "tenant-schema-top",
			"revision": "2026.11.29-r2"
		},
		"killswitch": {
			"default_mode": "READ_ONLY",
			"offline_fallback_mode": "LOCKDOWN",
			"lease_ttl_seconds": 180
		},
		"jit_go_tokens": {
			"enforce_single_use_nonce": true,
			"max_ttl_seconds": 900,
			"rules": [
				{
					"id": "jit-tf",
					"category": "terraform",
					"action": "require_jit_go",
					"match_commands": ["terraform apply"],
					"deny_arg_patterns": ["-auto-approve"],
					"ttl_seconds": 600,
					"require_evidence_gate": true
				}
			]
		},
		"evidence_gate": {
			"enabled": true,
			"max_age_seconds": 1200,
			"fail_closed_on_dirty_tree": true,
			"tiers": [
				{
					"name": "prod",
					"applies_to_categories": ["terraform"],
					"required_checks": ["unit-tests", "secret-scan"],
					"max_age_seconds": 1200
				}
			]
		},
		"secret_redaction": {
			"mode": "block_on_match",
			"rules": [
				{"id": "AWS_ACCESS_KEY_ID", "pattern": "(?:AKIA|ASIA)[0-9A-Z]{16}", "action": "block", "severity": "critical"}
			]
		}
	}`)
	topBundle, err := LoadBundleBytes(schemaJSON)
	if err != nil {
		t.Fatalf("LoadBundleBytes(top-level schema) failed: %v", err)
	}
	if topBundle.TenantID != "tenant-schema-top" || topBundle.Killswitch != ModeReadOnly || topBundle.OfflineFallbackMode != ModeLockdown || topBundle.LeaseTTLSeconds != 180 {
		t.Fatalf("unexpected top-level schema bundle: %+v", topBundle)
	}
	if !topBundle.EvidenceGate.FailClosedOnDirtyTree || len(topBundle.EvidenceGate.RequiredChecks) != 2 {
		t.Fatalf("unexpected evidence_gate from schema tiers: %+v", topBundle.EvidenceGate)
	}
	if dec := topBundle.EvaluateCommand("terraform apply plan.out", true, true); dec.Allowed || dec.Mode != ModeReadOnly {
		t.Fatalf("expected READ_ONLY schema bundle to block terraform apply, got %+v", dec)
	}

	// 3. Nested spec.* ExecutionFirewallPolicy JSON format
	specJSON := []byte(`{
		"apiVersion": "integrity.dev/v2",
		"kind": "ExecutionFirewallPolicy",
		"metadata": {
			"name": "acme-spec",
			"tenant_id": "tenant-schema-spec",
			"revision": "r3"
		},
		"spec": {
			"killswitch": {
				"default_mode": "OPEN",
				"offline_fallback_mode": "READ_ONLY",
				"lease_ttl_seconds": 240
			},
			"jit_sudo_gate": {
				"rules": [
					{
						"id": "jit-deploy",
						"category": "deploy",
						"action": "require_jit_go",
						"match_commands": ["kubectl apply"],
						"ttl_seconds": 300,
						"require_evidence_gate": true
					}
				]
			},
			"evidence_gate": {
				"enabled": true,
				"max_age_seconds": 900,
				"fail_closed_on_dirty_tree": true,
				"required_checks": ["unit-tests"]
			},
			"secret_redaction": {
				"mode": "block_on_match",
				"rules": [
					{"id": "SPEC_TOKEN", "pattern": "tok_live_[a-z0-9]{12}", "action": "block", "severity": "critical"}
				]
			}
		}
	}`)
	specBundle, err := LoadBundleBytes(specJSON)
	if err != nil {
		t.Fatalf("LoadBundleBytes(spec schema) failed: %v", err)
	}
	if specBundle.TenantID != "tenant-schema-spec" || specBundle.Killswitch != ModeOpen || len(specBundle.JITRules) != 1 || specBundle.JITRules[0].ID != "jit-deploy" {
		t.Fatalf("unexpected spec schema bundle: %+v", specBundle)
	}
	if dec := specBundle.EvaluateCommand("echo tok_live_abcdefgh1234", false, false); dec.Allowed || dec.Category != "secrets" {
		t.Fatalf("expected spec secret rule to block, got %+v", dec)
	}
	if dec := specBundle.EvaluateCommand("kubectl apply -f app.yaml", false, true); dec.Allowed || dec.Action != "require_jit_go" {
		t.Fatalf("expected spec jit_sudo_gate rule to require_jit_go, got %+v", dec)
	}

	// 4. Invalid killswitch mode fails closed
	if _, err := LoadBundleBytes([]byte(`{"kind":"ExecutionFirewallPolicy","spec":{"killswitch":{"default_mode":"BOGUS"}}}`)); err == nil {
		t.Fatal("expected error for invalid killswitch.default_mode")
	}
}

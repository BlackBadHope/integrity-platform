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

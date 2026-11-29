package hooks

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallHooksAllIdempotentAndPreservesExisting(t *testing.T) {
	home := t.TempDir()
	binPath := filepath.Join(home, "bin", "integrity")

	// Pre-populate Claude settings with UTF-8 BOM, unrelated top-level keys, and unrelated PreToolUse + PostToolUse hooks
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingClaude := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{
  "model": "claude-opus-4",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/other-linter"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type": "command", "command": "/usr/local/bin/audit-post"}
        ]
      }
    ]
  }
}`)...)
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), existingClaude, 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-populate Cursor hooks.json with an unrelated beforeShellExecution hook
	cursorDir := filepath.Join(home, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingCursor := []byte(`{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {"command": "/usr/local/bin/custom-cursor-guard"}
    ]
  }
}`)
	if err := os.WriteFile(filepath.Join(cursorDir, "hooks.json"), existingCursor, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. First install with --all
	res1, err := Install(Options{
		HomeDir:    home,
		BinaryPath: binPath,
		All:        true,
	})
	if err != nil {
		t.Fatalf("Install(--all) failed: %v", err)
	}
	if len(res1) != 5 {
		t.Fatalf("expected 5 vendor results, got %d: %+v", len(res1), res1)
	}

	for _, r := range res1 {
		if r.Status != "installed" {
			t.Fatalf("expected vendor %s status=installed, got %s", r.Vendor, r.Status)
		}
		raw, err := os.ReadFile(r.ConfigPath)
		if err != nil {
			t.Fatalf("read %s failed: %v", r.ConfigPath, err)
		}
		if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
			t.Fatalf("file %s must NOT contain UTF-8 BOM", r.ConfigPath)
		}
		if !json.Valid(raw) {
			t.Fatalf("file %s is not valid JSON: %s", r.ConfigPath, string(raw))
		}
		expectedCmd := BuildHookCommand(binPath, r.Vendor)
		if !strings.Contains(string(raw), "hook --format "+r.Vendor) || r.Command != expectedCmd {
			t.Fatalf("vendor %s missing expected hook command %q in %s", r.Vendor, expectedCmd, string(raw))
		}
	}

	// Verify Claude preserved unrelated model, PostToolUse, and Edit PreToolUse hook
	var claudeDoc map[string]any
	claudeRaw, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	if err := json.Unmarshal(claudeRaw, &claudeDoc); err != nil {
		t.Fatal(err)
	}
	if claudeDoc["model"] != "claude-opus-4" {
		t.Fatalf("expected claude model preserved, got %v", claudeDoc["model"])
	}
	claudeHooks := claudeDoc["hooks"].(map[string]any)
	preList := claudeHooks["PreToolUse"].([]any)
	if len(preList) != 2 {
		t.Fatalf("expected 2 PreToolUse entries (existing + integrity), got %d", len(preList))
	}
	if _, hasPost := claudeHooks["PostToolUse"]; !hasPost {
		t.Fatal("expected PostToolUse hook preserved")
	}

	// Verify Cursor preserved unrelated beforeShellExecution hook
	var cursorDoc map[string]any
	cursorRaw, _ := os.ReadFile(filepath.Join(cursorDir, "hooks.json"))
	if err := json.Unmarshal(cursorRaw, &cursorDoc); err != nil {
		t.Fatal(err)
	}
	cursorHooks := cursorDoc["hooks"].(map[string]any)
	shellList := cursorHooks["beforeShellExecution"].([]any)
	if len(shellList) != 2 {
		t.Fatalf("expected 2 Cursor beforeShellExecution entries (existing + integrity), got %d", len(shellList))
	}

	// Verify Gemini uses BeforeTool in ~/.gemini/settings.json and Antigravity uses ~/.gemini/config/hooks.json
	var geminiDoc map[string]any
	geminiRaw, err := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if err != nil {
		t.Fatalf("read gemini settings failed: %v", err)
	}
	if err := json.Unmarshal(geminiRaw, &geminiDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := geminiDoc["hooks"].(map[string]any)["BeforeTool"]; !ok {
		t.Fatalf("expected Gemini hook under BeforeTool, got %v", geminiDoc["hooks"])
	}

	var agyDoc map[string]any
	agyRaw, err := os.ReadFile(filepath.Join(home, ".gemini", "config", "hooks.json"))
	if err != nil {
		t.Fatalf("read antigravity hooks failed at .gemini/config/hooks.json: %v", err)
	}
	if err := json.Unmarshal(agyRaw, &agyDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := agyDoc["hooks"].(map[string]any)["PreToolUse"]; !ok {
		t.Fatalf("expected Antigravity hook under PreToolUse, got %v", agyDoc["hooks"])
	}

	// 2. Second install with same binary MUST be idempotent (unchanged, zero duplicates)
	res2, err := Install(Options{
		HomeDir:    home,
		BinaryPath: binPath,
		All:        true,
	})
	if err != nil {
		t.Fatalf("second Install(--all) failed: %v", err)
	}
	for _, r := range res2 {
		if r.Status != "unchanged" {
			t.Fatalf("expected vendor %s status=unchanged on 2nd run, got %s", r.Vendor, r.Status)
		}
	}
	claudeRaw2, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	var claudeDoc2 map[string]any
	_ = json.Unmarshal(claudeRaw2, &claudeDoc2)
	if got := len(claudeDoc2["hooks"].(map[string]any)["PreToolUse"].([]any)); got != 2 {
		t.Fatalf("expected 2 PreToolUse entries after idempotent re-run, got %d", got)
	}

	// 3. Third install with moved binary containing a space updates in-place with zero duplicates
	newBin := filepath.Join(home, "Program Files", "Integrity", "integrity.exe")
	res3, err := Install(Options{
		HomeDir:    home,
		BinaryPath: newBin,
		All:        true,
	})
	if err != nil {
		t.Fatalf("third Install(--all) failed: %v", err)
	}
	for _, r := range res3 {
		if r.Status != "updated" {
			t.Fatalf("expected vendor %s status=updated, got %s", r.Vendor, r.Status)
		}
		if !strings.HasPrefix(r.Command, `"`) || !strings.Contains(r.Command, newBin) {
			t.Fatalf("expected quoted command for path with spaces, got %q", r.Command)
		}
	}
	cursorRaw3, _ := os.ReadFile(filepath.Join(cursorDir, "hooks.json"))
	var cursorDoc3 map[string]any
	_ = json.Unmarshal(cursorRaw3, &cursorDoc3)
	if got := len(cursorDoc3["hooks"].(map[string]any)["beforeShellExecution"].([]any)); got != 2 {
		t.Fatalf("expected 2 Cursor entries after update (no duplicates), got %d", got)
	}
}

func TestInstallHooksRequiresVendorFlag(t *testing.T) {
	if _, err := Install(Options{HomeDir: t.TempDir(), BinaryPath: "/bin/integrity"}); err == nil {
		t.Fatal("expected error when no vendor flag is provided")
	}
}

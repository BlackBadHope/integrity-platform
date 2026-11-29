package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Options configures which IDE/agent vendor hook configurations to install.
type Options struct {
	HomeDir     string
	BinaryPath  string
	Claude      bool
	Cursor      bool
	Codex       bool
	Gemini      bool
	Antigravity bool
	All         bool
}

// InstallResult describes the idempotent installation outcome for one vendor config file.
type InstallResult struct {
	Vendor     string `json:"vendor"`
	ConfigPath string `json:"config_path"`
	Command    string `json:"command"`
	Status     string `json:"status"` // installed | updated | unchanged
}

type vendorSpec struct {
	name     string
	relPath  []string
	schema   string // "claude_style" | "cursor_style"
	eventKey string
	matcher  string
	version  int
}

var supportedVendors = []vendorSpec{
	{
		name:     "claude",
		relPath:  []string{".claude", "settings.json"},
		schema:   "claude_style",
		eventKey: "PreToolUse",
		matcher:  "Bash",
	},
	{
		name:     "cursor",
		relPath:  []string{".cursor", "hooks.json"},
		schema:   "cursor_style",
		eventKey: "beforeShellExecution",
		version:  1,
	},
	{
		name:     "codex",
		relPath:  []string{".codex", "hooks.json"},
		schema:   "claude_style",
		eventKey: "PreToolUse",
		matcher:  "Bash|shell",
		version:  1,
	},
	{
		name:     "gemini",
		relPath:  []string{".gemini", "settings.json"},
		schema:   "claude_style",
		eventKey: "BeforeTool",
		matcher:  "run_shell_command|shell",
	},
	{
		name:     "antigravity",
		relPath:  []string{".gemini", "config", "hooks.json"},
		schema:   "claude_style",
		eventKey: "PreToolUse",
		matcher:  "run_command|Bash|shell",
		version:  1,
	},
}

// BuildHookCommand constructs the exact hook command invoking the integrity binary.
func BuildHookCommand(binaryPath, vendor string) string {
	clean := strings.TrimSpace(binaryPath)
	if strings.ContainsAny(clean, " \t") {
		return `"` + clean + `" hook --format ` + vendor
	}
	return clean + " hook --format " + vendor
}

// Install writes clean UTF-8 (no BOM) hook JSON configs for selected vendors while
// idempotently preserving all unrelated settings and hooks in each target file.
func Install(opts Options) ([]InstallResult, error) {
	selected := make([]vendorSpec, 0, len(supportedVendors))
	for _, spec := range supportedVendors {
		enabled := opts.All
		switch spec.name {
		case "claude":
			enabled = enabled || opts.Claude
		case "cursor":
			enabled = enabled || opts.Cursor
		case "codex":
			enabled = enabled || opts.Codex
		case "gemini":
			enabled = enabled || opts.Gemini
		case "antigravity":
			enabled = enabled || opts.Antigravity
		}
		if enabled {
			selected = append(selected, spec)
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("at least one vendor flag (--claude, --cursor, --codex, --gemini, --antigravity, or --all) is required")
	}

	homeDir := strings.TrimSpace(opts.HomeDir)
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve user home directory: %w", err)
		}
	}

	binPath := strings.TrimSpace(opts.BinaryPath)
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve current executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			exe = resolved
		}
		binPath = exe
	}

	results := make([]InstallResult, 0, len(selected))
	for _, spec := range selected {
		res, err := installVendor(homeDir, binPath, spec)
		if err != nil {
			return nil, fmt.Errorf("install %s hook: %w", spec.name, err)
		}
		results = append(results, res)
	}
	return results, nil
}

func installVendor(homeDir, binPath string, spec vendorSpec) (InstallResult, error) {
	parts := append([]string{homeDir}, spec.relPath...)
	cfgPath := filepath.Join(parts...)
	command := BuildHookCommand(binPath, spec.name)
	marker := "hook --format " + spec.name

	root := make(map[string]any)
	hadBOM := false

	raw, err := os.ReadFile(cfgPath)
	if err != nil && !os.IsNotExist(err) {
		return InstallResult{}, fmt.Errorf("read %s: %w", cfgPath, err)
	}
	if err == nil {
		if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
			hadBOM = true
			raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 {
			if err := json.Unmarshal(trimmed, &root); err != nil {
				return InstallResult{}, fmt.Errorf("parse existing JSON %s: %w", cfgPath, err)
			}
		}
	}

	if spec.version > 0 {
		if _, exists := root["version"]; !exists {
			root["version"] = spec.version
		}
	}

	hooksObj, ok := root["hooks"].(map[string]any)
	if !ok || hooksObj == nil {
		hooksObj = make(map[string]any)
	}

	var existingList []any
	if rawList, exists := hooksObj[spec.eventKey]; exists {
		if list, ok := rawList.([]any); ok {
			existingList = list
		}
	}

	var status string
	switch spec.schema {
	case "cursor_style":
		existingList, status = upsertCursorHook(existingList, command, marker)
	default:
		existingList, status = upsertClaudeStyleHook(existingList, spec.matcher, command, marker)
	}

	hooksObj[spec.eventKey] = existingList
	root["hooks"] = hooksObj

	if status == "unchanged" && !hadBOM && err == nil {
		return InstallResult{
			Vendor:     spec.name,
			ConfigPath: cfgPath,
			Command:    command,
			Status:     status,
		}, nil
	}

	encoded, encErr := marshalCleanUTF8(root)
	if encErr != nil {
		return InstallResult{}, fmt.Errorf("encode %s: %w", cfgPath, encErr)
	}
	if mkErr := os.MkdirAll(filepath.Dir(cfgPath), 0o755); mkErr != nil {
		return InstallResult{}, fmt.Errorf("create dir for %s: %w", cfgPath, mkErr)
	}
	if wErr := os.WriteFile(cfgPath, encoded, 0o644); wErr != nil {
		return InstallResult{}, fmt.Errorf("write %s: %w", cfgPath, wErr)
	}

	return InstallResult{
		Vendor:     spec.name,
		ConfigPath: cfgPath,
		Command:    command,
		Status:     status,
	}, nil
}

func upsertCursorHook(list []any, command, marker string) ([]any, string) {
	for i, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := entry["command"].(string)
		if strings.Contains(cmd, marker) {
			if cmd == command {
				return list, "unchanged"
			}
			entry["command"] = command
			list[i] = entry
			return list, "updated"
		}
	}
	list = append(list, map[string]any{
		"command": command,
	})
	return list, "installed"
}

func upsertClaudeStyleHook(list []any, matcher, command, marker string) ([]any, string) {
	for i, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		// Handle nested hooks array: { "matcher": "...", "hooks": [ { "type": "command", "command": "..." } ] }
		if innerRaw, hasInner := entry["hooks"].([]any); hasInner {
			for j, hItem := range innerRaw {
				hObj, ok := hItem.(map[string]any)
				if !ok {
					continue
				}
				cmd, _ := hObj["command"].(string)
				if strings.Contains(cmd, marker) {
					if cmd == command {
						return list, "unchanged"
					}
					hObj["type"] = "command"
					hObj["command"] = command
					innerRaw[j] = hObj
					entry["hooks"] = innerRaw
					list[i] = entry
					return list, "updated"
				}
			}
		}
		// Also handle flat command entry if an older version wrote one
		if cmd, ok := entry["command"].(string); ok && strings.Contains(cmd, marker) {
			if cmd == command {
				return list, "unchanged"
			}
			entry["command"] = command
			list[i] = entry
			return list, "updated"
		}
	}

	list = append(list, map[string]any{
		"matcher": matcher,
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": command,
			},
		},
	})
	return list, "installed"
}

func marshalCleanUTF8(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

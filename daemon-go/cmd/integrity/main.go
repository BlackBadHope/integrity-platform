package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/evidence"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/gotoken"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/hooks"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/ipc"
)

const version = "2.0.0-alpha.2"

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(argv []string, stdout, stderr io.Writer) int {
	if len(argv) < 1 {
		printUsageTo(stderr)
		return 2
	}

	subcmd := argv[0]
	args := argv[1:]

	switch subcmd {
	case "hook":
		return runHook(args)
	case "status":
		return runStatus(args)
	case "panic":
		return runPanic(args)
	case "evidence":
		return runEvidence(args)
	case "install-hooks":
		return runInstallHooks(args)
	case "go-mint":
		return runGoMint(args)
	case "help", "--help", "-h":
		printUsageTo(stdout)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "integrity %s (thin IPC shim)\n", version)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", subcmd)
		printUsageTo(stderr)
		return 2
	}
}

func printUsage() {
	printUsageTo(os.Stderr)
}

func printUsageTo(w io.Writer) {
	fmt.Fprintln(w, `Integrity Platform 2.0 — Thin Local Execution Firewall CLI (<2ms IPC shim)

Usage:
  integrity hook --format claude|cursor|codex|gemini|antigravity [--ipc <addr>] [--command <cmd>]
  integrity status [--ipc <addr>]
  integrity panic [--reason <reason>] [--mode READ_ONLY|LOCKDOWN|KILL] [--ipc <addr>]
  integrity evidence [--check <name>] [--ipc <addr>] -- <command...>
  integrity install-hooks [--claude] [--cursor] [--codex] [--gemini] [--antigravity] [--all] [--home <dir>]
  integrity go-mint --control-plane <url> --tenant <id> --token <bearer> --category <cat> [--command <cmd>] [--ttl 300]
  integrity version | help`)
}

type hookInput struct {
	Command   string `json:"command"`
	ToolInput struct {
		Command string `json:"command"`
		Cmd     string `json:"cmd"`
	} `json:"tool_input"`
	Cwd     string `json:"cwd"`
	GoToken string `json:"go_token"`
}

func runHook(args []string) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	format := fs.String("format", "claude", "IDE/agent hook protocol: claude|cursor|codex|gemini|antigravity")
	endpoint := fs.String("ipc", ipc.DefaultEndpoint(), "integrityd local IPC endpoint")
	cmdFlag := fs.String("command", "", "explicit command override (reads stdin JSON if empty)")
	goToken := fs.String("go-token", os.Getenv("INTEGRITY_GO_TOKEN"), "optional single-use JIT GO-Token")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	validFormats := map[string]bool{
		"claude":      true,
		"cursor":      true,
		"codex":       true,
		"gemini":      true,
		"antigravity": true,
	}
	fmtName := strings.ToLower(strings.TrimSpace(*format))
	if !validFormats[fmtName] {
		fmt.Fprintf(os.Stderr, "unsupported --format %q (expected claude|cursor|codex|gemini|antigravity)\n", fmtName)
		return 2
	}

	command := *cmdFlag
	cwd, _ := os.Getwd()
	token := *goToken

	if command == "" {
		raw, _ := io.ReadAll(io.LimitReader(os.Stdin, 512*1024))
		if len(raw) > 0 {
			var parsed hookInput
			if err := json.Unmarshal(raw, &parsed); err == nil {
				switch {
				case parsed.Command != "":
					command = parsed.Command
				case parsed.ToolInput.Command != "":
					command = parsed.ToolInput.Command
				case parsed.ToolInput.Cmd != "":
					command = parsed.ToolInput.Cmd
				}
				if parsed.Cwd != "" {
					cwd = parsed.Cwd
				}
				if token == "" && parsed.GoToken != "" {
					token = parsed.GoToken
				}
			} else {
				command = strings.TrimSpace(string(raw))
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	resp, err := ipc.Call(ctx, *endpoint, ipc.Request{
		Op:      "hook",
		Format:  fmtName,
		Command: command,
		Cwd:     cwd,
		GoToken: token,
		Actor:   fmtName + "-hook",
	})
	if err != nil {
		// Fail-closed: if privileged daemon integrityd is down, block privileged execution
		resp = ipc.Response{
			OK:      false,
			Allowed: false,
			Action:  "deny",
			Mode:    "OFFLINE_FAIL_CLOSED",
			Reason:  fmt.Sprintf("integrityd unreachable (fail-closed): %v", err),
		}
	}

	emitHookResponse(fmtName, resp)
	if resp.Allowed {
		return 0
	}
	return 2
}

func emitHookResponse(format string, resp ipc.Response) {
	decision := "deny"
	if resp.Allowed {
		decision = "allow"
	}

	var payload map[string]any
	switch format {
	case "claude":
		payload = map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       decision,
				"permissionDecisionReason": resp.Reason,
			},
			"integrity": resp,
		}
	case "cursor":
		payload = map[string]any{
			"permission":     decision,
			"user_message":   resp.Reason,
			"agent_message":  resp.Reason,
			"integrity_mode": resp.Mode,
			"latency_us":     resp.LatencyMicros,
		}
	case "codex", "gemini", "antigravity":
		payload = map[string]any{
			"decision":       decision,
			"action":         resp.Action,
			"reason":         resp.Reason,
			"mode":           resp.Mode,
			"rule_id":        resp.RuleID,
			"category":       resp.Category,
			"latency_micros": resp.LatencyMicros,
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	endpoint := fs.String("ipc", ipc.DefaultEndpoint(), "integrityd local IPC endpoint")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := ipc.Call(ctx, *endpoint, ipc.Request{Op: "status"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "integrityd offline: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)
	return 0
}

func runPanic(args []string) int {
	fs := flag.NewFlagSet("panic", flag.ContinueOnError)
	endpoint := fs.String("ipc", ipc.DefaultEndpoint(), "integrityd local IPC endpoint")
	reason := fs.String("reason", "operator_panic_button", "incident reason")
	mode := fs.String("mode", "LOCKDOWN", "target killswitch tightening mode: READ_ONLY|LOCKDOWN|KILL")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	targetMode := strings.ToUpper(strings.TrimSpace(*mode))
	switch targetMode {
	case "READ_ONLY", "LOCKDOWN", "KILL":
	default:
		fmt.Fprintf(os.Stderr, "invalid --mode %q (expected READ_ONLY, LOCKDOWN, or KILL)\n", *mode)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := ipc.Call(ctx, *endpoint, ipc.Request{
		Op:     "panic",
		Mode:   targetMode,
		Reason: *reason,
		Actor:  "cli-panic",
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "panic IPC failed: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)
	if !resp.OK {
		return 1
	}
	return 0
}

func runEvidence(args []string) int {
	var flagArgs []string
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: integrity evidence [--check unit-tests] -- <command...>")
		return 2
	}

	fs := flag.NewFlagSet("evidence", flag.ContinueOnError)
	endpoint := fs.String("ipc", ipc.DefaultEndpoint(), "integrityd local IPC endpoint")
	checkName := fs.String("check", "unit-tests", "evidence check identifier")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}

	cwd, _ := os.Getwd()
	digest, err := evidence.ComputeWorkspaceDigest(cwd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "compute workspace digest failed: %v\n", err)
		return 1
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	exitCode := 0
	if runErr := cmd.Run(); runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			fmt.Fprintf(os.Stderr, "evidence command execution failed: %v\n", runErr)
			exitCode = 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, ipcErr := ipc.Call(ctx, *endpoint, ipc.Request{
		Op:              "evidence",
		CheckName:       *checkName,
		Command:         strings.Join(cmdArgs, " "),
		Cwd:             cwd,
		WorkspaceDigest: digest,
		ExitCode:        exitCode,
		Actor:           "cli-evidence",
	})
	if ipcErr != nil {
		fmt.Fprintf(os.Stderr, "warning: could not report evidence to integrityd: %v\n", ipcErr)
	} else {
		fmt.Fprintf(os.Stderr, "[integrity] recorded evidence check=%s exit=%d digest=%s mode=%s\n",
			*checkName, exitCode, digest[:12], resp.Mode)
	}
	return exitCode
}

func runInstallHooks(args []string) int {
	fs := flag.NewFlagSet("install-hooks", flag.ContinueOnError)
	claudeFlag := fs.Bool("claude", false, "install Claude Code PreToolUse hook (~/.claude/settings.json)")
	cursorFlag := fs.Bool("cursor", false, "install Cursor beforeShellExecution hook (~/.cursor/hooks.json)")
	codexFlag := fs.Bool("codex", false, "install Codex PreToolUse hook (~/.codex/hooks.json)")
	geminiFlag := fs.Bool("gemini", false, "install Gemini CLI PreToolUse hook (~/.gemini/settings.json)")
	antigravityFlag := fs.Bool("antigravity", false, "install Antigravity PreToolUse hook (~/.antigravity/hooks.json)")
	allFlag := fs.Bool("all", false, "install hooks for all supported IDE/agent vendors")
	homeDir := fs.String("home", "", "override home directory (useful for hermetic testing)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	results, err := hooks.Install(hooks.Options{
		HomeDir:     *homeDir,
		Claude:      *claudeFlag,
		Cursor:      *cursorFlag,
		Codex:       *codexFlag,
		Gemini:      *geminiFlag,
		Antigravity: *antigravityFlag,
		All:         *allFlag,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "install-hooks failed: %v\n", err)
		return 2
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"ok":      true,
		"results": results,
	})
	return 0
}

type goMintConfig struct {
	ControlPlane string
	TenantID     string
	BearerToken  string
	Category     string
	Command      string
	TTLSeconds   int
}

func runGoMint(args []string) int {
	defaultToken := strings.TrimSpace(os.Getenv("INTEGRITY_OPERATOR_TOKEN"))
	if defaultToken == "" {
		defaultToken = strings.TrimSpace(os.Getenv("INTEGRITY_DAEMON_TOKEN"))
	}
	defaultTenant := strings.TrimSpace(os.Getenv("INTEGRITY_TENANT_ID"))
	if defaultTenant == "" {
		defaultTenant = "tenant-acme-prod"
	}

	fs := flag.NewFlagSet("go-mint", flag.ContinueOnError)
	controlPlane := fs.String("control-plane", os.Getenv("INTEGRITY_CONTROL_PLANE_URL"), "control-plane base URL")
	tenantID := fs.String("tenant", defaultTenant, "tenant identifier (X-Integrity-Tenant)")
	token := fs.String("token", defaultToken, "operator or tenant_owner bearer token")
	category := fs.String("category", "", "privileged action category (ssh|deploy|terraform|db_write|release|secrets)")
	command := fs.String("command", "", "optional exact command to bind via command_sha256")
	ttl := fs.Int("ttl", 300, "GO-Token TTL in seconds (default 300)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rawResp, err := mintGoToken(ctx, &http.Client{Timeout: 8 * time.Second}, goMintConfig{
		ControlPlane: *controlPlane,
		TenantID:     *tenantID,
		BearerToken:  *token,
		Category:     *category,
		Command:      *command,
		TTLSeconds:   *ttl,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "go-mint failed: %v\n", err)
		return 1
	}

	var pretty bytes.Buffer
	if err := json.Indent(&pretty, rawResp, "", "  "); err != nil {
		fmt.Fprintf(os.Stderr, "go-mint invalid JSON response: %v\n", err)
		return 1
	}
	pretty.WriteByte('\n')
	_, _ = os.Stdout.Write(pretty.Bytes())
	return 0
}

func mintGoToken(ctx context.Context, client *http.Client, cfg goMintConfig) ([]byte, error) {
	cp := strings.TrimRight(strings.TrimSpace(cfg.ControlPlane), "/")
	if cp == "" {
		return nil, fmt.Errorf("--control-plane (or INTEGRITY_CONTROL_PLANE_URL) is required")
	}
	tok := strings.TrimSpace(cfg.BearerToken)
	if tok == "" {
		return nil, fmt.Errorf("--token (or INTEGRITY_OPERATOR_TOKEN) is required")
	}
	cat := strings.TrimSpace(cfg.Category)
	if cat == "" {
		return nil, fmt.Errorf("--category is required")
	}
	if cfg.TTLSeconds < 30 || cfg.TTLSeconds > 3600 {
		return nil, fmt.Errorf("--ttl must be between 30 and 3600 seconds (got %d)", cfg.TTLSeconds)
	}
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}

	payload := map[string]any{
		"category":    cat,
		"ttl_seconds": cfg.TTLSeconds,
	}
	if strings.TrimSpace(cfg.Command) != "" {
		payload["command_sha256"] = gotoken.CommandSHA256(cfg.Command)
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cp+"/api/v2/go/issue", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	if tenant := strings.TrimSpace(cfg.TenantID); tenant != "" {
		req.Header.Set("X-Integrity-Tenant", tenant)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /api/v2/go/issue failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("control plane returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if !json.Valid(raw) {
		return nil, fmt.Errorf("control plane returned non-JSON response")
	}
	return raw, nil
}

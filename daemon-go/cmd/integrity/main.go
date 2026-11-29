package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/evidence"
	"github.com/BlackBadHope/integrity-platform/daemon-go/internal/ipc"
)

const version = "2.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	var exitCode int
	switch subcmd {
	case "hook":
		exitCode = runHook(args)
	case "status":
		exitCode = runStatus(args)
	case "panic":
		exitCode = runPanic(args)
	case "evidence":
		exitCode = runEvidence(args)
	case "version", "--version", "-v":
		fmt.Printf("integrity %s (thin IPC shim)\n", version)
		exitCode = 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", subcmd)
		printUsage()
		exitCode = 2
	}
	os.Exit(exitCode)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Integrity Platform 2.0 — Thin Local Execution Firewall CLI (<2ms IPC shim)

Usage:
  integrity hook --format claude|cursor|codex|gemini|antigravity [--ipc <addr>] [--command <cmd>]
  integrity status [--ipc <addr>]
  integrity panic [--reason <reason>] [--mode READ_ONLY|LOCKDOWN|KILL] [--ipc <addr>]
  integrity evidence [--check <name>] [--ipc <addr>] -- <command...>`)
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

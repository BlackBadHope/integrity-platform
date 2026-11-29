package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Receipt captures a bounded verification command result tied to a git-index digest.
type Receipt struct {
	WorkspaceDigest string    `json:"workspace_digest"`
	CheckName       string    `json:"check_name"`
	Command         string    `json:"command"`
	ExitCode        int       `json:"exit_code"`
	Passed          bool      `json:"passed"`
	RecordedAt      time.Time `json:"recorded_at"`
}

// Cache maintains an in-memory thread-safe fast git-index evidence digest cache.
type Cache struct {
	mu       sync.RWMutex
	receipts map[string]map[string]Receipt // workspaceDigest -> checkName -> Receipt
}

// NewCache initializes an empty evidence digest cache.
func NewCache() *Cache {
	return &Cache{
		receipts: make(map[string]map[string]Receipt),
	}
}

// Record stores an evidence receipt for the given workspace digest and check name.
func (c *Cache) Record(rec Receipt) {
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = time.Now().UTC()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	byCheck, ok := c.receipts[rec.WorkspaceDigest]
	if !ok {
		byCheck = make(map[string]Receipt)
		c.receipts[rec.WorkspaceDigest] = byCheck
	}
	byCheck[rec.CheckName] = rec
}

// HasFresh checks whether all required checks passed for the exact workspaceDigest within maxAge.
func (c *Cache) HasFresh(workspaceDigest string, requiredChecks []string, maxAge time.Duration, now time.Time) (bool, string) {
	if workspaceDigest == "" {
		return false, "empty workspace digest"
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	byCheck, ok := c.receipts[workspaceDigest]
	if !ok {
		return false, "no evidence recorded for current git-index digest"
	}
	for _, check := range requiredChecks {
		rec, exists := byCheck[check]
		if !exists {
			return false, fmt.Sprintf("missing required check '%s'", check)
		}
		if !rec.Passed || rec.ExitCode != 0 {
			return false, fmt.Sprintf("required check '%s' failed (exit=%d)", check, rec.ExitCode)
		}
		if now.Sub(rec.RecordedAt) > maxAge {
			return false, fmt.Sprintf("required check '%s' expired (age=%s > %s)", check, now.Sub(rec.RecordedAt).Round(time.Second), maxAge)
		}
	}
	return true, "fresh evidence verified"
}

// SaveToFile atomically persists the evidence cache receipts to a JSON file.
func (c *Cache) SaveToFile(path string) error {
	c.mu.RLock()
	raw, err := json.MarshalIndent(c.receipts, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return fmt.Errorf("marshal evidence cache: %w", err)
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create evidence cache dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".evidence-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp evidence file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp evidence file: %w", err)
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp evidence file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("rename evidence cache file: %w", err)
	}
	return nil
}

// LoadFromFile loads persisted evidence receipts from a JSON file into the cache.
func (c *Cache) LoadFromFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read evidence cache file: %w", err)
	}
	var loaded map[string]map[string]Receipt
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse evidence cache JSON: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.receipts == nil {
		c.receipts = make(map[string]map[string]Receipt)
	}
	for digest, checks := range loaded {
		if checks == nil {
			continue
		}
		dst, ok := c.receipts[digest]
		if !ok {
			dst = make(map[string]Receipt, len(checks))
			c.receipts[digest] = dst
		}
		for checkName, rec := range checks {
			dst[checkName] = rec
		}
	}
	return nil
}

// IsGitWorktreeDirty reports whether the git repository containing cwd has
// uncommitted staged, unstaged, or untracked changes. Non-git directories return (false, nil).
func IsGitWorktreeDirty(cwd string) (bool, error) {
	if strings.TrimSpace(cwd) == "" {
		return false, nil
	}
	if _, err := findGitDir(cwd); err != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "status", "--porcelain")
	cmd.Dir = cwd
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("git status --porcelain failed: %w", err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

// ComputeWorkspaceDigest hashes .git/HEAD (+ resolved ref) and .git/index in <1ms without spawning git.
func ComputeWorkspaceDigest(startDir string) (string, error) {
	gitDir, err := findGitDir(startDir)
	if err != nil {
		// Non-git directory fallback: deterministic digest of cleaned absolute path
		abs, _ := filepath.Abs(startDir)
		sum := sha256.Sum256([]byte("nogit:" + abs))
		return hex.EncodeToString(sum[:]), nil
	}

	h := sha256.New()
	headBytes, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err == nil {
		h.Write([]byte("HEAD:"))
		h.Write(headBytes)
		headStr := strings.TrimSpace(string(headBytes))
		if strings.HasPrefix(headStr, "ref: ") {
			refRel := strings.TrimSpace(strings.TrimPrefix(headStr, "ref: "))
			if refBytes, rErr := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(refRel))); rErr == nil {
				h.Write([]byte("REF:"))
				h.Write(refBytes)
			}
		}
	}

	if indexBytes, err := os.ReadFile(filepath.Join(gitDir, "index")); err == nil {
		h.Write([]byte("INDEX:"))
		h.Write(indexBytes)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func findGitDir(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, ".git")
		info, statErr := os.Stat(candidate)
		if statErr == nil && info.IsDir() {
			return candidate, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", os.ErrNotExist
		}
		dir = parent
	}
}

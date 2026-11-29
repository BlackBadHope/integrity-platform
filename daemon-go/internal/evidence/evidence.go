package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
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

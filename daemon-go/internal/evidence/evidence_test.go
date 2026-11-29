package evidence

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCacheFreshnessAndInvalidation(t *testing.T) {
	cache := NewCache()
	now := time.Now().UTC()
	digest := "abc123digest"

	if ok, _ := cache.HasFresh(digest, []string{"unit-tests"}, 30*time.Minute, now); ok {
		t.Fatal("expected missing evidence to return false")
	}

	cache.Record(Receipt{
		WorkspaceDigest: digest,
		CheckName:       "unit-tests",
		Command:         "go test ./...",
		ExitCode:        0,
		Passed:          true,
		RecordedAt:      now.Add(-5 * time.Minute),
	})

	if ok, reason := cache.HasFresh(digest, []string{"unit-tests"}, 30*time.Minute, now); !ok {
		t.Fatalf("expected fresh evidence, got reason=%s", reason)
	}

	// Expired check must fail closed
	if ok, _ := cache.HasFresh(digest, []string{"unit-tests"}, 2*time.Minute, now); ok {
		t.Fatal("expected expired evidence to fail")
	}

	// Different git-index digest must invalidate cached pass
	if ok, _ := cache.HasFresh("changed-digest", []string{"unit-tests"}, 30*time.Minute, now); ok {
		t.Fatal("expected digest mismatch to fail")
	}
}

func TestComputeWorkspaceDigestChangesWhenGitIndexMutates(t *testing.T) {
	tmp := t.TempDir()
	gitDir := filepath.Join(tmp, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "refs", "heads"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "refs", "heads", "main"), []byte("deadbeef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "index"), []byte("DIRC-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	d1, err := ComputeWorkspaceDigest(tmp)
	if err != nil || len(d1) != 64 {
		t.Fatalf("unexpected digest1=%s err=%v", d1, err)
	}

	if err := os.WriteFile(filepath.Join(gitDir, "index"), []byte("DIRC-v2-modified"), 0o644); err != nil {
		t.Fatal(err)
	}
	d2, err := ComputeWorkspaceDigest(tmp)
	if err != nil || d2 == d1 {
		t.Fatalf("expected digest to change on .git/index mutation: d1=%s d2=%s err=%v", d1, d2, err)
	}
}

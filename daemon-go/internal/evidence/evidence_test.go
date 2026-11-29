package evidence

import (
	"os"
	"os/exec"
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

func TestSaveAndLoadFromFile(t *testing.T) {
	cache := NewCache()
	now := time.Now().UTC().Truncate(time.Second)
	cache.Record(Receipt{
		WorkspaceDigest: "digest-persist-1",
		CheckName:       "unit-tests",
		Command:         "go test ./...",
		ExitCode:        0,
		Passed:          true,
		RecordedAt:      now,
	})

	storePath := filepath.Join(t.TempDir(), "nested", "evidence.json")
	if err := cache.SaveToFile(storePath); err != nil {
		t.Fatalf("SaveToFile failed: %v", err)
	}

	reloaded := NewCache()
	if err := reloaded.LoadFromFile(storePath); err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if ok, reason := reloaded.HasFresh("digest-persist-1", []string{"unit-tests"}, 10*time.Minute, now.Add(time.Minute)); !ok {
		t.Fatalf("expected reloaded receipt to be fresh, got reason=%s", reason)
	}
}

func TestIsGitWorktreeDirty(t *testing.T) {
	// Non-git directory is never treated as dirty
	nonGit := t.TempDir()
	dirty, err := IsGitWorktreeDirty(nonGit)
	if err != nil || dirty {
		t.Fatalf("expected non-git dir to return (false, nil), got (%v, %v)", dirty, err)
	}

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH; skipping git worktree test")
	}

	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init")
	runGit("config", "user.email", "test@integrity.local")
	runGit("config", "user.name", "Integrity Test")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "initial")

	dirty, err = IsGitWorktreeDirty(repo)
	if err != nil || dirty {
		t.Fatalf("expected clean committed repo to return (false, nil), got (%v, %v)", dirty, err)
	}

	// Untracked file makes worktree dirty
	if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirty, err = IsGitWorktreeDirty(repo)
	if err != nil || !dirty {
		t.Fatalf("expected dirty repo to return (true, nil), got (%v, %v)", dirty, err)
	}
}

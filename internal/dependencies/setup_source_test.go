package dependencies

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSetupRetriesOnlyInvalidPrivateCache(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"ready", nil, false},
		{"damaged archive", errDependencyCacheCorrupted, true},
		{"damaged extracted tree", fmt.Errorf("readback: %w", errDependencyTreeUnverified), true},
		{"untrusted offline input", errors.New("DEPENDENCY_HASH_MISMATCH"), false},
		{"network unavailable", errors.New("DEPENDENCY_NETWORK_UNAVAILABLE"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			path, err := prepareSetupDependency(context.Background(), "apple-driver", func(context.Context, string) (string, error) {
				return "original", tc.err
			}, func(_ context.Context, id string) (string, error) {
				calls++
				if id != "apple-driver" {
					t.Fatal("retry changed the selected component")
				}
				return "recovered", nil
			})
			if tc.retry && (calls != 1 || err != nil || path != "recovered") || !tc.retry && (calls != 0 || err != tc.err || path != "original") {
				t.Fatalf("path=%s, err=%v, retries=%d", path, err, calls)
			}
		})
	}
}

func TestSetupOfflineArchiveUsesExactFileInCompanionDirectory(t *testing.T) {
	root := t.TempDir()
	installer := filepath.Join(root, "setup.exe")
	asset := Asset{URL: "https://example.invalid/download/runtime.zip", MaxBytes: 3}
	dir := filepath.Join(root, "offline-components")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.zip")
	if err := os.WriteFile(path, []byte("valid size"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := SetupOfflineArchive(asset, installer); got != "" {
		t.Fatalf("oversized file accepted: %s", got)
	}
	if err := os.WriteFile(path, []byte("abc"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := SetupOfflineArchive(asset, installer); got != path {
		t.Fatalf("companion archive not found: %s", got)
	}
	asset.URL = "https://example.invalid/download/wrong.zip"
	if got := SetupOfflineArchive(asset, installer); got != "" {
		t.Fatalf("uncatalogued file accepted: %s", got)
	}
}

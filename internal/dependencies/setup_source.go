package dependencies

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// Setup can retry corrupt product-owned cache files once through the existing
// quarantine path. Connection errors, cancellation and invalid offline input
// keep their original result and never trigger a cleanup.
func prepareSetupDependency(ctx context.Context, id string, ensure, retry func(context.Context, string) (string, error)) (string, error) {
	path, err := ensure(ctx, id)
	if ctx.Err() == nil && (errors.Is(err, errDependencyCacheCorrupted) || errors.Is(err, errDependencyTreeUnverified)) {
		return retry(ctx, id)
	}
	return path, err
}

// SetupOfflineArchive supplies only the catalog-named archive beside the
// installer. The manager still imports pinned bytes into its protected store
// and verifies the official package before use.
func SetupOfflineArchive(a Asset, executable string) string {
	if !filepath.IsAbs(executable) {
		return ""
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Path == "" || u.Path[len(u.Path)-1] == '/' {
		return ""
	}
	name := filepath.Base(u.Path)
	if name == "." || name == ".." {
		return ""
	}
	dir := filepath.Join(filepath.Dir(executable), "offline-components")
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	path := filepath.Join(dir, name)
	if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() && st.Size() <= a.MaxBytes {
		return path
	}
	return ""
}

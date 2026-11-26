package release

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	DefaultRoot        = "/jffs/addons/nexus"
	maxBinarySize      = 64 << 20
	maxChecksumSize    = 4 << 10
	maxManifestSize    = 64 << 10
	expectedBundleFile = 3
)

var (
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
)

type Manifest struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Commit   string `json:"commit"`
	Built    string `json:"built"`
	Platform string `json:"platform"`
}

type ReleaseInfo struct {
	ID           string   `json:"id"`
	Target       string   `json:"target"`
	Manifest     Manifest `json:"manifest"`
	BinarySHA256 string   `json:"binary_sha256"`
}

type Status struct {
	Root      string       `json:"root"`
	Installed bool         `json:"installed"`
	Current   *ReleaseInfo `json:"current,omitempty"`
	Previous  *ReleaseInfo `json:"previous,omitempty"`
}

type DeployResult struct {
	Root      string `json:"root"`
	ReleaseID string `json:"release_id"`
	Current   string `json:"current"`
	Previous  string `json:"previous,omitempty"`
	Activated bool   `json:"activated"`
	Reused    bool   `json:"reused"`
	Operation string `json:"operation"`
}

type RollbackResult struct {
	Root     string `json:"root"`
	Current  string `json:"current"`
	Previous string `json:"previous"`
}

func Install(root, bundle string) (DeployResult, error) {
	return deploy(root, bundle, false)
}

func Update(root, bundle string) (DeployResult, error) {
	return deploy(root, bundle, true)
}

func GetStatus(root string) (Status, error) {
	status := Status{Root: root}
	currentTarget, err := readReleaseLink(root, "current")
	if err != nil {
		return status, err
	}
	if currentTarget == "" {
		previousTarget, err := readReleaseLink(root, "previous")
		if err != nil {
			return status, err
		}
		if previousTarget != "" {
			return status, fmt.Errorf("previous release exists without current release")
		}
		return status, nil
	}

	current, err := loadRelease(root, currentTarget)
	if err != nil {
		return status, fmt.Errorf("current release: %w", err)
	}
	status.Installed = true
	status.Current = &current

	previousTarget, err := readReleaseLink(root, "previous")
	if err != nil {
		return status, err
	}
	if previousTarget != "" {
		previous, err := loadRelease(root, previousTarget)
		if err != nil {
			return status, fmt.Errorf("previous release: %w", err)
		}
		status.Previous = &previous
	}
	return status, nil
}

func Rollback(root string) (RollbackResult, error) {
	status, err := GetStatus(root)
	if err != nil {
		return RollbackResult{}, err
	}
	if !status.Installed || status.Current == nil {
		return RollbackResult{}, fmt.Errorf("Merlin-Nexus is not installed")
	}
	if status.Previous == nil {
		return RollbackResult{}, fmt.Errorf("no previous release is available")
	}
	if status.Current.Target == status.Previous.Target {
		return RollbackResult{}, fmt.Errorf("current and previous releases are identical")
	}

	oldCurrent := status.Current.Target
	oldPrevious := status.Previous.Target
	if err := atomicSetLink(root, "current", oldPrevious); err != nil {
		return RollbackResult{}, fmt.Errorf("activate previous release: %w", err)
	}
	if err := atomicSetLink(root, "previous", oldCurrent); err != nil {
		_ = atomicSetLink(root, "current", oldCurrent)
		return RollbackResult{}, fmt.Errorf("record rollback predecessor: %w", err)
	}
	if err := syncDir(root); err != nil {
		return RollbackResult{}, fmt.Errorf("sync install root: %w", err)
	}
	return RollbackResult{Root: root, Current: oldPrevious, Previous: oldCurrent}, nil
}

func deploy(root, bundle string, requireExisting bool) (DeployResult, error) {
	if root == "" {
		return DeployResult{}, fmt.Errorf("install root must not be empty")
	}
	if bundle == "" {
		return DeployResult{}, fmt.Errorf("bundle path must not be empty")
	}
	if err := os.MkdirAll(filepath.Join(root, "releases"), 0o755); err != nil {
		return DeployResult{}, fmt.Errorf("create release root: %w", err)
	}

	status, err := GetStatus(root)
	if err != nil {
		return DeployResult{}, err
	}
	if requireExisting && !status.Installed {
		return DeployResult{}, fmt.Errorf("Merlin-Nexus is not installed; use install for the first deployment")
	}

	staging, err := os.MkdirTemp(filepath.Join(root, "releases"), ".staging-")
	if err != nil {
		return DeployResult{}, fmt.Errorf("create staging directory: %w", err)
	}
	defer os.RemoveAll(staging)

	if err := extractBundle(bundle, staging); err != nil {
		return DeployResult{}, err
	}
	manifest, digest, err := verifyReleaseDir(staging)
	if err != nil {
		return DeployResult{}, fmt.Errorf("verify staged release: %w", err)
	}
	releaseID := makeReleaseID(manifest)
	target := filepath.ToSlash(filepath.Join("releases", releaseID))
	finalDir := filepath.Join(root, filepath.FromSlash(target))

	oldCurrent := ""
	if status.Current != nil {
		oldCurrent = status.Current.Target
	}
	if oldCurrent == target {
		return DeployResult{
			Root:      root,
			ReleaseID: releaseID,
			Current:   target,
			Previous:  targetOf(status.Previous),
			Activated: false,
			Reused:    true,
			Operation: operationName(requireExisting),
		}, nil
	}
	if !requireExisting && status.Installed {
		return DeployResult{}, fmt.Errorf("Merlin-Nexus is already installed; use update for a new release")
	}

	reused := false
	if _, err := os.Stat(finalDir); err == nil {
		existingManifest, existingDigest, verifyErr := verifyReleaseDir(finalDir)
		if verifyErr != nil {
			return DeployResult{}, fmt.Errorf("immutable release %s already exists but is invalid: %w", releaseID, verifyErr)
		}
		if existingManifest != manifest || existingDigest != digest {
			return DeployResult{}, fmt.Errorf("immutable release %s already exists with different content", releaseID)
		}
		reused = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return DeployResult{}, fmt.Errorf("inspect release destination: %w", err)
	} else {
		if err := os.Chmod(filepath.Join(staging, "nexus"), 0o755); err != nil {
			return DeployResult{}, fmt.Errorf("chmod staged binary: %w", err)
		}
		if err := os.Chmod(filepath.Join(staging, "nexus.sha256"), 0o644); err != nil {
			return DeployResult{}, fmt.Errorf("chmod staged checksum: %w", err)
		}
		if err := os.Chmod(filepath.Join(staging, "manifest.json"), 0o644); err != nil {
			return DeployResult{}, fmt.Errorf("chmod staged manifest: %w", err)
		}
		if err := os.Rename(staging, finalDir); err != nil {
			return DeployResult{}, fmt.Errorf("publish immutable release: %w", err)
		}
		if err := syncDir(filepath.Join(root, "releases")); err != nil {
			return DeployResult{}, fmt.Errorf("sync release root: %w", err)
		}
	}

	if err := atomicSetLink(root, "current", target); err != nil {
		return DeployResult{}, fmt.Errorf("activate release: %w", err)
	}
	if oldCurrent != "" {
		if err := atomicSetLink(root, "previous", oldCurrent); err != nil {
			_ = atomicSetLink(root, "current", oldCurrent)
			return DeployResult{}, fmt.Errorf("record previous release: %w", err)
		}
	}
	if err := syncDir(root); err != nil {
		return DeployResult{}, fmt.Errorf("sync install root: %w", err)
	}

	return DeployResult{
		Root:      root,
		ReleaseID: releaseID,
		Current:   target,
		Previous:  oldCurrent,
		Activated: true,
		Reused:    reused,
		Operation: operationName(requireExisting),
	}, nil
}

func operationName(update bool) string {
	if update {
		return "update"
	}
	return "install"
}

func targetOf(info *ReleaseInfo) string {
	if info == nil {
		return ""
	}
	return info.Target
}

func extractBundle(bundle, dir string) error {
	f, err := os.Open(bundle)
	if err != nil {
		return fmt.Errorf("open release bundle: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip bundle: %w", err)
	}
	defer gz.Close()

	allowed := map[string]int64{
		"nexus":        maxBinarySize,
		"nexus.sha256": maxChecksumSize,
		"manifest.json": maxManifestSize,
	}
	seen := map[string]bool{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read release bundle: %w", err)
		}
		limit, ok := allowed[h.Name]
		if !ok {
			return fmt.Errorf("unexpected bundle entry %q", h.Name)
		}
		if seen[h.Name] {
			return fmt.Errorf("duplicate bundle entry %q", h.Name)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return fmt.Errorf("bundle entry %q is not a regular file", h.Name)
		}
		if h.Size < 0 || h.Size > limit {
			return fmt.Errorf("bundle entry %q has invalid size %d", h.Name, h.Size)
		}
		seen[h.Name] = true

		dst := filepath.Join(dir, h.Name)
		mode := os.FileMode(0o644)
		if h.Name == "nexus" {
			mode = 0o755
		}
		out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return fmt.Errorf("create staged %s: %w", h.Name, err)
		}
		if _, err := io.CopyN(out, tr, h.Size); err != nil {
			_ = out.Close()
			return fmt.Errorf("extract %s: %w", h.Name, err)
		}
		if err := out.Sync(); err != nil {
			_ = out.Close()
			return fmt.Errorf("sync %s: %w", h.Name, err)
		}
		if err := out.Close(); err != nil {
			return fmt.Errorf("close %s: %w", h.Name, err)
		}
	}
	if len(seen) != expectedBundleFile {
		return fmt.Errorf("bundle is incomplete: got %d required files", len(seen))
	}
	for name := range allowed {
		if !seen[name] {
			return fmt.Errorf("bundle is missing %s", name)
		}
	}
	return syncDir(dir)
}

func verifyReleaseDir(dir string) (Manifest, string, error) {
	manifestBytes, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Manifest{}, "", err
	}
	if len(manifestBytes) > maxManifestSize {
		return Manifest{}, "", fmt.Errorf("manifest is too large")
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return Manifest{}, "", fmt.Errorf("decode manifest: %w", err)
	}
	if err := validateManifest(manifest); err != nil {
		return Manifest{}, "", err
	}

	checksumBytes, err := os.ReadFile(filepath.Join(dir, "nexus.sha256"))
	if err != nil {
		return Manifest{}, "", err
	}
	if len(checksumBytes) > maxChecksumSize {
		return Manifest{}, "", fmt.Errorf("checksum file is too large")
	}
	expected, err := parseChecksum(string(checksumBytes))
	if err != nil {
		return Manifest{}, "", err
	}
	actual, err := fileSHA256(filepath.Join(dir, "nexus"))
	if err != nil {
		return Manifest{}, "", err
	}
	if actual != expected {
		return Manifest{}, "", fmt.Errorf("nexus checksum mismatch: got %s want %s", actual, expected)
	}
	return manifest, actual, nil
}

func validateManifest(m Manifest) error {
	if m.Name != "Merlin-Nexus" {
		return fmt.Errorf("unexpected manifest name %q", m.Name)
	}
	if !versionPattern.MatchString(m.Version) {
		return fmt.Errorf("invalid manifest version %q", m.Version)
	}
	if !commitPattern.MatchString(m.Commit) {
		return fmt.Errorf("invalid manifest commit %q", m.Commit)
	}
	if strings.TrimSpace(m.Built) == "" {
		return fmt.Errorf("manifest build time is empty")
	}
	if m.Platform != "linux/arm64" {
		return fmt.Errorf("unsupported manifest platform %q", m.Platform)
	}
	return nil
}

func parseChecksum(raw string) (string, error) {
	fields := strings.Fields(raw)
	if len(fields) != 2 {
		return "", fmt.Errorf("invalid checksum file")
	}
	digest := strings.ToLower(fields[0])
	if len(digest) != sha256.Size*2 {
		return "", fmt.Errorf("invalid checksum digest length")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return "", fmt.Errorf("invalid checksum digest: %w", err)
	}
	name := strings.TrimPrefix(fields[1], "*")
	if name != "nexus" {
		return "", fmt.Errorf("checksum references unexpected file %q", name)
	}
	return digest, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() > maxBinarySize {
		return "", fmt.Errorf("nexus exceeds maximum size")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func makeReleaseID(m Manifest) string {
	commit := strings.ToLower(m.Commit)
	if len(commit) > 12 {
		commit = commit[:12]
	}
	return m.Version + "-" + commit
}

func readReleaseLink(root, name string) (string, error) {
	target, err := os.Readlink(filepath.Join(root, name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s link: %w", name, err)
	}
	target = filepath.ToSlash(target)
	parts := strings.Split(target, "/")
	if len(parts) != 2 || parts[0] != "releases" || parts[1] == "" || parts[1] == "." || parts[1] == ".." {
		return "", fmt.Errorf("%s points outside immutable release tree: %q", name, target)
	}
	if filepath.IsAbs(target) {
		return "", fmt.Errorf("%s must use a relative release target", name)
	}
	return target, nil
}

func loadRelease(root, target string) (ReleaseInfo, error) {
	manifest, digest, err := verifyReleaseDir(filepath.Join(root, filepath.FromSlash(target)))
	if err != nil {
		return ReleaseInfo{}, err
	}
	return ReleaseInfo{
		ID:           filepath.Base(target),
		Target:       target,
		Manifest:     manifest,
		BinarySHA256: digest,
	}, nil
}

func atomicSetLink(root, name, target string) error {
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(target))); err != nil {
		return fmt.Errorf("target %q is unavailable: %w", target, err)
	}
	tmp, err := os.CreateTemp(root, "."+name+"-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Remove(tmpName); err != nil {
		return err
	}
	if err := os.Symlink(target, tmpName); err != nil {
		return err
	}
	defer os.Remove(tmpName)
	return os.Rename(tmpName, filepath.Join(root, name))
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	manifestName  = "manifest.json"
	rawDirName    = "raw"
	evidenceDir   = "evidence"
	reportDir     = "report"
	decisionsPath = evidenceDir + "/decisions.json"
	dossierPath   = reportDir + "/evidence.md"
	rulingsPath   = reportDir + "/rulings.html"
)

// WriteCase stores a local case package. Source files are copied byte-for-byte
// below raw/; generated state is kept in manifest.json, evidence/, and report/.
//
// All files are written into a staging directory next to the target, synced,
// and published with a rename. A failure before publication leaves the
// previous target untouched; the staging directory is then removed.
func WriteCase(dir string, pkg *Package, dossier string) error {
	if pkg == nil {
		return fmt.Errorf("案件包为空")
	}
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("案件目录为空")
	}
	// Every newly sealed case carries a static ruling book, so legacy manifests
	// are upgraded on re-seal: a bench-v1/v2 manifest with a ruling book could
	// otherwise be downgraded by dropping the manifest entry and the file.
	switch pkg.Version {
	case "", "bench-v1", "bench-v2":
		pkg.Version = PackageVersion
	}
	storedNames, err := validateCaseSealInputs(pkg)
	if err != nil {
		return err
	}
	decisions, err := json.MarshalIndent(pkg.Rulings, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 decisions.json 失败: %w", err)
	}
	decisions = append(decisions, '\n')
	if strings.TrimSpace(dossier) == "" {
		dossier, err = RenderDossier(pkg)
		if err != nil {
			return fmt.Errorf("渲染 evidence.md 失败: %w", err)
		}
	}
	report := []byte(dossier)
	if len(report) == 0 {
		return fmt.Errorf("写 evidence.md 失败: 证据册为空")
	}
	// The ruling book is rendered from the same Package that wrote
	// decisions.json, so the HTML and the machine decisions cannot drift apart.
	book, err := RenderRulingBook(pkg)
	if err != nil {
		return fmt.Errorf("渲染 rulings.html 失败: %w", err)
	}
	if len(book) == 0 {
		return fmt.Errorf("写 rulings.html 失败: 裁定册为空")
	}
	rulingBook := []byte(book)
	pkg.SHA256Manifest = map[string]string{
		decisionsPath: digestBytes(decisions),
		dossierPath:   digestBytes(report),
		rulingsPath:   digestBytes(rulingBook),
	}
	manifest, err := MarshalManifest(pkg)
	if err != nil {
		return fmt.Errorf("序列化案件包失败: %w", err)
	}
	manifest = append(manifest, '\n')

	cleanDir := filepath.Clean(dir)
	parent := filepath.Dir(cleanDir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("创建案件目录失败: %w", err)
	}
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(cleanDir)+".staging-")
	if err != nil {
		return fmt.Errorf("创建案件目录失败: %w", err)
	}
	if err := os.Chmod(staging, 0o755); err != nil {
		_ = os.RemoveAll(staging)
		return fmt.Errorf("创建案件目录失败: %w", err)
	}
	published := false
	defer func() {
		if !published {
			// Best-effort cleanup of the staging tree only. The pre-existing
			// target (or its backup) is never removed here.
			_ = os.RemoveAll(staging)
		}
	}()
	for _, sub := range []string{"", rawDirName, evidenceDir, reportDir} {
		if err := os.MkdirAll(filepath.Join(staging, sub), 0o755); err != nil {
			return fmt.Errorf("创建案件目录失败: %w", err)
		}
	}
	for i, input := range pkg.Inputs {
		if err := writeCaseFile(filepath.Join(staging, rawDirName, storedNames[i]), input.Content); err != nil {
			return fmt.Errorf("归档原始文件 %s 失败: %w", input.File, err)
		}
	}
	if err := writeCaseFile(filepath.Join(staging, decisionsPath), decisions); err != nil {
		return fmt.Errorf("写 decisions.json 失败: %w", err)
	}
	if err := writeCaseFile(filepath.Join(staging, dossierPath), report); err != nil {
		return fmt.Errorf("写 evidence.md 失败: %w", err)
	}
	if err := writeCaseFile(filepath.Join(staging, rulingsPath), rulingBook); err != nil {
		return fmt.Errorf("写 rulings.html 失败: %w", err)
	}
	if err := writeCaseFile(filepath.Join(staging, manifestName), manifest); err != nil {
		return fmt.Errorf("写 manifest.json 失败: %w", err)
	}
	for _, sub := range []string{rawDirName, evidenceDir, reportDir, ""} {
		syncCaseDir(filepath.Join(staging, sub))
	}
	// Never publish a tree that the read path would reject: verify the staged
	// package with the same LoadCase rules before touching the target.
	if _, err := loadVerifiedCase(staging); err != nil {
		return fmt.Errorf("待发布案件包校验失败: %w", err)
	}
	if err := publishCaseDir(cleanDir, staging); err != nil {
		return err
	}
	published = true
	syncCaseDir(parent)
	return nil
}

// writeCaseFile writes one file and fsyncs its contents before closing.
func writeCaseFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// syncCaseDir fsyncs a directory where the platform supports it. Directory
// sync is a durability hint, so unsupported or failing platforms are ignored.
func syncCaseDir(path string) {
	dir, err := os.Open(path)
	if err != nil {
		return
	}
	_ = dir.Sync()
	_ = dir.Close()
}

// validateCaseSealInputs rejects raw names that would not survive LoadCase or
// that alias on case-insensitive filesystems. It returns the exact on-disk name
// for each input (bench-v1 omitted StoredName as input.txt).
func validateCaseSealInputs(pkg *Package) ([]string, error) {
	names := make([]string, 0, len(pkg.Inputs))
	for i, input := range pkg.Inputs {
		name := input.StoredName
		if name == "" {
			name = safeStoredName("")
		}
		if !validCaseStoredName(name) || name != safeStoredName(name) {
			return nil, caseIntegrityError(i+1, "StoredName 异常")
		}
		for _, previous := range names {
			if strings.EqualFold(previous, name) {
				return nil, caseIntegrityError(i+1, "StoredName 大小写冲突")
			}
		}
		names = append(names, name)
	}
	return names, nil
}

// validateCaseTreeOnlyManaged accepts only the files this package owns. Any
// extra file or directory means the target may hold user data, so replacement
// must fail closed instead of renaming or deleting the directory.
func validateCaseTreeOnlyManaged(dir string, pkg *Package) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("读取案件目录失败: %w", err)
	}
	topLevel := map[string]bool{
		manifestName: false, rawDirName: true, evidenceDir: true, reportDir: true,
	}
	seenTop := make(map[string]bool, len(entries))
	for _, entry := range entries {
		wantDir, ok := topLevel[entry.Name()]
		if !ok {
			return fmt.Errorf("案件目录包含未管理条目: %s", entry.Name())
		}
		if entry.IsDir() != wantDir {
			return fmt.Errorf("案件目录条目类型异常: %s", entry.Name())
		}
		seenTop[entry.Name()] = true
	}
	for name := range topLevel {
		if !seenTop[name] {
			return fmt.Errorf("案件目录缺少条目: %s", name)
		}
	}

	rawEntries, err := os.ReadDir(filepath.Join(dir, rawDirName))
	if err != nil {
		return fmt.Errorf("读取归档目录失败: %w", err)
	}
	wantRaw := make(map[string]bool, len(pkg.Inputs))
	for _, input := range pkg.Inputs {
		name := input.StoredName
		if name == "" {
			name = safeStoredName("")
		}
		wantRaw[name] = true
	}
	if len(rawEntries) != len(wantRaw) {
		return fmt.Errorf("归档目录包含未管理条目")
	}
	for _, entry := range rawEntries {
		if !wantRaw[entry.Name()] || entry.IsDir() {
			return fmt.Errorf("归档目录包含未管理条目: %s", entry.Name())
		}
	}

	evidenceEntries, err := os.ReadDir(filepath.Join(dir, evidenceDir))
	if err != nil {
		return fmt.Errorf("读取证据目录失败: %w", err)
	}
	if len(evidenceEntries) != 1 ||
		evidenceEntries[0].Name() != filepath.Base(decisionsPath) ||
		evidenceEntries[0].IsDir() {
		return fmt.Errorf("证据目录包含未管理条目")
	}

	reportEntries, err := os.ReadDir(filepath.Join(dir, reportDir))
	if err != nil {
		return fmt.Errorf("读取报告目录失败: %w", err)
	}
	seenEvidence := false
	seenRulings := false
	for _, entry := range reportEntries {
		switch entry.Name() {
		case filepath.Base(dossierPath):
			if entry.IsDir() {
				return fmt.Errorf("报告目录条目类型异常: %s", entry.Name())
			}
			seenEvidence = true
		case filepath.Base(rulingsPath):
			if entry.IsDir() {
				return fmt.Errorf("报告目录条目类型异常: %s", entry.Name())
			}
			seenRulings = true
		default:
			return fmt.Errorf("报告目录包含未管理条目: %s", entry.Name())
		}
	}
	if !seenEvidence {
		return fmt.Errorf("报告目录缺少条目: %s", filepath.Base(dossierPath))
	}
	_ = seenRulings // legacy bench-v1/v2 cases may not have a ruling book.
	return nil
}

// removeManagedBackup deletes only files/directories this package knows about.
// It never recursively removes an unchecked directory: if the backup layout
// no longer matches the verified package, it is left untouched.
func removeManagedBackup(backup string, pkg *Package) {
	if err := validateCaseTreeOnlyManaged(backup, pkg); err != nil {
		return
	}
	for _, input := range pkg.Inputs {
		name := input.StoredName
		if name == "" {
			name = safeStoredName("")
		}
		_ = os.Remove(filepath.Join(backup, rawDirName, name))
	}
	_ = os.Remove(filepath.Join(backup, decisionsPath))
	_ = os.Remove(filepath.Join(backup, dossierPath))
	_ = os.Remove(filepath.Join(backup, rulingsPath))
	_ = os.Remove(filepath.Join(backup, manifestName))
	_ = os.Remove(filepath.Join(backup, rawDirName))
	_ = os.Remove(filepath.Join(backup, evidenceDir))
	_ = os.Remove(filepath.Join(backup, reportDir))
	_ = os.Remove(backup)
}

// publishCaseDir moves a complete staging tree to dir. An existing target is
// accepted only when it is a verified case with no unmanaged entries; it is
// then renamed aside and restored if the staging publish fails. Cleanup of the
// old backup touches only the verified managed paths.
func publishCaseDir(dir, staging string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(staging, dir); err != nil {
			return fmt.Errorf("发布案件目录失败: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("检查案件目录失败: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("案件目录不是目录: %s", dir)
	}
	oldPkg, err := loadVerifiedCase(dir)
	if err != nil {
		return fmt.Errorf("拒绝替换非有效案件目录: %w", err)
	}
	if err := validateCaseTreeOnlyManaged(dir, oldPkg); err != nil {
		return fmt.Errorf("拒绝替换含未管理条目的案件目录: %w", err)
	}
	parent := filepath.Dir(dir)
	backup, err := reserveBackupPath(parent, filepath.Base(dir))
	if err != nil {
		return fmt.Errorf("准备备份案件目录失败: %w", err)
	}
	if err := os.Rename(dir, backup); err != nil {
		return fmt.Errorf("备份旧案件目录失败: %w", err)
	}
	if err := os.Rename(staging, dir); err != nil {
		if restoreErr := os.Rename(backup, dir); restoreErr != nil {
			return fmt.Errorf("发布案件目录失败: %w（旧案件保留于 %s: %v）", err, backup, restoreErr)
		}
		return fmt.Errorf("发布案件目录失败: %w", err)
	}
	removeManagedBackup(backup, oldPkg)
	return nil
}

// reserveBackupPath returns an unused sibling path for the previous target.
func reserveBackupPath(parent, base string) (string, error) {
	placeholder, err := os.MkdirTemp(parent, "."+base+".backup-")
	if err != nil {
		return "", err
	}
	if err := os.Remove(placeholder); err != nil {
		_ = os.RemoveAll(placeholder)
		return "", err
	}
	return placeholder, nil
}

// LoadCase verifies the archived inputs and generated evidence against the
// local manifest before returning a case. It does not authenticate the case.
func LoadCase(dir string) (*Package, error) {
	return loadVerifiedCase(dir)
}

// ExportDossier writes the Markdown evidence book and returns its path.
func ExportDossier(dir string, pkg *Package) (string, error) {
	// A case may have changed since the caller last loaded it. Never export
	// over an invalid case or bless another evidence file while updating the report.
	manifestPath := filepath.Join(dir, manifestName)
	var persisted *Package
	if _, err := os.Lstat(manifestPath); err == nil {
		persisted, err = LoadCase(dir)
		if err != nil {
			return "", err
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("读取案件 manifest 失败: %w", err)
	}
	md, err := RenderDossier(pkg)
	if err != nil {
		return "", err
	}
	data := []byte(md)
	var manifest []byte
	if persisted != nil {
		persisted.Seal = pkg.Seal
		persisted.SHA256Manifest[dossierPath] = digestBytes(data)
		manifest, err = MarshalManifest(persisted)
		if err != nil {
			return "", fmt.Errorf("序列化案件 manifest 失败: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, reportDir), 0o755); err != nil {
		return "", fmt.Errorf("创建报告目录失败: %w", err)
	}
	path := filepath.Join(dir, dossierPath)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", fmt.Errorf("写证据册失败: %w", err)
	}
	if persisted != nil {
		if err := os.WriteFile(manifestPath, append(manifest, '\n'), 0o644); err != nil {
			return "", fmt.Errorf("更新 manifest.json 失败: %w", err)
		}
		pkg.SHA256Manifest = persisted.SHA256Manifest
	}
	return path, nil
}

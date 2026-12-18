package bench

import (
	"encoding/json"
	"fmt"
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
	for _, sub := range []string{"", rawDirName, evidenceDir, reportDir} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return fmt.Errorf("创建案件目录失败: %w", err)
		}
	}
	for _, input := range pkg.Inputs {
		name := safeStoredName(input.StoredName)
		if err := os.WriteFile(filepath.Join(dir, rawDirName, name), input.Content, 0o644); err != nil {
			return fmt.Errorf("归档原始文件 %s 失败: %w", input.File, err)
		}
	}
	decisions, err := json.MarshalIndent(pkg.Rulings, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 decisions.json 失败: %w", err)
	}
	decisions = append(decisions, '\n')
	if err := os.WriteFile(filepath.Join(dir, decisionsPath), decisions, 0o644); err != nil {
		return fmt.Errorf("写 decisions.json 失败: %w", err)
	}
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
	if err := os.WriteFile(filepath.Join(dir, dossierPath), report, 0o644); err != nil {
		return fmt.Errorf("写 evidence.md 失败: %w", err)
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
	if err := os.WriteFile(filepath.Join(dir, rulingsPath), rulingBook, 0o644); err != nil {
		return fmt.Errorf("写 rulings.html 失败: %w", err)
	}
	pkg.SHA256Manifest = map[string]string{
		decisionsPath: digestBytes(decisions),
		dossierPath:   digestBytes(report),
		rulingsPath:   digestBytes(rulingBook),
	}
	manifest, err := MarshalManifest(pkg)
	if err != nil {
		return fmt.Errorf("序列化案件包失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), append(manifest, '\n'), 0o644); err != nil {
		return fmt.Errorf("写 manifest.json 失败: %w", err)
	}
	return nil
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

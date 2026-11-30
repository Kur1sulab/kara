package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	manifestName = "manifest.json"
	rawDirName   = "raw"
	evidenceDir  = "evidence"
	reportDir    = "report"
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
	manifest, err := MarshalManifest(pkg)
	if err != nil {
		return fmt.Errorf("序列化案件包失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestName), append(manifest, '\n'), 0o644); err != nil {
		return fmt.Errorf("写 manifest.json 失败: %w", err)
	}
	decisions, err := json.MarshalIndent(pkg.Rulings, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 decisions.json 失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, evidenceDir, "decisions.json"), append(decisions, '\n'), 0o644); err != nil {
		return fmt.Errorf("写 decisions.json 失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, reportDir, "evidence.md"), []byte(dossier), 0o644); err != nil {
		return fmt.Errorf("写 evidence.md 失败: %w", err)
	}
	return nil
}

// LoadCase opens a previously written local case package. The archived raw
// files are loaded back so selection views and dossiers retain exact lines.
func LoadCase(dir string) (*Package, error) {
	data, err := os.ReadFile(filepath.Join(dir, manifestName))
	if err != nil {
		return nil, fmt.Errorf("读取案件 manifest 失败: %w", err)
	}
	var pkg Package
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("解析案件 manifest 失败: %w", err)
	}
	for i := range pkg.Inputs {
		input := &pkg.Inputs[i]
		name := safeStoredName(input.StoredName)
		content, readErr := os.ReadFile(filepath.Join(dir, rawDirName, name))
		if readErr != nil {
			return nil, fmt.Errorf("读取归档原始文件 %s 失败: %w", input.File, readErr)
		}
		input.Content = content
	}
	return &pkg, nil
}

// ExportDossier writes the Markdown evidence book and returns its absolute path.
func ExportDossier(dir string, pkg *Package) (string, error) {
	md, err := RenderDossier(pkg)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(dir, reportDir), 0o755); err != nil {
		return "", fmt.Errorf("创建报告目录失败: %w", err)
	}
	path := filepath.Join(dir, reportDir, "evidence.md")
	if err := os.WriteFile(path, []byte(md), 0o644); err != nil {
		return "", fmt.Errorf("写证据册失败: %w", err)
	}
	return path, nil
}

package bench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

func loadVerifiedCase(dir string) (*Package, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, caseIntegrityError(0, "无法打开案件目录")
	}
	defer root.Close()

	manifest, err := openCaseFile(root, manifestName, 0, "案件 manifest ")
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(manifest)
	manifest.Close()
	if readErr != nil {
		return nil, caseIntegrityError(0, "读取案件 manifest 失败")
	}
	pkg, names, err := decodeCaseManifest(data)
	if err != nil {
		return nil, err
	}

	if len(names) > 0 {
		info, err := root.Lstat(rawDirName)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, caseIntegrityError(0, "归档目录缺失")
		}
		if err != nil {
			return nil, caseIntegrityError(0, "读取归档目录失败")
		}
		if !info.IsDir() {
			return nil, caseIntegrityError(0, "归档目录类型异常")
		}
		raw, err := root.OpenRoot(rawDirName)
		if err != nil {
			return nil, caseIntegrityError(0, "打开归档目录失败")
		}
		defer raw.Close()
		opened, err := raw.Stat(".")
		if err != nil || !os.SameFile(info, opened) {
			return nil, caseIntegrityError(0, "归档目录已变更")
		}

		seenFiles := make([]os.FileInfo, 0, len(names))
		for i, name := range names {
			info, err := loadVerifiedRaw(raw, name, i+1, &pkg.Inputs[i], seenFiles)
			if err != nil {
				return nil, err
			}
			seenFiles = append(seenFiles, info)
		}
	}
	if err := verifyEvidenceManifest(root, pkg.Version, pkg.SHA256Manifest); err != nil {
		return nil, err
	}
	pkg.IntegrityState = IntegrityStateVerified
	return pkg, nil
}

func decodeCaseManifest(data []byte) (*Package, []string, error) {
	var pkg Package
	// Read the input records through a shadow field to distinguish a missing
	// byte count from a declared zero without changing the persisted model.
	manifest := struct {
		*Package
		Inputs json.RawMessage `json:"inputs"`
	}{Package: &pkg}
	if err := json.Unmarshal(data, &manifest); err != nil || len(manifest.Inputs) == 0 {
		return nil, nil, caseIntegrityError(0, "案件 manifest 格式无效")
	}
	var inputs []struct {
		InputFile
		Bytes *int `json:"bytes"`
	}
	if err := json.Unmarshal(manifest.Inputs, &inputs); err != nil {
		return nil, nil, caseIntegrityError(0, "案件 manifest 格式无效")
	}
	if inputs != nil {
		pkg.Inputs = make([]InputFile, 0, len(inputs))
	}
	names := make([]string, 0, len(inputs))
	seenNames := make(map[string]struct{}, len(inputs))
	for i, entry := range inputs {
		if entry.Bytes == nil || entry.SHA == "" {
			return nil, nil, caseIntegrityError(i+1, "完整性元数据缺失")
		}
		if *entry.Bytes < 0 || len(entry.SHA) != sha256.Size*2 {
			return nil, nil, caseIntegrityError(i+1, "完整性元数据无效")
		}
		if _, err := hex.DecodeString(entry.SHA); err != nil {
			return nil, nil, caseIntegrityError(i+1, "完整性元数据无效")
		}
		name := entry.StoredName
		if name == "" {
			// bench-v1 omitted an empty StoredName and wrote it as input.txt.
			name = safeStoredName("")
		}
		if !validCaseStoredName(name) {
			return nil, nil, caseIntegrityError(i+1, "StoredName 异常")
		}
		if _, seen := seenNames[name]; seen {
			return nil, nil, caseIntegrityError(i+1, "StoredName 重复")
		}
		seenNames[name] = struct{}{}
		names = append(names, name)
		entry.InputFile.Bytes = *entry.Bytes
		pkg.Inputs = append(pkg.Inputs, entry.InputFile)
	}
	return &pkg, names, nil
}

func validCaseStoredName(name string) bool {
	return strings.TrimSpace(name) != "" && name != "." && name != ".." &&
		!strings.ContainsAny(name, `/\`) && filepath.IsLocal(name) &&
		strings.IndexFunc(name, unicode.IsControl) == -1
}

func loadVerifiedRaw(raw *os.Root, name string, index int, input *InputFile, seen []os.FileInfo) (os.FileInfo, error) {
	file, err := openCaseFile(raw, name, index, "归档原始文件")
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, caseIntegrityError(index, "读取归档原始文件失败")
	}
	for _, previous := range seen {
		if os.SameFile(previous, info) {
			return nil, caseIntegrityError(index, "StoredName 指向同一归档文件")
		}
	}
	if info.Size() != int64(input.Bytes) {
		return nil, caseIntegrityError(index, "归档原始文件字节数不匹配")
	}
	// Limit growth during the read, then check EOF so no suffix is ignored.
	content, err := io.ReadAll(io.LimitReader(file, int64(input.Bytes)))
	if err != nil {
		return nil, caseIntegrityError(index, "读取归档原始文件失败")
	}
	var extra [1]byte
	n, err := file.Read(extra[:])
	if len(content) != input.Bytes || n != 0 {
		return nil, caseIntegrityError(index, "归档原始文件字节数不匹配")
	}
	if err != io.EOF {
		return nil, caseIntegrityError(index, "读取归档原始文件失败")
	}
	if !strings.EqualFold(digestBytes(content), input.SHA) {
		return nil, caseIntegrityError(index, "归档原始文件 SHA-256 摘要不匹配")
	}
	input.Content = content
	return info, nil
}

// Open only a regular file and keep all lookups relative to the opened root.
func openCaseFile(root *os.Root, name string, index int, subject string) (*os.File, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, caseIntegrityError(index, subject+"缺失")
	}
	if err != nil {
		return nil, caseIntegrityError(index, "读取"+subject+"失败")
	}
	if !info.Mode().IsRegular() {
		return nil, caseIntegrityError(index, subject+"类型异常")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, caseIntegrityError(index, "读取"+subject+"失败")
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return nil, caseIntegrityError(index, subject+"已变更")
	}
	return file, nil
}

func verifyEvidenceManifest(root *os.Root, version string, entries map[string]string) error {
	if len(entries) == 0 {
		return caseIntegrityError(0, "证据 SHA-256 清单缺失")
	}
	for _, name := range []string{decisionsPath, dossierPath} {
		expected, ok := entries[name]
		if !ok || strings.TrimSpace(expected) == "" {
			return caseIntegrityError(0, "证据 SHA-256 清单缺失")
		}
		if err := verifyEvidenceDigest(root, name, expected); err != nil {
			return err
		}
	}
	// The static ruling book is strict, not opt-in. A manifest that names it
	// must match the sealed file (missing, blank or changed all fail).
	// From bench-v3 on the entry is mandatory: deleting both the manifest key
	// and the file is a downgrade attempt, not a legacy case. Legacy
	// bench-v1/v2 manifests written before the ruling queue stay readable when
	// neither entry nor file exists, but they must not carry an unsealed
	// ruling book on disk: that would let a generated report appear without
	// being covered by the manifest.
	expected, ok := entries[rulingsPath]
	if !ok {
		if _, err := root.Lstat(rulingsPath); err == nil {
			return caseIntegrityError(0, "未封存的裁定册存在")
		} else if !errors.Is(err, fs.ErrNotExist) {
			return caseIntegrityError(0, "读取证据文件失败")
		}
		if requiresSealedRulingBook(version) {
			return caseIntegrityError(0, "证据 SHA-256 清单缺失")
		}
		return nil
	}
	if strings.TrimSpace(expected) == "" {
		return caseIntegrityError(0, "证据 SHA-256 清单缺失")
	}
	return verifyEvidenceDigest(root, rulingsPath, expected)
}

// requiresSealedRulingBook reports whether a manifest version must seal the
// static ruling book. Only the legacy bench-v1/v2 shapes may omit it; unknown
// versions fail closed.
func requiresSealedRulingBook(version string) bool {
	switch version {
	case "bench-v1", "bench-v2":
		return false
	default:
		return true
	}
}

func verifyEvidenceDigest(root *os.Root, name, expected string) error {
	if len(expected) != sha256.Size*2 {
		return caseIntegrityError(0, "证据 SHA-256 清单无效")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return caseIntegrityError(0, "证据 SHA-256 清单无效")
	}
	file, err := openCaseFile(root, name, 0, "证据文件")
	if err != nil {
		return err
	}
	content, readErr := io.ReadAll(file)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return caseIntegrityError(0, "读取证据文件失败")
	}
	if !strings.EqualFold(digestBytes(content), expected) {
		return caseIntegrityError(0, "证据文件 SHA-256 摘要不匹配")
	}
	return nil
}

func caseIntegrityError(index int, reason string) error {
	// Include only a fixed reason and a manifest ordinal, never values or paths.
	if index > 0 {
		return fmt.Errorf("案件包完整性校验失败：输入 #%d：%s", index, reason)
	}
	return fmt.Errorf("案件包完整性校验失败：%s", reason)
}

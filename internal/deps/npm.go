package deps

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/enterprise/audit-repo/internal/types"
)

type PackageJSON struct {
	Name            string            `json:"name"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func ParsePackageJSON(repoPath string) (*types.ProjectInfo, error) {
	packageJSONPath := filepath.Join(repoPath, "package.json")

	data, err := os.ReadFile(packageJSONPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read package.json: %w", err)
	}

	var pkg PackageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("failed to parse package.json: %w", err)
	}

	info := &types.ProjectInfo{
		Path:           repoPath,
		Name:           pkg.Name,
		PackageManager: "npm",
	}

	for name, version := range pkg.Dependencies {
		info.Dependencies = append(info.Dependencies, types.Dependency{
			Name:    name,
			Version: cleanVersion(version),
		})
	}

	for name, version := range pkg.DevDependencies {
		info.DevDependencies = append(info.DevDependencies, types.Dependency{
			Name:    name,
			Version: cleanVersion(version),
		})
	}

	return info, nil
}

func cleanVersion(version string) string {
	if len(version) == 0 {
		return version
	}

	first := version[0]
	if first == '^' || first == '~' || first == '>' || first == '<' || first == '=' {
		version = version[1:]
	}

	if len(version) > 0 && version[0] == 'v' {
		version = version[1:]
	}

	return version
}

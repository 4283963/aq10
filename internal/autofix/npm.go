package autofix

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/enterprise/audit-repo/internal/types"
)

func FixPackageJSON(repoPath string, vulns []types.VulnerablePackage) ([]types.VulnerablePackage, error) {
	packageJSONPath := filepath.Join(repoPath, "package.json")

	data, err := os.ReadFile(packageJSONPath)
	if err != nil {
		return vulns, fmt.Errorf("failed to read package.json: %w", err)
	}

	var pkg struct {
		Name            string            `json:"name"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}

	if err := json.Unmarshal(data, &pkg); err != nil {
		return vulns, fmt.Errorf("failed to parse package.json: %w", err)
	}

	fixedVulns := make([]types.VulnerablePackage, len(vulns))
	copy(fixedVulns, vulns)

	for i, vuln := range fixedVulns {
		if vuln.FixedVersion == "" {
			fixedVulns[i].FixError = "no safe version available"
			continue
		}

		fixed := false
		if pkg.Dependencies != nil {
			if _, ok := pkg.Dependencies[vuln.Name]; ok {
				pkg.Dependencies[vuln.Name] = vuln.FixedVersion
				fixed = true
			}
		}
		if !fixed && pkg.DevDependencies != nil {
			if _, ok := pkg.DevDependencies[vuln.Name]; ok {
				pkg.DevDependencies[vuln.Name] = vuln.FixedVersion
				fixed = true
			}
		}

		if fixed {
			fixedVulns[i].Fixed = true
		} else {
			fixedVulns[i].FixError = "package not found in dependencies"
		}
	}

	output, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		return fixedVulns, fmt.Errorf("failed to marshal package.json: %w", err)
	}

	output = append(output, '\n')

	if err := os.WriteFile(packageJSONPath, output, 0644); err != nil {
		return fixedVulns, fmt.Errorf("failed to write package.json: %w", err)
	}

	return fixedVulns, nil
}

package autofix

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/enterprise/audit-repo/internal/types"
)

func FixPomXML(repoPath string, vulns []types.VulnerablePackage) ([]types.VulnerablePackage, error) {
	pomPath := filepath.Join(repoPath, "pom.xml")

	data, err := os.ReadFile(pomPath)
	if err != nil {
		return vulns, fmt.Errorf("failed to read pom.xml: %w", err)
	}

	content := string(data)

	fixedVulns := make([]types.VulnerablePackage, len(vulns))
	copy(fixedVulns, vulns)

	for i, vuln := range fixedVulns {
		if vuln.FixedVersion == "" {
			fixedVulns[i].FixError = "no safe version available"
			continue
		}

		groupId, artifactId := parseMavenCoords(vuln.Name)
		if groupId == "" || artifactId == "" {
			fixedVulns[i].FixError = "invalid maven coordinates"
			continue
		}

		newContent, replaced := replaceMavenDependencyVersion(content, groupId, artifactId, vuln.FixedVersion)
		if replaced {
			content = newContent
			fixedVulns[i].Fixed = true
		} else {
			fixedVulns[i].FixError = "dependency not found in pom.xml"
		}
	}

	if err := os.WriteFile(pomPath, []byte(content), 0644); err != nil {
		return fixedVulns, fmt.Errorf("failed to write pom.xml: %w", err)
	}

	return fixedVulns, nil
}

func parseMavenCoords(name string) (groupId, artifactId string) {
	parts := strings.SplitN(name, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", name
}

func replaceMavenDependencyVersion(content, groupId, artifactId, newVersion string) (string, bool) {
	pattern := fmt.Sprintf(
		`(<dependency>\s*<groupId>%s</groupId>\s*<artifactId>%s</artifactId>\s*<version>)([^<]+)(</version>)`,
		regexp.QuoteMeta(groupId),
		regexp.QuoteMeta(artifactId),
	)

	re := regexp.MustCompile(pattern)
	newContent := re.ReplaceAllString(content, "${1}"+newVersion+"${3}")

	return newContent, newContent != content
}

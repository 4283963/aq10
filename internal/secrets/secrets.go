package secrets

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/enterprise/audit-repo/internal/types"
)

var sensitivePatterns = map[string]*regexp.Regexp{
	"API Key":                regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?([A-Za-z0-9]{20,})["']?`),
	"Password":               regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{6,})["']?`),
	"Secret":                 regexp.MustCompile(`(?i)(secret|token)\s*[:=]\s*["']?([A-Za-z0-9_\-]{20,})["']?`),
	"AWS Access Key":         regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	"AWS Secret Key":         regexp.MustCompile(`(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
	"GitHub Token":           regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
	"Private Key":            regexp.MustCompile(`-----BEGIN (RSA|DSA|EC|PGP|OPENSSH) PRIVATE KEY-----`),
	"JWT Token":              regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`),
	"Slack Token":            regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,48}`),
	"Google API Key":         regexp.MustCompile(`AIza[A-Za-z0-9_-]{35}`),
	"Database Connection":    regexp.MustCompile(`(?i)(mysql|postgres|mongodb|redis)://[^\s"']+:[^\s"']+@[^\s"']+`),
	"Authorization Header":   regexp.MustCompile(`(?i)Authorization:\s*(Bearer|Basic)\s+[A-Za-z0-9._\-=]+`),
}

func ScanUncommittedChanges(repoPath string) ([]types.SensitiveFinding, error) {
	var findings []types.SensitiveFinding

	diffCmd := exec.Command("git", "diff")
	diffCmd.Dir = repoPath
	diffOutput, err := diffCmd.Output()
	if err != nil {
		return findings, fmt.Errorf("git diff failed: %w", err)
	}

	findings = append(findings, scanContent(string(diffOutput), "uncommitted changes")...)

	stagedCmd := exec.Command("git", "diff", "--cached")
	stagedCmd.Dir = repoPath
	stagedOutput, err := stagedCmd.Output()
	if err != nil {
		return findings, fmt.Errorf("git diff --cached failed: %w", err)
	}

	findings = append(findings, scanContent(string(stagedOutput), "staged changes")...)

	untrackedCmd := exec.Command("git", "ls-files", "--others", "--exclude-standard")
	untrackedCmd.Dir = repoPath
	untrackedOutput, err := untrackedCmd.Output()
	if err != nil {
		return findings, fmt.Errorf("git ls-files failed: %w", err)
	}

	untrackedFiles := strings.Split(strings.TrimSpace(string(untrackedOutput)), "\n")
	for _, file := range untrackedFiles {
		if file == "" {
			continue
		}
		fileFindings, err := scanFile(repoPath, file)
		if err == nil {
			findings = append(findings, fileFindings...)
		}
	}

	return findings, nil
}

func scanContent(content, source string) []types.SensitiveFinding {
	var findings []types.SensitiveFinding

	for patternName, pattern := range sensitivePatterns {
		matches := pattern.FindAllStringSubmatch(content, -1)
		for _, match := range matches {
			fullMatch := match[0]
			if len(match) > 2 {
				fullMatch = maskSensitiveValue(match[2])
			} else if len(match) > 1 {
				fullMatch = maskSensitiveValue(match[1])
			} else {
				fullMatch = maskSensitiveValue(fullMatch)
			}

			findings = append(findings, types.SensitiveFinding{
				File:    source,
				Pattern: patternName,
				Match:   fullMatch,
			})
		}
	}

	return findings
}

func scanFile(repoPath, filePath string) ([]types.SensitiveFinding, error) {
	var findings []types.SensitiveFinding

	cmd := exec.Command("cat", filePath)
	cmd.Dir = repoPath
	output, err := cmd.Output()
	if err != nil {
		return findings, err
	}

	content := string(output)
	for patternName, pattern := range sensitivePatterns {
		matches := pattern.FindAllStringSubmatch(content, -1)
		for _, match := range matches {
			fullMatch := match[0]
			if len(match) > 2 {
				fullMatch = maskSensitiveValue(match[2])
			} else if len(match) > 1 {
				fullMatch = maskSensitiveValue(match[1])
			} else {
				fullMatch = maskSensitiveValue(fullMatch)
			}

			findings = append(findings, types.SensitiveFinding{
				File:    filePath,
				Pattern: patternName,
				Match:   fullMatch,
			})
		}
	}

	return findings, nil
}

func maskSensitiveValue(value string) string {
	if len(value) <= 8 {
		return strings.Repeat("*", len(value))
	}
	prefix := value[:4]
	suffix := value[len(value)-4:]
	middle := strings.Repeat("*", len(value)-8)
	return prefix + middle + suffix
}

package autofix

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/enterprise/audit-repo/internal/types"
)

func RunAutoFix(audit *types.RepoAudit, config *types.AutoFixConfig) *types.AutoFixResult {
	result := &types.AutoFixResult{
		Performed: false,
	}

	if config == nil || !config.Enabled {
		return result
	}

	if audit.ProjectInfo == nil || len(audit.VulnerablePackages) == 0 {
		result.FixErrors = append(result.FixErrors, "no vulnerable packages to fix")
		return result
	}

	originalBranch, err := GetCurrentBranch(audit.Path)
	if err != nil {
		result.FixErrors = append(result.FixErrors, fmt.Sprintf("failed to get current branch: %v", err))
		return result
	}
	defer func() {
		if !config.DryRun {
			_ = CheckoutBranch(audit.Path, originalBranch)
		}
	}()

	var fixedVulns []types.VulnerablePackage
	var fixErr error

	if config.DryRun {
		fixedVulns = make([]types.VulnerablePackage, len(audit.VulnerablePackages))
		copy(fixedVulns, audit.VulnerablePackages)
		for i := range fixedVulns {
			if fixedVulns[i].FixedVersion != "" {
				fixedVulns[i].Fixed = true
			} else {
				fixedVulns[i].FixError = "no safe version available"
			}
		}
	} else if audit.ProjectInfo.PackageManager == "npm" {
		fixedVulns, fixErr = FixPackageJSON(audit.Path, audit.VulnerablePackages)
	} else if audit.ProjectInfo.PackageManager == "maven" {
		fixedVulns, fixErr = FixPomXML(audit.Path, audit.VulnerablePackages)
	} else {
		result.FixErrors = append(result.FixErrors, fmt.Sprintf("unsupported package manager: %s", audit.ProjectInfo.PackageManager))
		return result
	}

	if fixErr != nil {
		result.FixErrors = append(result.FixErrors, fixErr.Error())
		return result
	}

	fixedCount := 0
	fixedList := make([]string, 0)
	for i, v := range fixedVulns {
		audit.VulnerablePackages[i] = v
		if v.Fixed {
			fixedCount++
			fixedList = append(fixedList, fmt.Sprintf("%s: %s → %s", v.Name, v.Version, v.FixedVersion))
		} else if v.FixError != "" {
			result.FixErrors = append(result.FixErrors, fmt.Sprintf("%s: %s", v.Name, v.FixError))
		}
	}

	result.FixedCount = fixedCount

	if fixedCount == 0 {
		result.FixErrors = append(result.FixErrors, "no packages were fixed")
		return result
	}

	targetBranch := config.TargetBranch
	if targetBranch == "" {
		targetBranch = "main"
	}

	if config.DryRun {
		result.Performed = true
		return result
	}

	gitResult, err := AutoFixGitOperations(audit.Path, fixedCount, targetBranch)
	if err != nil {
		result.FixErrors = append(result.FixErrors, err.Error())
		return result
	}

	result.BranchName = gitResult.BranchName
	result.CommitHash = gitResult.CommitHash
	result.Pushed = gitResult.Pushed

	if gitResult.Error != "" {
		result.FixErrors = append(result.FixErrors, gitResult.Error)
		return result
	}

	if !gitResult.Pushed {
		result.Performed = true
		return result
	}

	if config.GitLabURL != "" && config.GitLabToken != "" {
		gitlab := NewGitLabClient(config.GitLabURL, config.GitLabToken)
		mr, err := gitlab.CreateMergeRequest(
			gitResult.RemoteURL,
			gitResult.BranchName,
			targetBranch,
			fixedCount,
			fixedList,
		)
		if err != nil {
			result.FixErrors = append(result.FixErrors, fmt.Sprintf("failed to create MR: %v", err))
			result.Performed = true
			return result
		}

		result.PRCreated = true
		result.PRURL = mr.WebURL
		result.PRNumber = mr.IID
	}

	result.Performed = true
	return result
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func GetConfigFilePath(repoPath string) string {
	return filepath.Join(repoPath, ".audit-repo.json")
}

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/enterprise/audit-repo/internal/analysis"
	"github.com/enterprise/audit-repo/internal/autofix"
	"github.com/enterprise/audit-repo/internal/deps"
	"github.com/enterprise/audit-repo/internal/gitops"
	"github.com/enterprise/audit-repo/internal/report"
	"github.com/enterprise/audit-repo/internal/scanner"
	"github.com/enterprise/audit-repo/internal/secrets"
	"github.com/enterprise/audit-repo/internal/types"
)

func main() {
	dirFlag := flag.String("dir", ".", "Directory to scan for Git repositories")
	concurrency := flag.Int("concurrency", 5, "Number of concurrent workers")
	autoFix := flag.Bool("auto-fix", false, "Automatically fix vulnerable dependencies and create PRs")
	gitlabURL := flag.String("gitlab-url", os.Getenv("GITLAB_URL"), "GitLab API URL (default: $GITLAB_URL)")
	gitlabToken := flag.String("gitlab-token", os.Getenv("GITLAB_TOKEN"), "GitLab private token (default: $GITLAB_TOKEN)")
	targetBranch := flag.String("target-branch", "main", "Target branch for merge requests")
	dryRun := flag.Bool("dry-run", false, "Show what would be fixed without making changes")
	flag.Parse()

	rootDir := *dirFlag
	if rootDir == "" {
		rootDir = "."
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	if _, err := os.Stat(absRoot); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "Error: Directory does not exist: %s\n", absRoot)
		os.Exit(1)
	}

	autoFixConfig := &types.AutoFixConfig{
		Enabled:       *autoFix,
		GitLabURL:     *gitlabURL,
		GitLabToken:   *gitlabToken,
		TargetBranch:  *targetBranch,
		DryRun:        *dryRun,
	}

	if *autoFix {
		fmt.Println("⚠️  AUTO-FIX MODE ENABLED")
		if *dryRun {
			fmt.Println("📋 DRY-RUN MODE: No changes will be made")
		}
		if *gitlabToken == "" {
			fmt.Println("ℹ️  No GitLab token provided - will fix and push but skip PR creation")
		}
		fmt.Println()
	}

	fmt.Printf("🔍 Scanning for Git repositories in: %s\n\n", absRoot)

	repos, err := scanner.FindGitRepos(absRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error scanning directory: %v\n", err)
		os.Exit(1)
	}

	if len(repos) == 0 {
		fmt.Println("No Git repositories found.")
		return
	}

	fmt.Printf("✅ Found %d Git repository(ies). Starting audit...\n\n", len(repos))

	repoAudits := make([]types.RepoAudit, len(repos))
	projects := make([]*types.ProjectInfo, len(repos))

	sem := make(chan struct{}, *concurrency)
	var wg sync.WaitGroup

	for i, repoPath := range repos {
		wg.Add(1)
		sem <- struct{}{}

		go func(idx int, path string) {
			defer wg.Done()
			defer func() { <-sem }()

			repoAudits[idx] = auditRepo(path)
			if repoAudits[idx].ProjectInfo != nil {
				projects[idx] = repoAudits[idx].ProjectInfo
			}

			status := "✓"
			if len(repoAudits[idx].Errors) > 0 ||
				len(repoAudits[idx].SensitiveFindings) > 0 ||
				len(repoAudits[idx].VulnerablePackages) > 0 ||
				repoAudits[idx].BehindMain {
				status = "✗"
			}
			fmt.Printf("  %s %s\n", status, repoAudits[idx].Name)
		}(i, repoPath)
	}

	wg.Wait()

	circularDeps := analysis.DetectCircularDependencies(projects)

	if autoFixConfig.Enabled {
		fmt.Println()
		fmt.Println("🔧 Running auto-fix on repositories with vulnerable dependencies...")
		runAutoFixes(repoAudits, autoFixConfig)
	}

	auditReport := buildReport(repoAudits, circularDeps)

	fmt.Println()
	report.PrintReport(auditReport)

	exitCode := 0
	if auditReport.TotalVulns > 0 || auditReport.TotalSecrets > 0 {
		exitCode = 1
	}
	os.Exit(exitCode)
}

func runAutoFixes(audits []types.RepoAudit, config *types.AutoFixConfig) {
	for i := range audits {
		audit := &audits[i]
		if len(audit.VulnerablePackages) == 0 || audit.ProjectInfo == nil {
			continue
		}

		vulnCount := len(audit.VulnerablePackages)
		fmt.Printf("  🔧 Fixing %s (%d vulnerable package(s))...\n", audit.Name, vulnCount)

		fixResult := autofix.RunAutoFix(audit, config)
		audit.AutoFix = fixResult

		if fixResult.Performed {
			status := "✓"
			if len(fixResult.FixErrors) > 0 {
				status = "⚠"
			}
			fmt.Printf("     %s Fixed %d/%d packages", status, fixResult.FixedCount, vulnCount)
			if fixResult.PRNumber > 0 {
				fmt.Printf(" → PR #%d created", fixResult.PRNumber)
			}
			fmt.Println()
		} else {
			fmt.Printf("     ✗ Auto-fix skipped: %s\n", fixResult.FixErrors[0])
		}
	}
}

func auditRepo(repoPath string) (audit types.RepoAudit) {
	defer func() {
		if r := recover(); r != nil {
			audit.Errors = append(audit.Errors, fmt.Sprintf("panic recovered: %v", r))
		}
	}()

	audit = types.RepoAudit{
		Path: repoPath,
		Name: filepath.Base(repoPath),
	}

	branchStatus := gitops.CheckBranchStatus(repoPath)
	audit.Branch = branchStatus.Branch
	audit.BehindMain = branchStatus.Behind
	audit.BehindCount = branchStatus.BehindCount
	audit.Errors = append(audit.Errors, branchStatus.Errors...)

	findings, err := secrets.ScanUncommittedChanges(repoPath)
	if err != nil {
		audit.Errors = append(audit.Errors, err.Error())
	} else {
		audit.SensitiveFindings = findings
	}

	projectInfo, err := tryParseDependencies(repoPath)
	if err != nil {
		audit.Errors = append(audit.Errors, err.Error())
	} else if projectInfo != nil {
		audit.ProjectInfo = projectInfo
		audit.VulnerablePackages = analysis.CheckVulnerableDependencies(projectInfo)
	}

	return audit
}

func tryParseDependencies(repoPath string) (*types.ProjectInfo, error) {
	if _, err := os.Stat(filepath.Join(repoPath, "package.json")); err == nil {
		return deps.ParsePackageJSON(repoPath)
	}

	if _, err := os.Stat(filepath.Join(repoPath, "pom.xml")); err == nil {
		return deps.ParsePomXML(repoPath)
	}

	return nil, nil
}

func buildReport(repoAudits []types.RepoAudit, circularDeps []types.CircularDep) *types.AuditReport {
	report := &types.AuditReport{
		TotalRepos:   len(repoAudits),
		Repos:        repoAudits,
		CircularDeps: circularDeps,
	}

	for _, audit := range repoAudits {
		report.TotalSecrets += len(audit.SensitiveFindings)
		report.TotalVulns += len(audit.VulnerablePackages)
		if audit.BehindMain {
			report.ReposBehind++
		}
		if audit.AutoFix != nil {
			report.TotalFixed += audit.AutoFix.FixedCount
			if audit.AutoFix.PRCreated {
				report.PRsCreated++
			}
		}
	}

	return report
}

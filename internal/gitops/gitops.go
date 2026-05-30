package gitops

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

type BranchStatus struct {
	Branch      string
	MainBranch  string
	Behind      bool
	BehindCount int
	Errors      []string
}

func CheckBranchStatus(repoPath string) BranchStatus {
	status := BranchStatus{}

	branchCmd := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD")
	branchCmd.Dir = repoPath
	branchOutput, err := branchCmd.Output()
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("Failed to get current branch: %v", err))
		return status
	}
	status.Branch = strings.TrimSpace(string(branchOutput))

	mainBranch, err := detectMainBranch(repoPath)
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("Failed to detect main branch: %v", err))
		return status
	}
	status.MainBranch = mainBranch

	if status.Branch == mainBranch {
		return status
	}

	remoteCmd := exec.Command("git", "remote", "show")
	remoteCmd.Dir = repoPath
	remoteOutput, err := remoteCmd.Output()
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("Failed to get remotes: %v", err))
		return status
	}
	remotes := strings.Fields(string(remoteOutput))
	if len(remotes) == 0 {
		status.Errors = append(status.Errors, "No git remotes configured")
		return status
	}

	remote := remotes[0]
	refSpec := fmt.Sprintf("HEAD...%s/%s", remote, mainBranch)

	revListCmd := exec.Command("git", "rev-list", "--count", refSpec)
	revListCmd.Dir = repoPath
	revListOutput, err := revListCmd.Output()
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("Failed to compare branches: %v", err))
		return status
	}

	countStr := strings.TrimSpace(string(revListOutput))
	count, err := strconv.Atoi(countStr)
	if err != nil {
		status.Errors = append(status.Errors, fmt.Sprintf("Failed to parse commit count: %v", err))
		return status
	}

	status.BehindCount = count
	status.Behind = count > 0

	return status
}

func detectMainBranch(repoPath string) (string, error) {
	cmd := exec.Command("git", "remote", "show", "origin")
	cmd.Dir = repoPath
	output, err := cmd.Output()
	if err != nil {
		return detectLocalMainBranch(repoPath)
	}

	outputStr := string(output)
	for _, line := range strings.Split(outputStr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HEAD branch:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				branch := strings.TrimSpace(parts[1])
				if branch != "" {
					return branch, nil
				}
			}
		}
	}

	return detectLocalMainBranch(repoPath)
}

func detectLocalMainBranch(repoPath string) (string, error) {
	for _, candidate := range []string{"main", "master", "trunk"} {
		cmd := exec.Command("git", "show-ref", "--verify", "--quiet", "refs/heads/"+candidate)
		cmd.Dir = repoPath
		err := cmd.Run()
		if err == nil {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("could not detect main branch")
}

package scanner

import (
	"os"
	"path/filepath"
	"strings"
)

func FindGitRepos(rootDir string) ([]string, error) {
	var repos []string

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		if !info.IsDir() {
			return nil
		}

		if info.Name() == ".git" {
			repoPath := filepath.Dir(path)
			repos = append(repos, repoPath)
			return filepath.SkipDir
		}

		if shouldSkipDir(info.Name(), path, rootDir) {
			return filepath.SkipDir
		}

		return nil
	})

	return repos, err
}

func shouldSkipDir(name, path, rootDir string) bool {
	skipDirs := map[string]bool{
		"node_modules": true,
		"target":       true,
		"dist":         true,
		"build":        true,
		"vendor":       true,
		".idea":        true,
		".vscode":      true,
		".cache":       true,
	}

	if skipDirs[name] {
		return true
	}

	rel, err := filepath.Rel(rootDir, path)
	if err != nil {
		return false
	}

	parts := strings.Split(rel, string(filepath.Separator))
	for _, p := range parts {
		if strings.HasPrefix(p, ".") && len(p) > 1 {
			return true
		}
	}

	return false
}

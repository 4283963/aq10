package types

type Dependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type ProjectInfo struct {
	Path            string
	Name            string
	PackageManager  string
	Dependencies    []Dependency
	DevDependencies []Dependency
}

type RepoAudit struct {
	Path               string
	Name               string
	Branch             string
	BehindMain         bool
	BehindCount        int
	SensitiveFindings  []SensitiveFinding
	ProjectInfo        *ProjectInfo
	VulnerablePackages []VulnerablePackage
	CircularDeps       []CircularDep
	Errors             []string
	AutoFix            *AutoFixResult
}

type SensitiveFinding struct {
	File    string
	Pattern string
	Match   string
}

type VulnerablePackage struct {
	Name         string
	Version      string
	Severity     string
	Description  string
	FixedVersion string
	Fixed        bool
	FixError     string
}

type CircularDep struct {
	Project string
	Chain   []string
}

type AutoFixResult struct {
	Performed  bool
	BranchName string
	CommitHash string
	Pushed     bool
	PRCreated  bool
	PRURL      string
	PRNumber   int
	FixErrors  []string
	FixedCount int
}

type AutoFixConfig struct {
	Enabled       bool
	GitLabURL     string
	GitLabToken   string
	TargetBranch  string
	DryRun        bool
}

type AuditReport struct {
	TotalRepos    int
	Repos         []RepoAudit
	CircularDeps  []CircularDep
	TotalVulns    int
	TotalSecrets  int
	ReposBehind   int
	TotalFixed    int
	PRsCreated    int
}

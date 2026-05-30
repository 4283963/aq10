package analysis

import (
	"strings"

	"github.com/enterprise/audit-repo/internal/types"
)

var safeVersions = map[string]string{
	"lodash":                                    "4.17.21",
	"express":                                   "4.18.2",
	"jquery":                                    "3.5.0",
	"react":                                     "16.4.2",
	"axios":                                     "0.21.2",
	"moment":                                    "2.29.4",
	"jsonwebtoken":                              "9.0.0",
	"minimist":                                  "1.2.6",
	"yargs-parser":                            "13.1.2",
	"kind-of":                                   "6.0.3",
	"set-value":                                 "3.0.2",
	"mixin-deep":                               "2.0.1",
	"handlebars":                               "4.7.7",
	"ua-parser-js":                            "0.7.33",
	"node-fetch":                                "2.6.7",
	"dot-prop":                                  "5.3.0",
	"serialize-javascript":                      "3.1.1",
	"org.apache.logging.log4j:log4j-core":         "2.17.2",
	"org.apache.struts:struts2-core":            "2.5.26",
	"com.fasterxml.jackson.core:jackson-databind": "2.9.10.8",
	"org.springframework:spring-core":                   "5.3.18",
	"org.apache.commons:commons-collections4":          "4.4",
	"org.hibernate:hibernate-core":                "5.4.33",
	"org.apache.tomcat.embed:tomcat-embed-core": "9.0.65",
	"com.google.guava:guava":                    "30.0-jre",
	"ch.qos.logback:logback-core":               "1.2.11",
}

var knownVulnerablePackages = map[string][]string{
	"lodash":                     {"4.17.20", "4.17.19", "4.17.15", "4.17.11", "4.17.4"},
	"express":                    {"4.16.3", "4.15.5", "4.14.2", "4.13.3"},
	"jquery":                     {"3.4.0", "3.3.1", "3.2.1", "2.2.4", "1.12.4"},
	"react":                      {"16.4.1", "16.3.2", "16.2.0", "15.6.2"},
	"axios":                      {"0.21.1", "0.21.0", "0.20.0", "0.19.2"},
	"moment":                     {"2.29.1", "2.28.0", "2.27.0", "2.25.3"},
	"jsonwebtoken":               {"8.5.1", "8.5.0", "8.4.0", "8.3.0"},
	"minimist":                   {"1.2.5", "1.2.4", "1.2.3", "0.2.1"},
	"yargs-parser":               {"13.1.1", "13.1.0", "12.0.0"},
	"kind-of":                    {"6.0.2", "6.0.1", "5.1.0", "4.0.0"},
	"set-value":                  {"3.0.1", "3.0.0", "2.0.0"},
	"mixin-deep":                 {"2.0.0", "1.3.1", "1.3.0"},
	"handlebars":                 {"4.7.6", "4.7.5", "4.7.3", "4.5.3"},
	"ua-parser-js":               {"0.7.22", "0.7.21", "0.7.20"},
	"node-fetch":                 {"2.6.0", "2.5.0", "2.4.0"},
	"dot-prop":                   {"5.2.0", "5.1.0", "4.2.0"},
	"serialize-javascript":       {"3.1.0", "3.0.0", "2.1.2"},
	"org.apache.logging.log4j:log4j-core":  {"2.14.1", "2.14.0", "2.13.3", "2.13.2", "2.12.1", "2.11.2"},
	"org.apache.struts:struts2-core":       {"2.5.25", "2.5.22", "2.5.20", "2.3.37"},
	"com.fasterxml.jackson.core:jackson-databind": {"2.9.10", "2.9.9", "2.9.8", "2.8.11"},
	"org.springframework:spring-core":       {"5.3.0", "5.2.0", "5.1.0", "4.3.0"},
	"org.apache.commons:commons-collections4": {"4.3", "4.2", "4.1", "4.0"},
	"org.hibernate:hibernate-core":          {"5.4.0", "5.3.0", "5.2.0"},
	"org.apache.tomcat.embed:tomcat-embed-core": {"9.0.30", "9.0.20", "8.5.50"},
	"com.google.guava:guava":                {"29.0-jre", "28.0-jre", "27.0-jre", "25.0-jre"},
	"ch.qos.logback:logback-core":           {"1.2.3", "1.2.2", "1.2.1", "1.1.11"},
}

var vulnerabilityDescriptions = map[string]string{
	"lodash":             "Prototype Pollution - CVE-2020-8203, CVE-2019-10744",
	"express":            "Path Traversal & Query Injection - CVE-2022-24999",
	"jquery":             "Prototype Pollution - CVE-2019-11358, CVE-2015-9251",
	"react":              "XSS Vulnerability - CVE-2018-6341",
	"axios":              "Server-Side Request Forgery - CVE-2021-3749",
	"moment":             "Path Traversal - CVE-2022-31129",
	"jsonwebtoken":       "Authentication Bypass - CVE-2022-23529, CVE-2019-18808",
	"minimist":           "Prototype Pollution - CVE-2020-7598",
	"handlebars":         "Remote Code Execution - CVE-2021-23369",
	"org.apache.logging.log4j:log4j-core": "Log4Shell - JNDI Injection RCE - CVE-2021-44228",
	"org.apache.struts:struts2-core":      "OGNL Expression Injection - CVE-2021-31805",
	"com.fasterxml.jackson.core:jackson-databind": "Deserialization RCE - CVE-2019-12086",
	"org.springframework:spring-core":     "Spring4Shell RCE - CVE-2022-22965",
}

func DetectCircularDependencies(projects []*types.ProjectInfo) []types.CircularDep {
	var result []types.CircularDep

	projectMap := make(map[string]*types.ProjectInfo)
	projectNames := make(map[string]string)

	for _, p := range projects {
		if p == nil {
			continue
		}
		projectMap[p.Path] = p
		if p.Name != "" {
			projectNames[p.Name] = p.Path
			shortName := extractArtifactId(p.Name)
			if shortName != p.Name {
				projectNames[shortName] = p.Path
			}
		}
	}

	adj := make(map[string][]string)

	for _, p := range projects {
		if p == nil {
			continue
		}

		allDeps := append(p.Dependencies, p.DevDependencies...)
	for _, dep := range allDeps {
		depName := extractArtifactId(dep.Name)
		if depPath, ok := projectNames[depName]; ok && depPath != p.Path {
			adj[p.Path] = append(adj[p.Path], depPath)
		} else if depPath, ok := projectNames[dep.Name]; ok && depPath != p.Path {
			adj[p.Path] = append(adj[p.Path], depPath)
		}
	}
	}

	visited := make(map[string]bool)
	recStack := make(map[string]bool)
	path := []string{}

	for _, p := range projects {
		if p == nil {
			continue
		}
		if !visited[p.Path] {
			if cycle := dfs(p.Path, adj, visited, recStack, &path, projectMap); len(cycle) > 0 {
				result = append(result, types.CircularDep{
					Project: projectMap[cycle[0]].Name,
					Chain:   getProjectNames(cycle, projectMap),
				})
			}
		}
	}

	return dedupeCircularDeps(result)
}

func dfs(node string, adj map[string][]string, visited, recStack map[string]bool, path *[]string, projectMap map[string]*types.ProjectInfo) []string {
	visited[node] = true
	recStack[node] = true
	*path = append(*path, node)

	for _, neighbor := range adj[node] {
		if !visited[neighbor] {
			if cycle := dfs(neighbor, adj, visited, recStack, path, projectMap); len(cycle) > 0 {
				return cycle
			}
		} else if recStack[neighbor] {
			cycleStart := -1
			for i, p := range *path {
				if p == neighbor {
					cycleStart = i
					break
				}
			}
			if cycleStart != -1 {
				cycle := append([]string{}, (*path)[cycleStart:]...)
				cycle = append(cycle, neighbor)
				return cycle
			}
		}
	}

	*path = (*path)[:len(*path)-1]
	recStack[node] = false
	return nil
}

func getProjectNames(paths []string, projectMap map[string]*types.ProjectInfo) []string {
	names := make([]string, len(paths))
	for i, p := range paths {
		if proj, ok := projectMap[p]; ok && proj.Name != "" {
			names[i] = proj.Name
		} else {
			parts := strings.Split(p, "/")
			names[i] = parts[len(parts)-1]
		}
	}
	return names
}

func dedupeCircularDeps(deps []types.CircularDep) []types.CircularDep {
	seen := make(map[string]bool)
	var result []types.CircularDep

	for _, dep := range deps {
		key := strings.Join(dep.Chain, "->")
		if !seen[key] {
			seen[key] = true
			result = append(result, dep)
		}
	}

	return result
}

func CheckVulnerableDependencies(project *types.ProjectInfo) []types.VulnerablePackage {
	if project == nil {
		return nil
	}

	var vulnerabilities []types.VulnerablePackage

	allDeps := append(project.Dependencies, project.DevDependencies...)

	for _, dep := range allDeps {
		pkgName := dep.Name
		version := dep.Version

		if vulnVersions, ok := knownVulnerablePackages[pkgName]; ok {
			for _, vulnVersion := range vulnVersions {
				if strings.HasPrefix(version, vulnVersion) || version == vulnVersion {
					severity := getSeverity(pkgName)
					description := vulnerabilityDescriptions[pkgName]
					if description == "" {
						description = "Known security vulnerability"
					}

					vulnerabilities = append(vulnerabilities, types.VulnerablePackage{
						Name:         pkgName,
						Version:      dep.Version,
						Severity:     severity,
						Description:  description,
						FixedVersion: safeVersions[pkgName],
					})
					break
				}
			}
		}
	}

	return vulnerabilities
}

func getSeverity(pkgName string) string {
	highSeverity := map[string]bool{
		"org.apache.logging.log4j:log4j-core": true,
		"org.apache.struts:struts2-core":      true,
		"com.fasterxml.jackson.core:jackson-databind": true,
		"org.springframework:spring-core":     true,
		"jsonwebtoken":                        true,
		"handlebars":                          true,
		"serialize-javascript":                true,
	}

	mediumSeverity := map[string]bool{
		"lodash":   true,
		"jquery":   true,
		"express":  true,
		"axios":    true,
		"minimist": true,
	}

	if highSeverity[pkgName] {
		return "CRITICAL"
	}
	if mediumSeverity[pkgName] {
		return "HIGH"
	}
	return "MEDIUM"
}

func extractArtifactId(name string) string {
	parts := strings.Split(name, ":")
	if len(parts) == 2 {
		return parts[1]
	}
	return name
}

func GetSafeVersion(pkgName string) string {
	return safeVersions[pkgName]
}

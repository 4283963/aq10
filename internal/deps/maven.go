package deps

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/enterprise/audit-repo/internal/types"
)

type MavenDependency struct {
	GroupId    string `xml:"groupId"`
	ArtifactId string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

type MavenProject struct {
	XMLName         xml.Name         `xml:"project"`
	GroupId         string           `xml:"groupId"`
	ArtifactId      string           `xml:"artifactId"`
	Name            string           `xml:"name"`
	Parent          *MavenParent     `xml:"parent"`
	Dependencies    []MavenDependency `xml:"dependencies>dependency"`
	DependencyMgmt  []MavenDependency `xml:"dependencyManagement>dependencies>dependency"`
	Properties      map[string]string `xml:"-"`
}

type MavenParent struct {
	GroupId    string `xml:"groupId"`
	ArtifactId string `xml:"artifactId"`
	Version    string `xml:"version"`
}

type propertiesCollector struct {
	Entries []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

func ParsePomXML(repoPath string) (*types.ProjectInfo, error) {
	pomPath := filepath.Join(repoPath, "pom.xml")

	data, err := os.ReadFile(pomPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read pom.xml: %w", err)
	}

	var proj MavenProject
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil, fmt.Errorf("failed to parse pom.xml: %w", err)
	}

	var propCollector propertiesCollector
	if err := xml.Unmarshal(data, &propCollector); err == nil {
		proj.Properties = make(map[string]string)
		for _, entry := range propCollector.Entries {
			proj.Properties[entry.XMLName.Local] = entry.Value
		}
	}

	projectName := proj.ArtifactId
	if proj.Name != "" {
		projectName = proj.Name
	}

	info := &types.ProjectInfo{
		Path:           repoPath,
		Name:           projectName,
		PackageManager: "maven",
	}

	allDeps := make([]MavenDependency, 0)
	allDeps = append(allDeps, proj.Dependencies...)
	allDeps = append(allDeps, proj.DependencyMgmt...)

	for _, dep := range allDeps {
		depName := fmt.Sprintf("%s:%s", dep.GroupId, dep.ArtifactId)
		depVersion := resolveProperty(dep.Version, proj.Properties)

		depObj := types.Dependency{
			Name:    depName,
			Version: depVersion,
		}

		if dep.Scope == "test" || dep.Scope == "provided" {
			info.DevDependencies = append(info.DevDependencies, depObj)
		} else {
			info.Dependencies = append(info.Dependencies, depObj)
		}
	}

	return info, nil
}

func resolveProperty(version string, props map[string]string) string {
	if version == "" {
		return version
	}

	maxIterations := 10
	for i := 0; i < maxIterations; i++ {
		if !strings.HasPrefix(version, "${") || !strings.HasSuffix(version, "}") {
			break
		}
		if len(version) < 3 {
			break
		}
		propKey := version[2 : len(version)-1]
		if resolved, ok := props[propKey]; ok && resolved != version {
			version = resolved
		} else {
			break
		}
	}

	return version
}

package report

import (
	"fmt"
	"os"
	"strings"

	"github.com/enterprise/audit-repo/internal/types"
	"golang.org/x/term"
)

const (
	colorReset     = "\033[0m"
	colorBold      = "\033[1m"
	colorRed       = "\033[31m"
	colorGreen     = "\033[32m"
	colorYellow    = "\033[33m"
	colorBlue      = "\033[34m"
	colorPurple    = "\033[35m"
	colorCyan      = "\033[36m"
	colorWhite     = "\033[37m"
	colorBgRed     = "\033[41m"
	colorBgGreen   = "\033[42m"
	colorBgYellow  = "\033[43m"
	colorBgBlue    = "\033[44m"
	colorStrike    = "\033[9m"
)

func PrintReport(report *types.AuditReport) {
	width := getTerminalWidth()
	if width < 80 {
		width = 100
	}

	printHeader("REPOSITORY AUDIT REPORT", width)
	printSummary(report, width)
	printRepoTable(report, width)

	if report.TotalSecrets > 0 {
		printSecretsSection(report, width)
	}

	if report.TotalVulns > 0 {
		printVulnerabilitiesSection(report, width)
	}

	if len(report.CircularDeps) > 0 {
		printCircularDepsSection(report, width)
	}

	if report.TotalFixed > 0 || report.PRsCreated > 0 {
		printAutoFixSection(report, width)
	}

	printErrorsSection(report, width)
	printFooter(width)
}

func getTerminalWidth() int {
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	if err != nil {
		return 120
	}
	return width
}

func printHeader(title string, width int) {
	fmt.Println()
	fmt.Println(colorBold + colorCyan + strings.Repeat("═", width) + colorReset)
	titlePad := (width - len(title) - 4) / 2
	fmt.Printf("%s%s%s%s%s\n",
		colorBold+colorCyan+"║"+colorReset,
		strings.Repeat(" ", titlePad),
		colorBold+colorPurple+title+colorReset,
		strings.Repeat(" ", width-len(title)-titlePad-2),
		colorBold+colorCyan+"║"+colorReset,
	)
	fmt.Println(colorBold + colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func printSummary(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorYellow + "📊  SUMMARY" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("─", width) + colorReset)

	stats := []struct {
		label string
		value int
		good  bool
	}{
		{"Total Repositories Scanned", report.TotalRepos, true},
		{"Repositories with Issues", report.TotalVulns + report.TotalSecrets + report.ReposBehind, false},
		{"Security Findings", report.TotalSecrets, false},
		{"Vulnerable Dependencies", report.TotalVulns, false},
		{"Repositories Behind Main", report.ReposBehind, false},
		{"Circular Dependencies", len(report.CircularDeps), false},
	}

	if report.TotalFixed > 0 || report.PRsCreated > 0 {
		stats = append(stats,
			struct {
				label string
				value int
				good  bool
			}{"Packages Auto-Fixed", report.TotalFixed, true},
			struct {
				label string
				value int
				good  bool
			}{"Pull Requests Created", report.PRsCreated, true},
		)
	}

	maxLabelLen := 0
	for _, s := range stats {
		if len(s.label) > maxLabelLen {
			maxLabelLen = len(s.label)
		}
	}

	for _, s := range stats {
		pad := maxLabelLen - len(s.label)
		status := colorGreen + "✓ OK" + colorReset
		if !s.good && s.value > 0 {
			status = colorRed + "✗ ISSUES FOUND" + colorReset
		} else if s.good {
			status = colorGreen + "✓" + colorReset
		}
		fmt.Printf("  %s%s: %s%s%3d  %s%s\n",
			colorBold+colorWhite+s.label+colorReset,
			strings.Repeat(" ", pad),
			colorBold,
			colorCyan,
			s.value,
			colorReset,
			status,
		)
	}
	fmt.Println(colorCyan + strings.Repeat("─", width) + colorReset)
	fmt.Println()
}

func printRepoTable(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorYellow + "📁  REPOSITORY STATUS" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	headers := []string{"#", "Repository", "Branch", "Status", "Secrets", "Vulns", "PM"}
	colWidths := calculateColWidths(headers, report, width)

	printTableHeader(headers, colWidths, width)

	for i, repo := range report.Repos {
		row := []string{
			fmt.Sprintf("%d", i+1),
			truncate(repo.Name, colWidths[1]-2),
			truncate(repo.Branch, colWidths[2]-2),
			getRepoStatus(repo),
			fmt.Sprintf("%d", len(repo.SensitiveFindings)),
			fmt.Sprintf("%d", len(repo.VulnerablePackages)),
			getPackageManager(repo),
		}
		printTableRow(row, colWidths, width)
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func calculateColWidths(headers []string, report *types.AuditReport, width int) []int {
	colWidths := make([]int, len(headers))
	for i, h := range headers {
		colWidths[i] = len(h) + 2
	}

	if len(headers) == 7 && headers[1] == "Repository" {
		for _, repo := range report.Repos {
			colWidths[0] = max(colWidths[0], len(fmt.Sprintf("%d", len(report.Repos)))+2)
			colWidths[1] = max(colWidths[1], len(repo.Name)+2)
			colWidths[2] = max(colWidths[2], len(repo.Branch)+2)
			statusLen := len(getRepoStatus(repo))
			colWidths[3] = max(colWidths[3], statusLen+2)
			colWidths[6] = max(colWidths[6], len(getPackageManager(repo))+2)
		}

		totalFixed := colWidths[0] + colWidths[3] + colWidths[4] + colWidths[5] + colWidths[6]
		remaining := width - totalFixed - (len(headers) + 1)
		if remaining > 0 {
			colWidths[1] = max(colWidths[1], remaining*3/5)
			colWidths[2] = max(colWidths[2], remaining*2/5)
		}
	}

	return colWidths
}

func printTableHeader(headers []string, widths []int, width int) {
	row := ""
	for i, h := range headers {
		row += fmt.Sprintf("%s%s%s%s",
			colorCyan+"│"+colorReset,
			colorBold+colorBlue,
			centerText(h, widths[i]-2),
			colorReset,
		)
	}
	row += colorCyan + "│" + colorReset
	fmt.Println(row)

	sep := colorCyan + "├"
	for i, w := range widths {
		sep += strings.Repeat("─", w)
		if i < len(widths)-1 {
			sep += "┼"
		}
	}
	sep += "┤" + colorReset
	fmt.Println(sep)
}

func printTableRow(cells []string, widths []int, width int) {
	row := ""
	for i, cell := range cells {
		coloredCell := cell
		if i == 3 && strings.Contains(cell, "✗") {
			coloredCell = colorRed + cell + colorReset
		} else if i == 3 && strings.Contains(cell, "✓") {
			coloredCell = colorGreen + cell + colorReset
		}
		row += fmt.Sprintf("%s %-*s ",
			colorCyan+"│"+colorReset,
			widths[i]-2,
			coloredCell,
		)
	}
	row += colorCyan + "│" + colorReset
	fmt.Println(row)
}

func getRepoStatus(repo types.RepoAudit) string {
	issues := 0
	if len(repo.SensitiveFindings) > 0 {
		issues += len(repo.SensitiveFindings)
	}
	if len(repo.VulnerablePackages) > 0 {
		issues += len(repo.VulnerablePackages)
	}
	if repo.BehindMain {
		issues++
	}
	if len(repo.Errors) > 0 {
		issues += len(repo.Errors)
	}

	if issues > 0 {
		return fmt.Sprintf("✗ %d issue(s)", issues)
	}
	return "✓ OK"
}

func getPackageManager(repo types.RepoAudit) string {
	if repo.ProjectInfo != nil {
		return repo.ProjectInfo.PackageManager
	}
	return "-"
}

func printSecretsSection(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorRed + "🔒  SENSITIVE CREDENTIALS FOUND" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	headers := []string{"Repository", "File", "Type", "Match"}
	colWidths := []int{30, 25, 20, 25}
	remaining := width - (colWidths[0] + colWidths[1] + colWidths[2] + colWidths[3]) - 5
	if remaining > 0 {
		colWidths[3] += remaining
	}

	printTableHeader(headers, colWidths, width)

	for _, repo := range report.Repos {
		for _, finding := range repo.SensitiveFindings {
			row := []string{
				truncate(repo.Name, colWidths[0]-2),
				truncate(finding.File, colWidths[1]-2),
				colorRed + finding.Pattern + colorReset,
				finding.Match,
			}
			printTableRow(row, colWidths, width)
		}
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func printVulnerabilitiesSection(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorBgRed + colorWhite + " ⚠️  VULNERABLE DEPENDENCIES " + colorReset)
	fmt.Println()
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	headers := []string{"Repository", "Package", "Version", "Fixed →", "Severity", "Description"}
	colWidths := []int{20, 25, 12, 12, 12, 30}
	total := colWidths[0] + colWidths[1] + colWidths[2] + colWidths[3] + colWidths[4] + colWidths[5] + 7
	if total < width {
		colWidths[5] += width - total
	}

	printTableHeader(headers, colWidths, width)

	for _, repo := range report.Repos {
		for _, vuln := range repo.VulnerablePackages {
			severityColor := colorYellow
			switch vuln.Severity {
			case "CRITICAL":
				severityColor = colorRed + colorBold
			case "HIGH":
				severityColor = colorRed
			case "MEDIUM":
				severityColor = colorYellow
			}

			versionStr := vuln.Version
			fixedStr := "-"
			if vuln.Fixed {
				versionStr = colorStrikethrough(vuln.Version)
				fixedStr = colorGreen + vuln.FixedVersion + colorReset
			}

			row := []string{
				truncate(repo.Name, colWidths[0]-2),
				truncate(vuln.Name, colWidths[1]-2),
				versionStr,
				fixedStr,
				severityColor + vuln.Severity + colorReset,
				truncate(vuln.Description, colWidths[5]-2),
			}
			printTableRow(row, colWidths, width)
		}
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func printCircularDepsSection(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorYellow + "🔄  CIRCULAR DEPENDENCIES" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	headers := []string{"#", "Project", "Dependency Chain"}
	colWidths := []int{5, 30, width - 35 - 5}

	printTableHeader(headers, colWidths, width)

	for i, cd := range report.CircularDeps {
		chain := strings.Join(cd.Chain, " → ")
		row := []string{
			fmt.Sprintf("%d", i+1),
			truncate(cd.Project, colWidths[1]-2),
			colorPurple + truncate(chain, colWidths[2]-2) + colorReset,
		}
		printTableRow(row, colWidths, width)
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func printErrorsSection(report *types.AuditReport, width int) {
	hasErrors := false
	for _, repo := range report.Repos {
		if len(repo.Errors) > 0 {
			hasErrors = true
			break
		}
	}

	if !hasErrors {
		return
	}

	fmt.Println(colorBold + colorRed + "⚠️  ERRORS" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	for _, repo := range report.Repos {
		for _, err := range repo.Errors {
			fmt.Printf("  %s%s%s: %s\n",
				colorRed+"●"+colorReset,
				colorBold,
				repo.Name,
				colorReset+err,
			)
		}
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func printFooter(width int) {
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Printf("%s%s%s\n",
		colorBold+colorCyan+"║"+colorReset,
		centerText("Scan complete. Review findings above and take action.", width-2),
		colorBold+colorCyan+"║"+colorReset,
	)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)
	fmt.Println()
}

func centerText(s string, width int) string {
	if len(s) >= width {
		return s
	}
	pad := (width - len(s)) / 2
	return strings.Repeat(" ", pad) + s + strings.Repeat(" ", width-len(s)-pad)
}

func truncate(s string, maxLen int) string {
	if maxLen <= 3 {
		return s
	}
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func printAutoFixSection(report *types.AuditReport, width int) {
	fmt.Println(colorBold + colorGreen + "🔧  AUTO-FIX RESULTS" + colorReset)
	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	headers := []string{"Repository", "Fixed", "Branch", "Commit", "PR", "Status"}
	colWidths := []int{25, 8, 30, 12, 10, 25}
	total := colWidths[0] + colWidths[1] + colWidths[2] + colWidths[3] + colWidths[4] + colWidths[5] + 7
	if total < width {
		colWidths[2] += width - total
	}

	printTableHeader(headers, colWidths, width)

	for _, repo := range report.Repos {
		if repo.AutoFix == nil || !repo.AutoFix.Performed {
			continue
		}

		fix := repo.AutoFix
		prInfo := "-"
		if fix.PRNumber > 0 {
			prInfo = fmt.Sprintf("#%d", fix.PRNumber)
		}

		status := "✓ Success"
		statusColor := colorGreen
		if len(fix.FixErrors) > 0 {
			status = "⚠ Partial"
			statusColor = colorYellow
		}
		if !fix.Pushed {
			status = "Local only"
			statusColor = colorBlue
		}

		commit := fix.CommitHash
		if len(commit) > 8 {
			commit = commit[:8]
		}

		branchName := fix.BranchName
		if len(branchName) > colWidths[2]-2 {
			branchName = branchName[:colWidths[2]-5] + "..."
		}

		row := []string{
			truncate(repo.Name, colWidths[0]-2),
			fmt.Sprintf("%d", fix.FixedCount),
			branchName,
			commit,
			prInfo,
			statusColor + status + colorReset,
		}
		printTableRow(row, colWidths, width)
	}

	fmt.Println(colorCyan + strings.Repeat("═", width) + colorReset)

	for _, repo := range report.Repos {
		if repo.AutoFix == nil || !repo.AutoFix.Performed {
			continue
		}
		fix := repo.AutoFix
		if fix.PRURL != "" {
			fmt.Printf("  %s%s%s: %s\n",
				colorBold+colorBlue+"🔗 "+repo.Name+colorReset,
				colorCyan+" PR #"+colorReset,
				colorBold,
				fix.PRURL+colorReset,
			)
		}
		if len(fix.FixErrors) > 0 {
			for _, err := range fix.FixErrors {
				fmt.Printf("  %s %s: %s\n",
					colorYellow+"⚠"+colorReset,
					repo.Name,
					err,
				)
			}
		}
	}

	fmt.Println()
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func colorStrikethrough(s string) string {
	return colorStrike + s + colorReset
}

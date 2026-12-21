package dashboard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDashboardAssetsHaveNoUnsafeDOMSinks enforces ADR-063 §7 and its test 9:
// the console renders attacker-chosen values (workload names, log lines,
// provider names), so every DOM write must go through textContent, never a
// markup or code-evaluating sink. A match here is an XSS waiting for a value.
// Comment-only lines are skipped so that a note about the rule does not trip it.
func TestDashboardAssetsHaveNoUnsafeDOMSinks(t *testing.T) {
	forbidden := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"eval(",
		"new Function",
	}
	var files []string
	for _, pattern := range []string{"assets/*.js", "assets/*.html"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		t.Fatal("no dashboard assets found")
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for lineNumber, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "<!--") {
				continue
			}
			for _, sink := range forbidden {
				if strings.Contains(line, sink) {
					t.Errorf("%s:%d uses %q: render attacker-controlled values with textContent only (ADR-063 §7)", file, lineNumber+1, sink)
				}
			}
		}
	}
}

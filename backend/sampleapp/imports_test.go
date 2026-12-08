package sampleapp

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The sample app shows what any app has to do, so it may use nothing of Guardian's: only the standard
// library and a JWT library.
//
// Covers: M13
func TestTheSampleAppImportsNothingOfGuardians(t *testing.T) {
	for _, dir := range []string{".", "../cmd/sampleapp"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), f, src, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range parsed.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				first := strings.SplitN(path, "/", 2)[0]
				std := !strings.Contains(first, ".") && first != "guardian"
				allowed := std || path == "github.com/golang-jwt/jwt/v5" || path == "guardian/sampleapp" && dir != "."
				if !allowed {
					t.Errorf("%s imports %s", f, path)
				}
			}
		}
	}
}

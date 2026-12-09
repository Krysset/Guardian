package fault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	codeRe = regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`)
	// An API field or route in a message for people: snake_case words, or a path.
	internalRe = regexp.MustCompile(`\b[a-z]+_[a-z_]+\b|/api/|\bPOST\b|\bGET\b|\bPUT\b`)
)

// The catalogue follows its own rules (catalogue.go): stable snake_case codes, each with one status, and
// messages for people that end with a full stop and name no API field, route or internal.
//
// Covers: P9
func TestCatalogue(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "catalogue.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	statusOf := map[string]string{} // code -> status: a client branching on the code alone gets one meaning
	ast.Inspect(f, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok || len(spec.Values) != 1 {
			return true
		}
		lit, ok := spec.Values[0].(*ast.CompositeLit)
		if !ok || len(lit.Elts) != 3 {
			return true
		}
		if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "Reason" {
			return true
		}
		name := spec.Names[0].Name
		n++
		code, _ := strconv.Unquote(lit.Elts[0].(*ast.BasicLit).Value)
		msg := ""
		switch m := lit.Elts[2].(type) {
		case *ast.BasicLit:
			msg, _ = strconv.Unquote(m.Value)
		case *ast.BinaryExpr: // a long message split with +
			for _, part := range []ast.Expr{m.X, m.Y} {
				s, _ := strconv.Unquote(part.(*ast.BasicLit).Value)
				msg += s
			}
		}
		status := lit.Elts[1].(*ast.SelectorExpr).Sel.Name
		if prev, ok := statusOf[code]; ok && prev != status {
			t.Errorf("%s: code %q has status %s here and %s elsewhere: give it a code of its own", name, code, status, prev)
		}
		statusOf[code] = status
		switch {
		case !codeRe.MatchString(code):
			t.Errorf("%s: code %q is not snake_case", name, code)
		case !strings.HasPrefix(status, "Status") || status == "StatusOK":
			t.Errorf("%s: status %s", name, status)
		case msg == "" || !strings.HasSuffix(msg, ".") || strings.ToUpper(msg[:1]) != msg[:1]:
			t.Errorf("%s: message %q must be a sentence", name, msg)
		case internalRe.MatchString(msg):
			t.Errorf("%s: message %q names an API field or route: that belongs in a Problem's Detail", name, msg)
		}
		return true
	})
	if n < 50 {
		t.Errorf("found %d reasons: is the test still reading the catalogue?", n)
	}
}

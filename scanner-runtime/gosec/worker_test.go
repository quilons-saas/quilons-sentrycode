package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func native(t *testing.T, root string, paths []string, errs bool, issue bool) ([]byte, []byte, int) {
	t.Helper()
	issues := []map[string]any{}
	if issue {
		issues = append(issues, map[string]any{"rule_id": "G401", "file": filepath.Join(root, paths[0]), "line": "1", "column": "1", "severity": "MEDIUM", "confidence": "HIGH", "cwe": map[string]string{"id": "328"}, "code": "DO_NOT_EXPORT_SECRET"})
	}
	ge := map[string]any{}
	if errs {
		ge["x"] = []string{"secret diagnostic"}
	}
	b, _ := json.Marshal(map[string]any{"Golang errors": ge, "Issues": issues, "Stats": map[string]int{"files": len(paths), "found": len(issues)}, "GosecVersion": version})
	l := ""
	for _, p := range paths {
		l += "[gosec] 2026/11/28 10:45:02 Checking file: " + filepath.Join(root, p) + "\n"
	}
	exit := 0
	if issue || errs {
		exit = 1
	}
	return b, []byte(l), exit
}
func fixture(t *testing.T) (string, map[string]*fileResult) {
	t.Helper()
	r := t.TempDir()
	os.WriteFile(filepath.Join(r, "go.mod"), []byte("module example.invalid/test\n"), 0600)
	for _, n := range []string{"a.go", "b.go"} {
		os.WriteFile(filepath.Join(r, n), []byte("package test\n"), 0600)
	}
	f, _, e := collect(r)
	if e != nil {
		t.Fatal(e)
	}
	return r, f
}
func TestTraceComplete(t *testing.T) {
	r, f := fixture(t)
	b, l, c := native(t, r, []string{"a.go", "b.go"}, false, true)
	v, ok, e := applyNative(r, ".", f, b, l, c)
	if e != nil || !ok || len(v) != 1 || f["a.go"].State != "analyzed" || f["b.go"].State != "analyzed" {
		t.Fatal(v, ok, e)
	}
	s, _ := json.Marshal(v)
	if strings.Contains(string(s), "SECRET") {
		t.Fatal("raw content")
	}
}
func TestOmittedInput(t *testing.T) {
	r, f := fixture(t)
	b, l, c := native(t, r, []string{"a.go"}, false, true)
	v, ok, e := applyNative(r, ".", f, b, l, c)
	if e != nil || ok || len(v) != 1 || f["a.go"].State != "analyzed" || f["b.go"].State != "unsupported" {
		t.Fatal(v, ok, e)
	}
}
func TestErrors(t *testing.T) {
	r, f := fixture(t)
	b, l, c := native(t, r, []string{"a.go", "b.go"}, true, false)
	_, ok, e := applyNative(r, ".", f, b, l, c)
	if e != nil || ok || f["a.go"].State != "failed" {
		t.Fatal(ok, e)
	}
}
func TestForeignTrace(t *testing.T) {
	r, f := fixture(t)
	b, l, c := native(t, r, []string{"other.go"}, false, false)
	_, _, e := applyNative(r, ".", f, b, l, c)
	if e == nil {
		t.Fatal("accepted foreign trace")
	}
}
func TestMissingTrace(t *testing.T) {
	r, f := fixture(t)
	b, _, c := native(t, r, []string{"a.go", "b.go"}, false, false)
	_, ok, e := applyNative(r, ".", f, b, nil, c)
	if e != nil || ok {
		t.Fatal(ok, e)
	}
}
func TestNestedModules(t *testing.T) {
	r, _ := fixture(t)
	os.Mkdir(filepath.Join(r, "child"), 0700)
	os.WriteFile(filepath.Join(r, "child", "go.mod"), []byte("module example.invalid/child\n"), 0600)
	os.WriteFile(filepath.Join(r, "child", "c.go"), []byte("package child\n"), 0600)
	f, m, e := collect(r)
	if e != nil || len(m) != 2 || f["child/c.go"].module != "child" || f["a.go"].module != "." {
		t.Fatal(m, e)
	}
}
func TestBadExit(t *testing.T) {
	r, f := fixture(t)
	b, l, _ := native(t, r, []string{"a.go", "b.go"}, false, true)
	_, _, e := applyNative(r, ".", f, b, l, 0)
	if e == nil {
		t.Fatal("findings with clean exit accepted")
	}
}
func TestArchivedRealOutputs(t *testing.T) {
	for _, n := range []string{"vulnerable", "corrected", "suppressed", "malformed", "missing-module"} {
		t.Run(n, func(t *testing.T) {
			r := "/work/fixtures/" + n
			files := map[string]*fileResult{"main.go": {Path: "main.go", State: "unsupported", module: ".", lines: 20}}
			b, e := os.ReadFile("replay-" + n + ".json")
			if e != nil {
				t.Fatal(e)
			}
			l, e := os.ReadFile("replay-" + n + ".log")
			if e != nil {
				t.Fatal(e)
			}
			c := 1
			if n == "corrected" {
				c = 0
			}
			f, ok, e := applyNative(r, ".", files, b, l, c)
			if e != nil {
				t.Fatal(e)
			}
			expected := n != "malformed" && n != "missing-module"
			if ok != expected {
				t.Fatal(ok, expected)
			}
			if (n == "vulnerable" || n == "suppressed") && len(f) != 2 {
				t.Fatal(f)
			}
		})
	}
}
func TestLocationDirectiveCannotBecomeComplete(t *testing.T) {
	r, f := fixture(t)
	f["a.go"].locationDirective = true
	b, l, c := native(t, r, []string{"a.go", "b.go"}, false, false)
	_, ok, e := applyNative(r, ".", f, b, l, c)
	if e != nil || ok || f["a.go"].State == "analyzed" {
		t.Fatal(ok, e)
	}
}

func TestExplicitModulePackagePlan(t *testing.T) {
	r, _ := fixture(t)
	for _, d := range []string{"child", "child/pkg", "pkg", "vendor/x", "dots..."} {
		if e := os.MkdirAll(filepath.Join(r, d), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(r, d, "c.go"), []byte("package test\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(r, "child", "go.mod"), []byte("module example.invalid/child\n"), 0600); e != nil {
		t.Fatal(e)
	}
	f, _, e := collect(r)
	if e != nil {
		t.Fatal(e)
	}
	root, ok := packageArgs(r, ".", f)
	if !ok || strings.Join(root, "|") != strings.Join([]string{r, filepath.Join(r, "pkg")}, "|") {
		t.Fatal(root, ok)
	}
	child, ok := packageArgs(r, "child", f)
	if !ok || strings.Join(child, "|") != strings.Join([]string{filepath.Join(r, "child"), filepath.Join(r, "child/pkg")}, "|") {
		t.Fatal(child, ok)
	}
	// Deliberately replay the cross-module trace: never accept it as coverage.
	b, l, c := native(t, r, []string{"a.go", "child/c.go"}, false, false)
	if _, _, e = applyNative(r, ".", f, b, l, c); e == nil {
		t.Fatal("foreign module accepted")
	}
	if f["a.go"].State == "analyzed" {
		t.Fatal("invalid trace credited")
	}
}
func TestExplicitPackagePlanArgumentBound(t *testing.T) {
	f := map[string]*fileResult{}
	for i := 0; i < 100; i++ {
		p := strings.Repeat("a", 800) + string(rune(0x100+i)) + "/x.go"
		f[p] = &fileResult{module: "."}
	}
	if _, ok := packageArgs("/input", ".", f); ok {
		t.Fatal("oversized argument plan accepted")
	}
}
func TestNestedIndependentReports(t *testing.T) {
	r, _ := fixture(t)
	if e := os.Mkdir(filepath.Join(r, "child"), 0700); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(r, "child", "go.mod"), []byte("module example.invalid/child\n"), 0600)
	os.WriteFile(filepath.Join(r, "child", "c.go"), []byte("package child\n"), 0600)
	f, _, e := collect(r)
	if e != nil {
		t.Fatal(e)
	}
	b, l, c := native(t, r, []string{"a.go", "b.go"}, false, false)
	if v, ok, e := applyNative(r, ".", f, b, l, c); !ok || e != nil || len(v) != 0 {
		t.Fatal(ok, e, v)
	}
	b, l, c = native(t, r, []string{"child/c.go"}, false, true)
	if v, ok, e := applyNative(r, "child", f, b, l, c); !ok || e != nil || len(v) != 1 {
		t.Fatal(ok, e, v)
	}
	for _, x := range f {
		if x.State != "analyzed" {
			t.Fatal(x)
		}
	}
}

package main

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestDiagnosticTypes(t *testing.T) {
	cases := []struct{ rule, raw, want string }{
		{"core.NullDereference", "Dereference of null pointer", "null-dereference"},
		{"core.DivideZero", "Division by zero", "divide-by-zero"},
		{"unix.Malloc", "Use-after-free", "use-after-free"},
		{"unix.Malloc", "Double free", "double-free"},
		{"unix.Malloc", "Memory leak", "memory-leak"},
		{"cplusplus.NewDelete", "Use-after-free", "use-after-free"},
		{"cplusplus.NewDelete", "Double free", "double-free"},
		{"core.StackAddressEscape", "Return of address to stack-allocated memory", "stack-address-escape"},
		{"core.uninitialized.Branch", "Branch condition evaluates to a garbage value", "uninitialized-branch"},
		{"security.insecureAPI.gets", "Potential buffer overflow in call to 'gets'", "unbounded-input"},
		{"security.insecureAPI.strcpy", "Potential insecure memory buffer bounds restriction in call 'strcpy'", "unbounded-string-copy"},
		{"security.insecureAPI.DeprecatedOrUnsafeBufferHandling", "Potential insecure memory buffer bounds restriction in call 'sprintf'", "unbounded-formatted-output"},
		{"unix.Malloc", "unrecognized secret-looking value", "unknown"}, {"other.checker", "Use-after-free", "unknown"}, {"core.NullDereference", "Memory leak", "unknown"}}
	for _, c := range cases {
		if diagnosticType(c.rule, c.raw) != c.want {
			t.Fatal(c.rule, c.want)
		}
	}
	if diagnosticType("unix.Malloc", nil) != "unknown" {
		t.Fatal("nil type")
	}
}
func TestPinnedDiagnosticTypes(t *testing.T) {
	h := os.Getenv("CLANG_HEADER_PROOF")
	if h == "" {
		t.Skip("pinned private headers required")
	}
	bin := os.Getenv("CLANG_TEST_BINARY")
	res := os.Getenv("CLANG_TEST_RESOURCE")
	hash, e := digest(bin)
	if e != nil {
		t.Fatal(e)
	}
	var fixtures []struct {
		Id    string
		Files map[string]string
	}
	b, e := os.ReadFile(os.Getenv("CLANG_QUAL_FIXTURES"))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &fixtures); e != nil {
		t.Fatal(e)
	}
	wants := map[string][2]string{
		"null-bad":                 {"core.NullDereference", "null-dereference"},
		"divide-bad":               {"core.DivideZero", "divide-by-zero"},
		"use-after-free-bad":       {"unix.Malloc", "use-after-free"},
		"double-free-bad":          {"unix.Malloc", "double-free"},
		"leak-bad":                 {"unix.Malloc", "memory-leak"},
		"cpp-use-after-delete-bad": {"cplusplus.NewDelete", "use-after-free"},
		"cpp-double-delete-bad":    {"cplusplus.NewDelete", "double-free"},
		"stack-address-bad":        {"core.StackAddressEscape", "stack-address-escape"},
		"uninitialized-bad":        {"core.uninitialized.Branch", "uninitialized-branch"},
		"c-gets-bad":               {"security.insecureAPI.gets", "unbounded-input"},
		"c-strcpy-bad":             {"security.insecureAPI.strcpy", "unbounded-string-copy"},
		"c-sprintf-bad":            {"security.insecureAPI.DeprecatedOrUnsafeBufferHandling", "unbounded-formatted-output"},
	}
	n := 0
	for _, f := range fixtures {
		want, ok := wants[f.Id]
		if !ok {
			continue
		}
		n++
		t.Run(f.Id, func(t *testing.T) {
			root := t.TempDir()
			for p, s := range f.Files {
				put(t, root, p, s)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			r, e := scan(ctx, bin, res, root, hash, "target", h)
			if e != nil || !r.Complete {
				t.Fatal(r, e)
			}
			for _, d := range r.Findings {
				if d.Rule == want[0] && d.DiagnosticType == want[1] {
					return
				}
			}
			t.Fatal("native subtype not preserved", r.Findings)
		})
	}
	if n != len(wants) {
		t.Fatal("missing fixtures", n)
	}
}

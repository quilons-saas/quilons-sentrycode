package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root, p, s string) {
	t.Helper()
	p = filepath.Join(root, p)
	if e := os.MkdirAll(filepath.Dir(p), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte(s), 0644); e != nil {
		t.Fatal(e)
	}
}
func db(t *testing.T, root string, e []entry) {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, "compile_commands.json", string(b))
}
func normal(p string) entry {
	return entry{Directory: ".", File: p, Arguments: []string{"clang", "-c", p, "-o", "out.o"}}
}
func TestTokens(t *testing.T) {
	v, e := tokenize(`clang -I"dir with space" -D'FLAG=1' -c main.c`)
	if e != nil || len(v) != 5 || v[1] != "-Idir with space" || v[2] != "-DFLAG=1" {
		t.Fatal(v, e)
	}
	for _, s := range []string{`clang a.c; touch bad`, `clang $(touch bad)`, "clang `touch bad`", `clang a.c | bash`, `clang "unterminated`} {
		if _, e := tokenize(s); e == nil {
			t.Fatal("accepted shell syntax", s)
		}
	}
}
func TestRejectedOptions(t *testing.T) {
	r := t.TempDir()
	put(t, r, "main.c", "int f(void){return 0;}")
	for _, args := range [][]string{{"-Xclang", "-load", "evil.so"}, {"-fplugin=evil.so"}, {"@args.rsp"}, {"-I", "/etc"}, {"-include", "../x.h"}, {"-B/usr/bin"}, {"-Wl,-foo"}, {"-fmodules"}, {"-target", "arm"}} {
		x := normal("main.c")
		x.Arguments = append(x.Arguments, args...)
		if _, e := prepare(r, filepath.Join(r, "compile_commands.json"), x); e == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
func TestLocalAnalyzer(t *testing.T) {
	bin := os.Getenv("CLANG_TEST_BINARY")
	if bin == "" {
		var e error
		bin, e = exec.LookPath("clang")
		if e != nil {
			t.Skip("no local clang")
		}
	}
	res := os.Getenv("CLANG_TEST_RESOURCE")
	if res == "" {
		b, e := exec.Command(bin, "-print-resource-dir").Output()
		if e != nil {
			t.Fatal(e)
		}
		res = strings.TrimSpace(string(b))
	}
	h, e := digest(bin)
	if e != nil {
		t.Fatal(e)
	}
	vuln := "int f(int *p) { if (!p) return *p; return 0; }\n"
	clean := "int f(int *p) { if (!p) return 0; return *p; }\n"
	cases := []struct {
		name           string
		files          map[string]string
		entries        []entry
		complete, find bool
		state          string
	}{
		{"vulnerable-c", map[string]string{"a.c": vuln}, []entry{normal("a.c")}, true, true, "analyzed"},
		{"clean-c", map[string]string{"a.c": clean}, []entry{normal("a.c")}, true, false, "analyzed"},
		{"vulnerable-cpp", map[string]string{"a.cpp": vuln}, []entry{normal("a.cpp")}, true, true, "analyzed"},
		{"clean-cpp", map[string]string{"a.cpp": clean}, []entry{normal("a.cpp")}, true, false, "analyzed"},
		{"missing-header", map[string]string{"a.c": "#include \"missing.h\"\n"}, []entry{normal("a.c")}, false, false, "failed"},
		{"missing-db", map[string]string{"a.c": clean}, nil, false, false, "unsupported"},
		{"missing-entry", map[string]string{"a.c": clean, "b.c": clean}, []entry{normal("a.c")}, false, false, "analyzed"},
		{"included-header", map[string]string{"a.c": "#include \"inc.h\"\nint f(void){return g();}\n", "inc.h": "static int g(void){return 0;}\n"}, []entry{normal("a.c")}, true, false, "analyzed"},
		{"unseen-header", map[string]string{"a.c": clean, "unused.h": "int unused(void);\n"}, []entry{normal("a.c")}, false, false, "analyzed"},
		{"invalid-syntax", map[string]string{"a.c": "invalid syntax\n"}, []entry{normal("a.c")}, false, false, "failed"},
		{"multiple-contexts", map[string]string{"a.c": clean}, []entry{normal("a.c"), normal("a.c")}, true, false, "analyzed"},
		{"one-context-fails", map[string]string{"a.c": clean}, []entry{normal("a.c"), {Directory: ".", File: "a.c", Arguments: []string{"clang", "-fplugin=bad.so", "-c", "a.c"}}}, false, false, "failed"},
		{"command-field", map[string]string{"a.c": clean}, []entry{{Directory: ".", File: "a.c", Command: "clang -c a.c -o a.o"}}, true, false, "analyzed"},
		{"empty", map[string]string{}, []entry{}, false, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := t.TempDir()
			for p, s := range c.files {
				put(t, r, p, s)
			}
			if c.entries != nil {
				db(t, r, c.entries)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			got, e := scan(ctx, bin, res, r, h, "test")
			if e != nil {
				t.Fatal(e)
			}
			if got.Complete != c.complete || (len(got.Findings) > 0) != c.find || len(got.Files) != len(c.files) {
				t.Fatalf("unexpected result %+v", got)
			}
			if c.state != "" && got.Files[0].State != c.state {
				t.Fatal(got.Files)
			}
			if c.find && got.Findings[0].Rule != "core.NullDereference" {
				t.Fatal(got.Findings)
			}
			if c.name == "included-header" && got.Files[1].State != "included" {
				t.Fatal(got.Files)
			}
		})
	}
}

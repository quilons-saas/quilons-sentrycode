package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlledDependencyBoundary(t *testing.T) {
	root := t.TempDir()
	h := t.TempDir()
	put(t, root, "a.c", "int f(void){return 0;}")
	put(t, h, "allowed.h", "#define OK 1")
	inv, _, err := inventory(root)
	if err != nil {
		t.Fatal(err)
	}
	dep := func(p string) error {
		_, e := depPaths([]byte("proof: "+filepath.Join(root, "a.c")+" "+p), root, root, "/not-a-resource", inv, h)
		return e
	}
	if e := dep(filepath.Join(h, "allowed.h")); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"/usr/include/stdlib.h", h + "/missing.h", h + "/../outside.h", h + "-other/allowed.h"} {
		if dep(p) == nil {
			t.Fatalf("accepted outside or missing path %s", p)
		}
	}
	if err := os.Symlink(filepath.Join(root, "a.c"), filepath.Join(h, "link.h")); err != nil {
		t.Fatal(err)
	}
	if dep(filepath.Join(h, "link.h")) == nil {
		t.Fatal("symlink accepted")
	}
}
func TestControlledHeaderScan(t *testing.T) {
	h := os.Getenv("CLANG_HEADER_PROOF")
	if h == "" {
		t.Skip("exact header tree not available")
	}
	bin := os.Getenv("CLANG_TEST_BINARY")
	if bin == "" {
		t.Fatal("missing binary")
	}
	res := os.Getenv("CLANG_TEST_RESOURCE")
	if res == "" {
		t.Fatal("missing resource")
	}
	hash, e := digest(bin)
	if e != nil {
		t.Fatal(e)
	}
	cases := []struct {
		name, ext, code string
		complete, find  bool
	}{
		{"c-stdlib", "c", "#include <stdlib.h>\nint probe(void){return EXIT_SUCCESS;}\n", true, false},
		{"c-stdio-string", "c", "#include <stdio.h>\n#include <string.h>\n#include <stdint.h>\nsize_t f(const char *p){return strlen(p);}\n", true, false},
		{"cpp-vector", "cpp", "#include <vector>\nint f(){std::vector<int> v{1,2};return v[0];}\n", true, false},
		{"cpp-string-memory", "cpp", "#include <string>\n#include <memory>\n#include <algorithm>\nint f(){std::string s=\"ok\";return (int)s.size();}\n", true, false},
		{"c-standard-bad", "c", "#include <stdlib.h>\nint f(int *p){if (!p) return *p; return EXIT_SUCCESS;}\n", true, true},
		{"cpp-standard-bad", "cpp", "#include <vector>\nint f(int *p){std::vector<int> v{1,2};if (!p) return *p;return v[0];}\n", true, true},
		{"missing-sdk", "c", "#include <quilons_missing_sdk.h>\nint f(void){return 0;}\n", false, false},
		{"excluded-kernel-headers", "c", "#include <linux/version.h>\nint f(void){return 0;}\n", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			name := "probe." + c.ext
			put(t, root, name, c.code)
			db(t, root, []entry{normal(name)})
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			r, e := scan(ctx, bin, res, root, hash, "header-proof", h)
			if e != nil {
				t.Fatal(e)
			}
			if r.Complete != c.complete || (len(r.Findings) > 0) != c.find || len(r.Files) != 1 {
				t.Fatalf("unexpected report %+v", r)
			}
			if c.find && r.Findings[0].Rule != "core.NullDereference" {
				t.Fatal(r.Findings)
			}
			t.Logf("complete=%t findings=%d", r.Complete, len(r.Findings))
		})
	}
}

// Synthetic private header tree exercises actual compiler search order without host system headers.
func TestPrivateHeaderSearchOrder(t *testing.T) {
	bin, e := exec.LookPath("clang")
	if e != nil {
		t.Skip("local clang unavailable")
	}
	if b := os.Getenv("CLANG_TEST_BINARY"); b != "" {
		bin = b
	}
	raw, e := exec.Command(bin, "-print-resource-dir").Output()
	if e != nil {
		t.Fatal(e)
	}
	res := strings.TrimSpace(string(raw))
	if x := os.Getenv("CLANG_TEST_RESOURCE"); x != "" {
		res = x
	}
	hash, e := digest(bin)
	if e != nil {
		t.Fatal(e)
	}
	h := t.TempDir()
	root := t.TempDir()
	put(t, h, "proof.h", "#define VALUE 1\n")
	put(t, h, "c++/v1/proof.h", "#define VALUE 2\n")
	put(t, root, "a.c", "#include <proof.h>\n#if VALUE != 1\n#error wrong C header\n#endif\nint f(void){return 0;}\n")
	put(t, root, "b.cpp", "#include <proof.h>\n#if VALUE != 2\n#error wrong C++ header\n#endif\nint g(){return 0;}\n")
	db(t, root, []entry{normal("a.c"), normal("b.cpp")})
	r, e := scan(context.Background(), bin, res, root, hash, "test", h)
	if e != nil || !r.Complete || len(r.Findings) != 0 {
		t.Fatal(r, e)
	}
}

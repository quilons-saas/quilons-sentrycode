package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReconciliation(t *testing.T) {
	inv := map[string]inputFile{"Dockerfile": {"abc", 10, 2, "Dockerfile"}, "other.txt": {"def", 5, 1, ""}}
	good := `{"inputs":[{"scanner":"Dockerfile","file":"Dockerfile","status":"ANALYZED","parsedObjects":1,"evaluatedObjects":1}],"complete":true,"findings":null,"unsupported":null}`
	r, e := decode([]byte(good), "/input", inv)
	if e != nil || !r.Complete || len(r.Files) != 1 {
		t.Fatalf("valid: %v %+v", e, r)
	}
	missing := `{"inputs":[],"complete":false,"findings":null,"unsupported":null}`
	r, e = decode([]byte(missing), "/input", inv)
	if e != nil || r.Complete || len(r.Files) != 1 || r.Files[0].State != "unaccounted" {
		t.Fatalf("missing: %v %+v", e, r)
	}
	for _, raw := range []string{strings.Replace(good, "Dockerfile\",\"status", "foreign\",\"status", 1), strings.Replace(good, `"evaluatedObjects":1`, `"evaluatedObjects":0`, 1), strings.Replace(good, `"complete":true`, `"complete":false`, 1), strings.Replace(good, `"complete":true`, `"complete":true,"raw":"secret"`, 1), strings.Replace(good, `"complete":true`, `"complete":true`, 1) + "{}"} {
		if _, e := decode([]byte(raw), "/input", inv); e == nil {
			t.Errorf("accepted invalid report: %s", raw)
		}
	}
}
func TestQualifiedExecutable(t *testing.T) {
	binary, fixtures := os.Getenv("TRIVY_TEST_BINARY"), os.Getenv("TRIVY_TEST_FIXTURES")
	if binary == "" || fixtures == "" {
		t.Fatal("qualified binary and fixtures required")
	}
	cases := map[string]struct {
		complete                                             bool
		findings, analyzed, failed, unsupported, unaccounted int
	}{"historical": {true, 25, 3, 0, 0, 0}, "historical-unsupported": {false, 0, 0, 0, 1, 0}, "clean-docker": {true, 0, 1, 0, 0, 0}, "clean-k8s": {true, 0, 1, 0, 0, 0}, "clean-tf": {true, 0, 1, 0, 0, 0}, "malformed-yaml": {false, 0, 0, 1, 0, 0}, "unresolved-local": {false, 0, 0, 0, 1, 0}, "unrecognized-yaml": {false, 0, 0, 0, 1, 0}, "malformed-tf": {false, 0, 0, 1, 0, 0}, "mixed": {false, 0, 1, 1, 1, 0}, "multi-document": {true, 0, 1, 0, 0, 0}, "partial-document": {false, 0, 0, 0, 1, 0}, "whitespace-yaml": {false, 0, 0, 0, 1, 0}, "empty": {false, 0, 0, 0, 0, 0}, "unaccounted-discovery": {false, 0, 0, 0, 0, 1}, "terraform-multiple-resources": {true, 0, 1, 0, 0, 0}, "terraform-cross-file": {false, 0, 0, 0, 2, 0}}
	for name, w := range cases {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(fixtures, name)
			if name == "empty" {
				root = t.TempDir()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r, e := scan(ctx, binary, root)
			if e != nil {
				t.Fatal(e)
			}
			counts := map[string]int{}
			for _, f := range r.Files {
				counts[f.State]++
			}
			if r.Complete != w.complete || len(r.Findings) != w.findings || counts["analyzed"] != w.analyzed || counts["failed"] != w.failed || counts["unsupported"] != w.unsupported || counts["unaccounted"] != w.unaccounted {
				b, _ := json.Marshal(r)
				t.Fatalf("wrong fixture: %s", b)
			}
			for _, f := range r.Findings {
				if filepath.IsAbs(f.Path) {
					t.Fatal("absolute path leaked")
				}
			}
			if out := os.Getenv("TRIVY_TEST_REPORTS"); out != "" {
				b, _ := json.Marshal(r)
				if e = os.WriteFile(filepath.Join(out, name+".json"), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func assets(t *testing.T) (string, string, string) {
	t.Helper()
	root := os.Getenv("QL_TEST_GITLEAKS_ASSETS")
	if root == "" {
		t.Fatal("QL_TEST_GITLEAKS_ASSETS must point to the exact controlled Cyber assets")
	}
	ignore := filepath.Join(t.TempDir(), "empty.ignore")
	if e := os.WriteFile(ignore, nil, 0600); e != nil {
		t.Fatal(e)
	}
	return filepath.Join(root, "bin", "gitleaks"), filepath.Join(root, "config", "quilons.toml"), ignore
}
func put(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte(content), 0600); e != nil {
		t.Fatal(e)
	}
}

const synthetic = "QUILONS_SERVICE_TOKEN=abcDEF0123456789xyzXYZ0123456"

func TestRealSnapshotAndRedaction(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	put(t, root, "app.env", synthetic+"\n")
	put(t, root, ".gitleaksignore", "app.env:quilons-service-token:1\n")
	put(t, root, ".gitleaks.toml", "title = \"untrusted\"\n")
	put(t, root, "corrected.txt", "token loaded from secret store\n")
	v, e := scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	if v.CoverageState != "partial" || len(v.Files) != 4 || len(v.Findings) != 1 || v.Findings[0].Path != "app.env" {
		t.Fatalf("unexpected result: %+v", v)
	}
	raw, _ := json.Marshal(v)
	for _, bad := range []string{synthetic, "abcDEF0123456789xyzXYZ0123456", `"Secret"`, `"Match"`} {
		if strings.Contains(string(raw), bad) {
			t.Fatal("raw secret fields escaped worker")
		}
	}
}
func TestRealCorrectedAndAllowComment(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	put(t, root, "clean.env", "TOKEN=external_secret_store\n")
	v, e := scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || len(v.Findings) != 0 || v.CoverageState != "complete" {
		t.Fatalf("corrected scan: %+v %v", v, e)
	}
	put(t, root, "comment.env", synthetic+" # gitleaks:allow\n")
	v, e = scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || len(v.Findings) != 1 {
		t.Fatalf("untrusted allow comment suppressed finding: %+v %v", v, e)
	}
}
func TestRealHistorySnapshot(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	commit := strings.Repeat("a", 40)
	put(t, root, "app.env", "clean\n")
	put(t, root, historyPrefix+commit+"/app.env", synthetic+"\n")
	v, e := scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || len(v.Findings) != 1 || v.Findings[0].Commit != commit || v.Findings[0].Path != "app.env" || len(v.Files) != 2 {
		t.Fatalf("history scan: %+v %v", v, e)
	}
}
func TestUnsupportedAndEmptyAreNotComplete(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	v, e := scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || v.CoverageState != "partial" {
		t.Fatal("empty coverage false complete")
	}
	put(t, root, "binary.bin", "\x00\xff")
	put(t, root, "long.txt", strings.Repeat("a", 65537))
	put(t, root, "ok.env", synthetic)
	v, e = scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || v.CoverageState != "partial" || len(v.Files) != 3 || len(v.Findings) != 1 {
		t.Fatalf("partial coverage: %+v %v", v, e)
	}
}
func TestWrongAssetsAndUnsafeHistory(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	put(t, root, "app.env", synthetic)
	if _, e := scan(context.Background(), b, i, i, root, t.TempDir()); e == nil {
		t.Fatal("wrong rules accepted")
	}
	put(t, root, historyPrefix+"fake/app.env", synthetic)
	if _, e := scan(context.Background(), b, r, i, root, t.TempDir()); e == nil {
		t.Fatal("fake commit accepted")
	}
}
func TestSymlinkAndCancellation(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	if e := os.Symlink(i, filepath.Join(root, "link")); e != nil {
		t.Fatal(e)
	}
	if _, e := scan(context.Background(), b, r, i, root, t.TempDir()); e == nil {
		t.Fatal("symlink accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := scan(ctx, b, r, i, root, t.TempDir()); e == nil {
		t.Fatal("cancelled scan accepted")
	}
}
func TestCappedWriter(t *testing.T) {
	var c capped
	data := []byte(strings.Repeat("x", 200000))
	n, e := c.Write(data)
	if n != len(data) || e != nil || !c.overflow || c.buf.Len() != 128<<10 {
		t.Fatal("writer not bounded")
	}
}

// Regression for the exact built-in global Go manifest exclusion. The original
// 39-byte fixture was silently skipped in both current and historical scans.
func TestRealGoManifestCoverage(t *testing.T) {
	b, r, i := assets(t)
	for _, name := range []string{"go.mod", "go.sum", "go.work", "go.work.sum"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			clean := "module example.invalid/groupa\n\ngo 1.23\n"
			commit := strings.Repeat("a", 40)
			put(t, root, name, clean)
			put(t, root, historyPrefix+commit+"/"+name, clean+"// "+synthetic+"\n")
			v, e := scan(context.Background(), b, r, i, root, t.TempDir())
			if e != nil || v.CoverageState != "complete" || len(v.Files) != 2 || len(v.Findings) != 1 {
				t.Fatalf("Go manifest coverage incomplete: %+v %v", v, e)
			}
			for _, f := range v.Files {
				if f.State != "analyzed" {
					t.Fatalf("manifest not analyzed: %+v", f)
				}
			}
			if v.Findings[0].Commit != commit || v.Findings[0].Path != name || v.Findings[0].RuleID != "quilons-service-token" {
				t.Fatalf("history finding mismatch: %+v", v.Findings)
			}
			put(t, root, name, clean+"// "+synthetic+" # gitleaks:allow\n")
			v, e = scan(context.Background(), b, r, i, root, t.TempDir())
			if e != nil || v.CoverageState != "complete" || len(v.Findings) != 2 {
				t.Fatalf("current manifest secret not detected: %+v %v", v, e)
			}
		})
	}
}

func TestRealExactByteCounterAndRemainingExclusion(t *testing.T) {
	b, r, i := assets(t)
	root := t.TempDir()
	content := strings.Repeat("clean line\n", 300) + synthetic + "\n"
	put(t, root, "large.env", content)
	v, e := scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || v.CoverageState != "complete" || len(v.Files) != 1 || v.Files[0].Bytes != int64(len(content)) || len(v.Findings) != 1 {
		t.Fatalf("large file accounting: %+v %v", v, e)
	}
	put(t, root, "package-lock.json", "{}\n")
	v, e = scan(context.Background(), b, r, i, root, t.TempDir())
	if e != nil || v.CoverageState != "partial" || len(v.Files) != 2 || v.Files[1].State != "partial" || v.Files[1].Reason != "native-byte-coverage-incomplete" || len(v.Findings) != 1 {
		t.Fatalf("unmodified default exclusion must remain incomplete: %+v %v", v, e)
	}
}

func TestExactByteCounterFormat(t *testing.T) {
	for _, row := range []struct{ log, want string }{
		{"9:24AM INF scanned ~39 bytes (39 bytes) in 2ms", "39"},
		{"9:24AM INF scanned ~3300 bytes (3.30 KB) in 2ms", "3300"},
		{"9:24AM INF scanned ~1048576 bytes (1.05 MB) in 2ms", "1048576"},
		{"9:24AM INF scanned ~0 bytes (0) in 2ms", "0"},
		{"9:24AM INF scanned ~not-a-count bytes (39 bytes) in 2ms", ""},
	} {
		m := scanned.FindAllStringSubmatch(row.log, -1)
		if row.want == "" {
			if len(m) != 0 {
				t.Fatal("malformed counter accepted")
			}
			continue
		}
		if len(m) != 1 || m[0][1] != row.want {
			t.Fatalf("exact counter mismatch: %q %v", row.log, m)
		}
	}
}

// QUILONS controlled Gitleaks worker. No third-party Go dependencies.
// This candidate is not registered until its exact worker image is qualified.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	binaryHash      = "be676942e19ad6a411f6f555c23ab9017762ccb6c690af5f58f2c0fce12f1827"
	rulesHash       = "24e00d862e9ea2c60e76fe30a77920bfaabab25a82da9512181b9f0a7d8f9a6a"
	toolVersion     = "v8.29.0-quilons-a15-fix5"
	historyPrefix   = "__quilons_history__/"
	maxFiles        = 10000
	maxFileBytes    = 16 << 20
	maxTotalBytes   = 256 << 20
	maxNativeReport = 8 << 20
	maxFindings     = 10000
	maxReportBytes  = 16 << 20
)

var errIncompleteBytes = errors.New("native byte accounting incomplete")
var safeRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
var commitPattern = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
var scanned = regexp.MustCompile(`(?m)^.*\bINF scanned ~([0-9]+) bytes \([^\r\n()]+\) in [^\r\n]+$`)

type fileResult struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}
type finding struct {
	RuleID    string `json:"ruleId"`
	Path      string `json:"path"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
	Commit    string `json:"commit,omitempty"`
}
type report struct {
	SchemaVersion int          `json:"schemaVersion"`
	Tool          string       `json:"tool"`
	ToolVersion   string       `json:"toolVersion"`
	BinarySHA256  string       `json:"binarySha256"`
	RulesSHA256   string       `json:"rulesSha256"`
	CoverageState string       `json:"coverageState"`
	Files         []fileResult `json:"files"`
	Findings      []finding    `json:"findings"`
}
type nativeFinding struct {
	RuleID    string
	File      string
	StartLine int
	EndLine   int
	Secret    string
	Commit    string
}
type capped struct {
	buf      bytes.Buffer
	overflow bool
}

func (b *capped) Write(p []byte) (int, error) {
	const capBytes = 128 << 10
	n := len(p)
	if len(p) > capBytes-b.buf.Len() {
		b.overflow = true
		p = p[:capBytes-b.buf.Len()]
	}
	_, _ = b.buf.Write(p)
	return n, nil
}
func digestFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func verify(path, expected string) error {
	h, e := digestFile(path)
	if e != nil || h != expected {
		return errors.New("controlled asset identity mismatch")
	}
	return nil
}
func runNative(ctx context.Context, binary, rules, ignore, path, tmp string, count int64) ([]nativeFinding, error) {
	output := filepath.Join(tmp, "native.json")
	if err := os.Remove(output); err != nil && !os.IsNotExist(err) {
		return nil, errors.New("cannot clear native output")
	}
	defer os.Remove(output)
	child, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := exec.CommandContext(child, binary, "dir", "--config", rules, "--gitleaks-ignore-path", ignore, "--ignore-gitleaks-allow", "--no-banner", "--no-color", "--redact=100", "--exit-code", "23", "--report-format", "json", "--report-path", output, "--log-level", "info", "--max-archive-depth", "0", "--max-decode-depth", "0", "--", path)
	c.Dir = tmp
	c.Env = []string{"HOME=" + tmp, "TMPDIR=" + tmp, "LANG=C", "NO_COLOR=1"}
	var stdout, stderr capped
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	if child.Err() != nil || stdout.overflow || stderr.overflow {
		return nil, errors.New("native execution incomplete")
	}
	code := 0
	if err != nil {
		var ex *exec.ExitError
		if !errors.As(err, &ex) {
			return nil, errors.New("native launch failed")
		}
		code = ex.ExitCode()
	}
	if code != 0 && code != 23 {
		return nil, errors.New("native execution failed")
	}
	// Do not publish native diagnostics: they may contain repository content.
	logs := stdout.buf.String() + "\n" + stderr.buf.String()
	m := scanned.FindAllStringSubmatch(logs, -1)
	if len(m) != 1 {
		return nil, errors.New("native byte accounting unavailable")
	}
	n, e := strconv.ParseInt(m[0][1], 10, 64)
	if e != nil || n > count {
		return nil, errors.New("invalid native byte accounting")
	}
	st, e := os.Lstat(output)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 2 || st.Size() > maxNativeReport {
		return nil, errors.New("native report unavailable or oversized")
	}
	raw, e := os.ReadFile(output)
	if e != nil {
		return nil, errors.New("native report unreadable")
	}
	var out []nativeFinding
	if json.Unmarshal(raw, &out) != nil || out == nil || len(out) > maxFindings || ((code == 23) != (len(out) > 0)) {
		return nil, errors.New("native report/exit mismatch")
	}
	for _, f := range out {
		if !safeRule.MatchString(f.RuleID) || f.File != path || f.Secret != "REDACTED" || f.Commit != "" || f.StartLine < 1 || f.EndLine < f.StartLine {
			return nil, errors.New("native finding invalid or not redacted")
		}
	}
	if n < count {
		return out, errIncompleteBytes
	}
	return out, nil
}
func parsePath(rel string) (string, string, error) {
	if !utf8.ValidString(rel) || strings.ContainsAny(rel, "\\\x00\r\n") || len(rel) > 1024 {
		return "", "", errors.New("unsafe input path")
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || p == ".git" {
			return "", "", errors.New("unsafe input path")
		}
	}
	if strings.HasPrefix(rel, historyPrefix) {
		if len(parts) < 3 || !commitPattern.MatchString(parts[1]) {
			return "", "", errors.New("invalid history identity")
		}
		for _, p := range parts[2:] {
			if p == "__quilons_history__" {
				return "", "", errors.New("nested history identity")
			}
		}
		return strings.Join(parts[2:], "/"), parts[1], nil
	}
	if parts[0] == "__quilons_history__" {
		return "", "", errors.New("invalid history namespace")
	}
	return rel, "", nil
}
func scan(ctx context.Context, binary, rules, ignore, input, tmp string) (report, error) {
	r := report{SchemaVersion: 1, Tool: "gitleaks", ToolVersion: toolVersion, BinarySHA256: binaryHash, RulesSHA256: rulesHash, CoverageState: "complete", Files: []fileResult{}, Findings: []finding{}}
	if e := verify(binary, binaryHash); e != nil {
		return r, e
	}
	if e := verify(rules, rulesHash); e != nil {
		return r, e
	}
	if e := verify(ignore, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"); e != nil {
		return r, e
	}
	rootInfo, e := os.Lstat(input)
	if e != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return r, errors.New("invalid input root")
	}
	total := int64(0)
	e = filepath.WalkDir(input, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("input traversal failed")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		if len(r.Files) >= maxFiles {
			return errors.New("file limit exceeded")
		}
		rel, e := filepath.Rel(input, path)
		if e != nil {
			return errors.New("relative path failed")
		}
		rel = filepath.ToSlash(rel)
		source, commit, e := parsePath(rel)
		if e != nil {
			return e
		}
		if !d.Type().IsRegular() {
			return errors.New("non-regular input rejected")
		}
		st, e := d.Info()
		if e != nil || st.Size() < 0 || st.Size() > maxFileBytes {
			return errors.New("file size limit exceeded")
		}
		total += st.Size()
		if total > maxTotalBytes {
			return errors.New("aggregate size limit exceeded")
		}
		data, e := os.ReadFile(path)
		if e != nil || int64(len(data)) != st.Size() {
			return errors.New("input read failed")
		}
		sum := sha256.Sum256(data)
		f := fileResult{Path: rel, SHA256: hex.EncodeToString(sum[:]), Bytes: st.Size(), State: "analyzed"}
		// Controlled build has no archive traversal; only bounded UTF-8 text is claimed.
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			f.State = "unsupported"
			f.Reason = "non-utf8-or-binary"
			r.CoverageState = "partial"
			r.Files = append(r.Files, f)
			return nil
		}
		lineLength := 0
		for _, b := range data {
			if b == '\n' {
				lineLength = 0
			} else {
				lineLength++
			}
			if lineLength > 64<<10 {
				f.State = "unsupported"
				f.Reason = "line-size-bound"
				r.CoverageState = "partial"
				r.Files = append(r.Files, f)
				return nil
			}
		}
		native, e := runNative(ctx, binary, rules, ignore, path, tmp, st.Size())
		if errors.Is(e, errIncompleteBytes) {
			f.State = "partial"
			f.Reason = "native-byte-coverage-incomplete"
			r.CoverageState = "partial"
		} else if e != nil {
			return e
		}
		if e = verify(path, f.SHA256); e != nil {
			return errors.New("input changed during analysis")
		}
		r.Files = append(r.Files, f)
		lineCount := bytes.Count(data, []byte{'\n'}) + 1
		for _, v := range native {
			if len(r.Findings) >= maxFindings {
				return errors.New("finding limit exceeded")
			}
			if v.EndLine > lineCount {
				return errors.New("native finding outside source lines")
			}
			r.Findings = append(r.Findings, finding{RuleID: v.RuleID, Path: source, StartLine: v.StartLine, EndLine: v.EndLine, Commit: commit})
		}
		return nil
	})
	if e != nil {
		return r, e
	}
	if len(r.Files) == 0 {
		r.CoverageState = "partial"
	}
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Path < r.Files[j].Path })
	return r, nil
}
func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "controlled worker accepts no arguments")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	tmp, e := os.MkdirTemp("/tmp", "sc-gitleaks-")
	if e != nil {
		fmt.Fprintln(os.Stderr, "temporary directory unavailable")
		os.Exit(2)
	}
	// Only sanitized output is written to /output. Native JSON and logs stay in tmpfs.
	r, e := scan(ctx, "/gitleaks", "/quilons.toml", "/empty.ignore", "/input", tmp)
	_ = os.RemoveAll(tmp)
	if e != nil {
		fmt.Fprintln(os.Stderr, "controlled Gitleaks execution incomplete")
		os.Exit(2)
	}
	data, e := json.Marshal(r)
	if e != nil || len(data) > maxReportBytes {
		fmt.Fprintln(os.Stderr, "sanitized report exceeds limit")
		os.Exit(2)
	}
	f, e := os.OpenFile("/output/gitleaks-report.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		os.Exit(2)
	}
	_, e = f.Write(data)
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		os.Exit(2)
	}
	if len(r.Findings) > 0 {
		os.Exit(23)
	}
}

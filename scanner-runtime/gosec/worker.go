// QUILONS controlled gosec bridge. Standard library only. Fixed offline profile.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

const binaryHash = "7e08fec8c135dd9833d0063c0bacd352b10ba3da03ee10f5b4343bdbf5d3941e"
const version = "2.30.0"
const maxBytes = 16 << 20

var traceRE = regexp.MustCompile(`^\[gosec\] [0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} Checking file: (.+)$`)
var ruleRE = regexp.MustCompile(`^G[0-9]{3,5}$`)
var cweRE = regexp.MustCompile(`^[0-9]{1,6}$`)

type fileResult struct {
	Path              string `json:"path"`
	SHA256            string `json:"sha256"`
	Bytes             int    `json:"bytes"`
	State             string `json:"state"`
	Reason            string `json:"reason,omitempty"`
	lines             int
	module            string
	locationDirective bool
}
type finding struct {
	RuleID     string `json:"ruleId"`
	Path       string `json:"path"`
	Line       int    `json:"line"`
	EndLine    int    `json:"endLine"`
	Column     int    `json:"column"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	CWE        string `json:"cwe,omitempty"`
}
type report struct {
	SchemaVersion int          `json:"schemaVersion"`
	Tool          string       `json:"tool"`
	ToolVersion   string       `json:"toolVersion"`
	BinarySHA256  string       `json:"binarySha256"`
	CoverageState string       `json:"coverageState"`
	Files         []fileResult `json:"files"`
	Findings      []finding    `json:"findings"`
	Modules       int          `json:"modules"`
}
type nativeIssue struct {
	Rule       string `json:"rule_id"`
	File       string `json:"file"`
	Line       string `json:"line"`
	Column     string `json:"column"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	CWE        *struct {
		ID string `json:"id"`
	} `json:"cwe"`
}
type nativeReport struct {
	Errors json.RawMessage `json:"Golang errors"`
	Issues []nativeIssue   `json:"Issues"`
	Stats  *struct {
		Files int `json:"files"`
		Found int `json:"found"`
	} `json:"Stats"`
	Version string `json:"GosecVersion"`
}
type capped struct {
	b        bytes.Buffer
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > 4<<20-c.b.Len() {
		c.overflow = true
		p = p[:4<<20-c.b.Len()]
	}
	c.b.Write(p)
	return n, nil
}
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func safeRel(root, p string) (string, error) {
	r, e := filepath.Rel(root, p)
	if e != nil || r == "." || r == ".." || strings.HasPrefix(r, "../") || filepath.IsAbs(r) || !utf8.ValidString(r) || len(r) > 4096 || strings.ContainsAny(r, "\\\r\n\x00") {
		return "", errors.New("unsafe path")
	}
	for _, c := range r {
		if c < 32 || c == 127 {
			return "", errors.New("unsafe path")
		}
	}
	return filepath.ToSlash(r), nil
}
func collect(root string) (map[string]*fileResult, []string, error) {
	files := map[string]*fileResult{}
	mods := map[string]bool{}
	var total int64
	var entries int
	e := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if p == root {
			return nil
		}
		entries++
		if entries > 50000 {
			return errors.New("input count bound")
		}
		r, e := safeRel(root, p)
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		info, e := d.Info()
		if e != nil || !info.Mode().IsRegular() {
			return errors.New("nonregular input")
		}
		if d.Name() == "go.mod" {
			mods[filepath.Dir(r)] = true
		}
		if filepath.Ext(r) != ".go" {
			return nil
		}
		if len(files) >= 10000 || info.Size() > maxBytes || total+info.Size() > 256<<20 {
			return errors.New("input size bound")
		}
		b, e := os.ReadFile(p)
		if e != nil || int64(len(b)) != info.Size() {
			return errors.New("input read")
		}
		total += int64(len(b))
		files[r] = &fileResult{Path: r, SHA256: hash(b), Bytes: len(b), State: "unsupported", Reason: "not selected by fixed Go build context", lines: bytes.Count(b, []byte{'\n'}) + 1, locationDirective: bytes.Contains(b, []byte("//line ")) || bytes.Contains(b, []byte("/*line "))}
		return nil
	})
	if e != nil {
		return nil, nil, e
	}
	if len(mods) > 64 {
		return nil, nil, errors.New("module count bound")
	}
	roots := make([]string, 0, len(mods))
	for m := range mods {
		roots = append(roots, m)
	}
	sort.Strings(roots)
	for r, f := range files {
		for d := filepath.Dir(r); ; d = filepath.Dir(d) {
			if mods[d] {
				f.module = d
				break
			}
			if d == "." {
				break
			}
		}
		if f.module == "" {
			f.Reason = "no Go module context"
		}
	}
	return files, roots, nil
}
func applyNative(root, module string, files map[string]*fileResult, raw, logs []byte, exit int) ([]finding, bool, error) {
	var r nativeReport
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["Issues"] == nil || fields["Stats"] == nil {
		return nil, false, errors.New("missing report fields")
	}
	var stats map[string]json.RawMessage
	if json.Unmarshal(fields["Stats"], &stats) != nil || stats["files"] == nil || stats["found"] == nil {
		return nil, false, errors.New("missing stats fields")
	}
	if e := json.Unmarshal(raw, &r); e != nil || r.Stats == nil || r.Version != version || r.Errors == nil || r.Stats.Files < 0 || r.Stats.Found != len(r.Issues) || len(r.Issues) > 10000 {
		return nil, false, errors.New("native report contract")
	}
	var ge map[string]json.RawMessage
	if e := json.Unmarshal(r.Errors, &ge); e != nil {
		return nil, false, errors.New("native errors contract")
	}
	if exit != 0 && exit != 1 {
		return nil, false, errors.New("native exit")
	}
	if exit == 0 && (len(ge) > 0 || len(r.Issues) > 0) || exit == 1 && len(ge) == 0 && len(r.Issues) == 0 {
		return nil, false, errors.New("native exit inconsistent")
	}
	traced := map[string]bool{}
	occurrences := 0
	for _, line := range strings.Split(string(logs), "\n") {
		m := traceRE.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if len(m) == 0 {
			continue
		}
		p, e := safeRel(root, m[1])
		f := files[p]
		if e != nil || f == nil || f.module != module {
			return nil, false, errors.New("foreign file trace")
		}
		occurrences++
		traced[p] = true
	}
	complete := len(ge) == 0 && occurrences == r.Stats.Files && occurrences > 0
	// Any analysis diagnostic invalidates complete coverage, even if native JSON omits it.
	lower := strings.ToLower(string(logs))
	if strings.Contains(lower, "skipping ssa") || strings.Contains(lower, "error building") || strings.Contains(lower, "panic") || strings.Contains(lower, "[gosec]") && strings.Contains(lower, "failed to") {
		complete = false
	}
	nativeComplete := complete
	fs := []finding{}
	for _, i := range r.Issues {
		p, e := safeRel(root, i.File)
		f := files[p]
		if e != nil || f == nil || f.module != module || !traced[p] || !ruleRE.MatchString(i.Rule) {
			return nil, false, errors.New("invalid finding identity")
		}
		parts := strings.Split(i.Line, "-")
		if len(parts) > 2 {
			return nil, false, errors.New("line format")
		}
		a, e := strconv.Atoi(parts[0])
		if e != nil || a < 1 || a > f.lines {
			return nil, false, errors.New("line bounds")
		}
		b := a
		if len(parts) == 2 {
			b, e = strconv.Atoi(parts[1])
			if e != nil || b < a || b > f.lines {
				return nil, false, errors.New("line bounds")
			}
		}
		col, e := strconv.Atoi(i.Column)
		if e != nil || col < 0 {
			return nil, false, errors.New("column bounds")
		}
		valid := func(x string) bool { return x == "LOW" || x == "MEDIUM" || x == "HIGH" }
		if !valid(i.Severity) || !valid(i.Confidence) {
			return nil, false, errors.New("unknown native severity/confidence")
		}
		cwe := ""
		if i.CWE != nil {
			cwe = i.CWE.ID
			if !cweRE.MatchString(cwe) {
				return nil, false, errors.New("invalid CWE")
			}
		}
		fs = append(fs, finding{i.Rule, p, a, b, col, i.Severity, i.Confidence, cwe})
	}
	for p, f := range files {
		if f.module != module {
			continue
		}
		if nativeComplete && traced[p] && !f.locationDirective {
			f.State = "analyzed"
			f.Reason = ""
		} else if traced[p] {
			f.State = "failed"
			f.Reason = "native analysis incomplete"
			complete = false
		} else {
			complete = false
		}
	}
	return fs, complete, nil
}

// PackagePaths in gosec recursively traverses nested modules when given ./... .
// Supply only explicit package directories owned by this module instead.
// A directory ending in ... would be interpreted as recursive by gosec.
func packageArgs(root, module string, files map[string]*fileResult) ([]string, bool) {
	dirs := map[string]bool{}
	for p, f := range files {
		if f.module != module {
			continue
		}
		rel, e := filepath.Rel(module, filepath.Dir(p))
		if e != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			return nil, false
		}
		// Retain the prior recursive scanner's default vendor/.git exclusions.
		// Excluded paths remain visible in independently collected coverage.
		if strings.Contains(rel, "vendor") || strings.Contains(rel, ".git/") {
			continue
		}
		dir := filepath.Join(root, filepath.Dir(p))
		if strings.HasSuffix(dir, "...") {
			continue
		}
		dirs[dir] = true
	}
	args := make([]string, 0, len(dirs))
	size := 0
	for d := range dirs {
		size += len(d) + 1
		args = append(args, d)
	}
	if size > 65536 || len(args) > 10000 {
		return nil, false
	}
	sort.Strings(args)
	return args, true
}
func scan(ctx context.Context, binary, root, tmp string) (report, error) {
	r := report{SchemaVersion: 1, Tool: "gosec", ToolVersion: version, BinarySHA256: binaryHash, CoverageState: "complete", Files: []fileResult{}, Findings: []finding{}}
	files, mods, e := collect(root)
	if e != nil {
		return r, e
	}
	if len(files) == 0 || len(mods) == 0 {
		r.CoverageState = "partial"
	}
	r.Modules = len(mods)
	for n, m := range mods {
		dir := filepath.Join(root, m)
		packages, planned := packageArgs(root, m, files)
		if !planned {
			r.CoverageState = "partial"
			continue
		}
		if len(packages) == 0 {
			continue
		}
		out := filepath.Join(tmp, fmt.Sprintf("native-%d.json", n))
		cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		args := []string{"-nosec=true", "-tests", "-exclude-generated=false", "-fmt=json", "-out=" + out, "-concurrency=2", "--"}
		cmd := exec.CommandContext(cctx, binary, append(args, packages...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/go/bin", "GOROOT=/go", "HOME=" + tmp, "TMPDIR=" + tmp, "GOCACHE=" + filepath.Join(tmp, "cache"), "GOPATH=" + filepath.Join(tmp, "gopath"), "GOMODCACHE=" + filepath.Join(tmp, "modules"), "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOVCS=*:off", "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "GOFLAGS=-mod=readonly -buildvcs=false", "GOTELEMETRY=off", "GOMAXPROCS=2", "GOEXPERIMENT=", "GOFIPS140=off"}
		var log capped
		cmd.Stdout = &log
		cmd.Stderr = &log
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		cancel()
		exit := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				exit = ee.ExitCode()
			} else {
				exit = -1
			}
		}
		info, er := os.Lstat(out)
		if log.overflow || er != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			r.CoverageState = "partial"
			continue
		}
		raw, er := os.ReadFile(out)
		os.Remove(out)
		if er != nil || len(raw) > maxBytes {
			r.CoverageState = "partial"
			continue
		}
		found, ok, er := applyNative(root, m, files, raw, log.b.Bytes(), exit)
		if er != nil || !ok {
			r.CoverageState = "partial"
		}
		if er == nil {
			if len(r.Findings)+len(found) > 10000 {
				return r, errors.New("finding bound")
			}
			r.Findings = append(r.Findings, found...)
		}
	}
	for _, f := range files {
		now, er := os.ReadFile(filepath.Join(root, filepath.FromSlash(f.Path)))
		if er != nil || len(now) != f.Bytes || hash(now) != f.SHA256 {
			return r, errors.New("input changed during analysis")
		}
		if f.State != "analyzed" {
			r.CoverageState = "partial"
		}
		r.Files = append(r.Files, *f)
	}
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Path < r.Files[j].Path })
	return r, nil
}
func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	b, e := os.ReadFile("/gosec")
	if e != nil || hash(b) != binaryHash {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	tmp, e := os.MkdirTemp("/tmp", "sc-gosec-")
	if e != nil {
		os.Exit(2)
	}
	r, e := scan(ctx, "/gosec", "/input", tmp)
	os.RemoveAll(tmp)
	if e != nil {
		fmt.Fprintln(os.Stderr, "controlled gosec input or execution rejected")
		os.Exit(2)
	}
	b, e = json.Marshal(r)
	if e != nil || len(b) > maxBytes {
		os.Exit(2)
	}
	f, e := os.OpenFile("/output/gosec-report.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		os.Exit(2)
	}
	_, e = f.Write(b)
	ce := f.Close()
	if e != nil || ce != nil {
		os.Exit(2)
	}
	if len(r.Findings) > 0 {
		os.Exit(23)
	}
}

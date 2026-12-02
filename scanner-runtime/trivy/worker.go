// QUILONS controlled Trivy bridge. No new dependencies; fixed offline executable.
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
	"strings"
	"time"
	"unicode/utf8"
)

const binarySHA = "7e31835b4c313a542406dd6e95cf2ec4fa153931817f3541aee9d10e86ac4280"
const toolVersion = "0.75.0"
const maxReport = 16 << 20

var ruleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$`)

type nativeInput struct {
	Scanner   string `json:"scanner"`
	File      string `json:"file"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	Parsed    int    `json:"parsedObjects"`
	Evaluated int    `json:"evaluatedObjects"`
}
type nativeFinding struct {
	Scanner     string `json:"scanner"`
	Rule        string `json:"ruleId,omitempty"`
	Description string `json:"description"`
	File        string `json:"file,omitempty"`
	Start       int    `json:"startLine,omitempty"`
	End         int    `json:"endLine,omitempty"`
	Status      string `json:"status"`
	Version     string `json:"ruleVersion,omitempty"`
}
type nativeReport struct {
	Inputs      []nativeInput   `json:"inputs"`
	Findings    []nativeFinding `json:"findings"`
	Unsupported []nativeFinding `json:"unsupported"`
	Complete    *bool           `json:"complete"`
}
type fileResult struct {
	Path      string `json:"path"`
	SHA       string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	Scanner   string `json:"scanner"`
	State     string `json:"state"`
	Parsed    int    `json:"parsedObjects"`
	Evaluated int    `json:"evaluatedObjects"`
}
type finding struct {
	Rule    string `json:"ruleId"`
	Path    string `json:"path"`
	Scanner string `json:"scanner"`
	Start   int    `json:"startLine"`
	End     int    `json:"endLine"`
	Version string `json:"ruleVersion"`
}
type report struct {
	Schema   int          `json:"schemaVersion"`
	Tool     string       `json:"tool"`
	Version  string       `json:"toolVersion"`
	Binary   string       `json:"binarySha256"`
	Complete bool         `json:"complete"`
	Files    []fileResult `json:"files"`
	Findings []finding    `json:"findings"`
}
type inputFile struct {
	SHA          string
	Bytes, Lines int
	Kind         string
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func kind(path string) string {
	b := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasSuffix(b, ".tf"), strings.HasSuffix(b, ".tf.json"):
		return "Terraform"
	case b == "dockerfile", strings.HasPrefix(b, "dockerfile."), strings.HasSuffix(b, ".dockerfile"), b == "containerfile", strings.HasPrefix(b, "containerfile."), strings.HasSuffix(b, ".containerfile"):
		return "Dockerfile"
	case strings.HasSuffix(b, ".yaml"), strings.HasSuffix(b, ".yml"), strings.HasSuffix(b, ".json"):
		return "Kubernetes"
	}
	return ""
}
func validScanner(s string) bool { return s == "Dockerfile" || s == "Kubernetes" || s == "Terraform" }
func safe(path string) bool {
	if path == "" || len(path) > 960 || !utf8.ValidString(path) || strings.ContainsAny(path, "\\\x00\r\n") || filepath.IsAbs(path) || filepath.ToSlash(filepath.Clean(path)) != path {
		return false
	}
	for _, p := range strings.Split(path, "/") {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	for _, r := range path {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}
func normalize(root, path string) (string, error) {
	if filepath.IsAbs(path) {
		var err error
		path, err = filepath.Rel(root, path)
		if err != nil {
			return "", err
		}
	}
	path = filepath.ToSlash(path)
	if !safe(path) {
		return "", errors.New("invalid native path")
	}
	return path, nil
}
func inventory(root string) (map[string]inputFile, error) {
	out := map[string]inputFile{}
	var total int64
	var count int
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if p == root {
			return nil
		}
		count++
		if count > 50000 {
			return errors.New("entry limit")
		}
		rel, e := normalize(root, p)
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		st, e := d.Info()
		if e != nil || !st.Mode().IsRegular() {
			return errors.New("nonregular input")
		}
		if len(out) >= 10000 || st.Size() > 16<<20 || total+st.Size() > 256<<20 {
			return errors.New("input limit")
		}
		b, e := os.ReadFile(p)
		if e != nil || int64(len(b)) != st.Size() {
			return errors.New("input read")
		}
		total += st.Size()
		out[rel] = inputFile{hash(b), len(b), bytes.Count(b, []byte{'\n'}) + 1, kind(rel)}
		return nil
	})
	return out, err
}
func decode(raw []byte, root string, inv map[string]inputFile) (report, error) {
	r := report{Schema: 1, Tool: "trivy", Version: toolVersion, Binary: binarySHA, Files: []fileResult{}, Findings: []finding{}}
	var n nativeReport
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&n); e != nil {
		return r, errors.New("native report invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || n.Complete == nil || n.Inputs == nil || len(n.Inputs) > 30000 || len(n.Findings) > 10000 || len(n.Unsupported) > 10000 {
		return r, errors.New("native report bounds or schema")
	}
	states := map[string]fileResult{}
	key := func(s, p string) string { return s + "\x00" + p }
	nativeComplete := len(n.Inputs) > 0
	for _, i := range n.Inputs {
		p, e := normalize(root, i.File)
		f, ok := inv[p]
		k := key(i.Scanner, p)
		if e != nil || !ok || !validScanner(i.Scanner) || i.File != p || i.Parsed < 0 || i.Evaluated < 0 || i.Evaluated > i.Parsed || i.Parsed > 100000 {
			return r, errors.New("native input identity invalid")
		}
		if _, ok := states[k]; ok {
			return r, errors.New("duplicate native input")
		}
		state := strings.ToLower(i.Status)
		switch state {
		case "analyzed":
			if i.Parsed == 0 || i.Evaluated != i.Parsed || i.Reason != "" || f.Kind != i.Scanner {
				return r, errors.New("contradictory analyzed input")
			}
		case "failed", "unsupported", "unaccounted":
			nativeComplete = false
			if i.Reason == "" {
				return r, errors.New("missing native reason")
			}
		default:
			return r, errors.New("unknown input state")
		}
		if f.Kind != i.Scanner && state != "unaccounted" {
			return r, errors.New("unexpected native classification")
		}
		states[k] = fileResult{p, f.SHA, f.Bytes, i.Scanner, state, i.Parsed, i.Evaluated}
	}
	if nativeComplete != *n.Complete {
		return r, errors.New("contradictory native completeness")
	}
	nativeKeys := map[string]bool{}
	for k := range states {
		nativeKeys[k] = true
	}
	for p, f := range inv {
		if f.Kind == "" {
			continue
		}
		k := key(f.Kind, p)
		if _, ok := states[k]; !ok {
			states[k] = fileResult{p, f.SHA, f.Bytes, f.Kind, "unaccounted", 0, 0}
		}
	}
	for _, u := range n.Unsupported {
		p, e := normalize(root, u.File)
		s, ok := states[key(u.Scanner, p)]
		if e != nil || !ok || s.State == "analyzed" || u.Status != "UNSUPPORTED" {
			return r, errors.New("native unsupported mismatch")
		}
	}
	for _, f := range n.Findings {
		p, e := normalize(root, f.File)
		_, ok := states[key(f.Scanner, p)]
		file := inv[p]
		if e != nil || !ok || !ruleID.MatchString(f.Rule) || f.Status != "FAILED" || f.Start < 0 || f.End < 0 || (f.Start == 0) != (f.End == 0) || f.End < f.Start || f.End > file.Lines {
			return r, errors.New("native finding identity invalid")
		}
		if !nativeKeys[key(f.Scanner, p)] {
			return r, errors.New("finding lacks inspection evidence")
		}
		if f.Scanner == "Terraform" {
			if f.Rule != "QUILONS-TF-OPEN-SSH-001" || f.Version != "1.0.0" {
				return r, errors.New("unexpected Terraform rule")
			}
		} else if f.Version != "" {
			return r, errors.New("unexpected native rule version")
		}
		r.Findings = append(r.Findings, finding{f.Rule, p, f.Scanner, f.Start, f.End, f.Version})
	}
	r.Complete = len(states) > 0
	for _, f := range states {
		r.Files = append(r.Files, f)
		if f.State != "analyzed" {
			r.Complete = false
		}
	}
	sort.Slice(r.Files, func(i, j int) bool {
		return key(r.Files[i].Scanner, r.Files[i].Path) < key(r.Files[j].Scanner, r.Files[j].Path)
	})
	return r, nil
}

type capped struct {
	b        bytes.Buffer
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	remaining := maxReport - c.b.Len()
	if len(p) > remaining {
		c.overflow = true
		p = p[:remaining]
	}
	_, _ = c.b.Write(p)
	return n, nil
}
func scan(ctx context.Context, binary, root string) (report, error) {
	b, e := os.ReadFile(binary)
	if e != nil || hash(b) != binarySHA {
		return report{}, errors.New("binary integrity")
	}
	inv, e := inventory(root)
	if e != nil {
		return report{}, e
	}
	var stdout, stderr capped
	cmd := exec.CommandContext(ctx, binary, root)
	cmd.Env = []string{"HOME=/tmp", "TMPDIR=/tmp", "LANG=C", "LC_ALL=C", "TZ=UTC"}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if e = cmd.Run(); e != nil || stdout.overflow || stderr.overflow {
		return report{}, errors.New("native scanner execution failed or exceeded bound")
	}
	return decode(stdout.b.Bytes(), root, inv)
}
func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 160*time.Second)
	defer cancel()
	r, e := scan(ctx, "/trivy", "/input")
	if e != nil {
		fmt.Fprintln(os.Stderr, "controlled Trivy bridge failed:", e)
		os.Exit(2)
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > maxReport {
		os.Exit(2)
	}
	f, e := os.OpenFile("/output/trivy-report.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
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

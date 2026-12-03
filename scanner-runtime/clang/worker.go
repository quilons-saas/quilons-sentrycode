// QUILONS controlled Clang bridge candidate. Standard library only; never runs a build command.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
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
)

const nativeSHA = "6d93a53ad8e1f52e1f6a241126c71c580df8035de6424a4a9644231127f06ab0"
const version = "23.1.6"
const maxBytes = 16 << 20

// Explicit candidate rule set; final severity and category reconciliation belong to S03.
const checkers = "core,unix,security,cplusplus"

var checkerPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,255}$`)
var macroPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(=.*)?$`)
var stdPattern = regexp.MustCompile(`^(?:gnu|c)(?:\+\+)?(?:89|90|99|9x|11|1x|14|17|18|2x|20|23|26|2a|2b|2c|98|03)$`)

type file struct {
	Path     string `json:"path"`
	SHA      string `json:"sha256"`
	Bytes    int64  `json:"bytes"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	Contexts int    `json:"contexts"`
}
type finding struct {
	Rule           string `json:"ruleId"`
	DiagnosticType string `json:"diagnosticType"`
	Path           string `json:"path"`
	Line           int    `json:"line"`
	Column         int    `json:"column"`
	TU             string `json:"translationUnit"`
}
type report struct {
	Schema   int       `json:"schemaVersion"`
	Tool     string    `json:"tool"`
	Version  string    `json:"toolVersion"`
	Binary   string    `json:"binarySha256"`
	Complete bool      `json:"complete"`
	Files    []file    `json:"files"`
	Findings []finding `json:"findings"`
	Issues   []string  `json:"contextIssues"`
}
type entry struct {
	Directory string   `json:"directory"`
	File      string   `json:"file"`
	Arguments []string `json:"arguments"`
	Command   string   `json:"command"`
	Output    string   `json:"output"`
}
type invocation struct {
	dir, source string
	args        []string
}

func digest(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}
func kind(p string) string {
	switch filepath.Ext(p) {
	case ".c", ".C", ".cc", ".cpp", ".cxx", ".c++", ".CC", ".CPP", ".CXX":
		return "tu"
	case ".h", ".H", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl", ".tpp":
		return "header"
	}
	return ""
}
func relative(root, p string) (string, error) {
	r, e := filepath.Rel(root, p)
	if e != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", errors.New("path outside captured snapshot")
	}
	return filepath.ToSlash(r), nil
}
func resolve(root, dir, p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\r\n\\") {
		return "", errors.New("invalid path")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	p = filepath.Clean(p)
	if _, e := relative(root, p); e != nil {
		return "", e
	}
	return p, nil
}
func inventory(root string) (map[string]*file, []string, error) {
	out := map[string]*file{}
	db := []string{}
	e := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("nonregular input")
		}
		r, e := relative(root, p)
		if e != nil {
			return e
		}
		if filepath.Base(p) == "compile_commands.json" {
			db = append(db, p)
		}
		if kind(p) == "" {
			return nil
		}
		if len(out) >= 10000 {
			return errors.New("input count bound")
		}
		i, e := d.Info()
		if e != nil {
			return e
		}
		h, e := digest(p)
		if e != nil {
			return e
		}
		out[r] = &file{Path: r, SHA: h, Bytes: i.Size(), State: "unsupported", Reason: "missing supported compilation context"}
		return nil
	})
	sort.Strings(db)
	return out, db, e
}

// Tokenize simple POSIX compiler commands without shell expansion or execution.
func tokenize(s string) ([]string, error) {
	var a []string
	var b strings.Builder
	var quote rune
	esc, active := false, false
	flush := func() {
		if active {
			a = append(a, b.String())
			b.Reset()
			active = false
		}
	}
	for _, c := range s {
		if c == 0 || c == '\n' || c == '\r' {
			return nil, errors.New("invalid command")
		}
		if esc {
			b.WriteRune(c)
			esc = false
			active = true
			continue
		}
		if quote == '\'' {
			if c == quote {
				quote = 0
			} else {
				b.WriteRune(c)
			}
			continue
		}
		if c == '\\' {
			esc = true
			active = true
			continue
		}
		if quote == '"' {
			if c == quote {
				quote = 0
			} else if c == '$' || c == '`' {
				return nil, errors.New("shell expansion")
			} else {
				b.WriteRune(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			active = true
		case ' ', '\t':
			flush()
		case '$', '`', ';', '|', '&', '<', '>', '(', ')', '*', '?', '[', ']', '~':
			return nil, errors.New("shell syntax")
		default:
			b.WriteRune(c)
			active = true
		}
	}
	if quote != 0 || esc {
		return nil, errors.New("unclosed command quote")
	}
	flush()
	return a, nil
}
func safeArg(s string) bool { return s != "" && !strings.ContainsAny(s, "\x00\r\n") && len(s) <= 4096 }
func prepare(root, db string, e entry) (invocation, error) {
	var v invocation
	var err error
	v.dir, err = resolve(root, filepath.Dir(db), e.Directory)
	if err != nil {
		return v, err
	}
	i, err := os.Stat(v.dir)
	if err != nil || !i.IsDir() {
		return v, errors.New("missing compilation directory")
	}
	v.source, err = resolve(root, v.dir, e.File)
	if err != nil || kind(v.source) != "tu" {
		return v, errors.New("unsupported translation unit")
	}
	a := e.Arguments
	if len(a) == 0 {
		a, err = tokenize(e.Command)
		if err != nil {
			return v, err
		}
	} else if e.Command != "" {
		return v, errors.New("ambiguous compilation command")
	}
	if len(a) < 2 || len(a) > 512 {
		return v, errors.New("compiler argument bound")
	}
	switch filepath.Base(a[0]) {
	case "clang", "gcc", "cc":
	case "clang++", "g++", "c++":
		if filepath.Ext(v.source) == ".c" {
			v.args = append(v.args, "-x", "c++")
		}
	default:
		return v, errors.New("unsupported compiler executable")
	}
	sources := 0
	for j := 1; j < len(a); j++ {
		x := a[j]
		if !safeArg(x) {
			return v, errors.New("invalid argument")
		}
		if x == "-c" {
			continue
		}
		if x == "-o" || x == "-MF" || x == "-MT" || x == "-MQ" {
			j++
			if j >= len(a) || !safeArg(a[j]) || strings.HasPrefix(a[j], "-") {
				return v, errors.New("invalid discarded output argument")
			}
			continue
		}
		if x == "-MD" || x == "-MMD" || x == "-MP" || x == "-g" || x == "-g0" || x == "-pipe" {
			continue
		}
		if x == "-O0" || x == "-O1" || x == "-O2" || x == "-O3" || x == "-Os" || x == "-Oz" {
			v.args = append(v.args, x)
			continue
		}
		if x == "-std" {
			return v, errors.New("unsupported standard syntax")
		}
		if strings.HasPrefix(x, "-std=") && stdPattern.MatchString(strings.TrimPrefix(x, "-std=")) {
			v.args = append(v.args, x)
			continue
		}
		if x == "-I" || x == "-isystem" || x == "-iquote" || x == "-include" {
			j++
			if j >= len(a) {
				return v, errors.New("missing include path")
			}
			p, e := resolve(root, v.dir, a[j])
			if e != nil {
				return v, e
			}
			if _, e = os.Stat(p); e != nil {
				return v, errors.New("missing include context")
			}
			v.args = append(v.args, x, p)
			continue
		}
		if strings.HasPrefix(x, "-I") && len(x) > 2 {
			p, e := resolve(root, v.dir, x[2:])
			if e != nil {
				return v, e
			}
			if _, e = os.Stat(p); e != nil {
				return v, errors.New("missing include context")
			}
			v.args = append(v.args, "-I", p)
			continue
		}
		if x == "-D" || x == "-U" {
			j++
			if j >= len(a) || !safeArg(a[j]) || !macroPattern.MatchString(a[j]) {
				return v, errors.New("invalid macro")
			}
			v.args = append(v.args, x+a[j])
			continue
		}
		if (strings.HasPrefix(x, "-D") || strings.HasPrefix(x, "-U")) && macroPattern.MatchString(x[2:]) {
			v.args = append(v.args, x)
			continue
		}
		if strings.HasPrefix(x, "-") || strings.HasPrefix(x, "@") {
			return v, errors.New("unsupported compiler option")
		}
		p, e := resolve(root, v.dir, x)
		if e != nil || p != v.source {
			return v, errors.New("unexpected compiler input")
		}
		sources++
	}
	if sources != 1 {
		return v, errors.New("source argument must occur once")
	}
	return v, nil
}

// Bounded XML plist decoder. Keep only the checker and source coordinates, not arbitrary source text.
func value(d *xml.Decoder, s xml.StartElement, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("plist depth")
	}
	switch s.Name.Local {
	case "dict":
		m := map[string]any{}
		for {
			t, e := d.Token()
			if e != nil {
				return nil, e
			}
			switch x := t.(type) {
			case xml.EndElement:
				if x.Name == s.Name {
					return m, nil
				}
			case xml.StartElement:
				if x.Name.Local != "key" {
					return nil, errors.New("dict key")
				}
				var k string
				if e = d.DecodeElement(&k, &x); e != nil {
					return nil, e
				}
				if _, ok := m[k]; ok {
					return nil, errors.New("duplicate plist key")
				}
				for {
					t, e = d.Token()
					if e != nil {
						return nil, e
					}
					if y, ok := t.(xml.StartElement); ok {
						m[k], e = value(d, y, depth+1)
						if e != nil {
							return nil, e
						}
						break
					}
					if _, ok := t.(xml.EndElement); ok {
						return nil, errors.New("missing plist value")
					}
				}
			}
		}
	case "array":
		a := []any{}
		for {
			t, e := d.Token()
			if e != nil {
				return nil, e
			}
			switch x := t.(type) {
			case xml.EndElement:
				if x.Name == s.Name {
					return a, nil
				}
			case xml.StartElement:
				v, e := value(d, x, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
		}
	case "string", "data", "date", "real", "integer", "true", "false":
		var x string
		if e := d.DecodeElement(&x, &s); e != nil {
			return nil, e
		}
		if s.Name.Local == "integer" {
			return strconv.Atoi(x)
		}
		return x, nil
	default:
		return nil, errors.New("unsupported plist type")
	}
}
func diagnosticType(rule string, native any) string {
	t, ok := native.(string)
	if !ok {
		return "unknown"
	}
	switch {
	case rule == "core.NullDereference" && t == "Dereference of null pointer":
		return "null-dereference"
	case rule == "core.DivideZero" && t == "Division by zero":
		return "divide-by-zero"
	case rule == "unix.Malloc" && t == "Use-after-free":
		return "use-after-free"
	case rule == "unix.Malloc" && t == "Double free":
		return "double-free"
	case rule == "unix.Malloc" && t == "Memory leak":
		return "memory-leak"
	case rule == "cplusplus.NewDelete" && t == "Use-after-free":
		return "use-after-free"
	case rule == "cplusplus.NewDelete" && t == "Double free":
		return "double-free"
	case rule == "core.StackAddressEscape" && t == "Return of address to stack-allocated memory":
		return "stack-address-escape"
	case rule == "core.uninitialized.Branch" && t == "Branch condition evaluates to a garbage value":
		return "uninitialized-branch"
	case rule == "security.insecureAPI.gets" && t == "Potential buffer overflow in call to 'gets'":
		return "unbounded-input"
	case rule == "security.insecureAPI.strcpy" && t == "Potential insecure memory buffer bounds restriction in call 'strcpy'":
		return "unbounded-string-copy"
	case rule == "security.insecureAPI.DeprecatedOrUnsafeBufferHandling" && t == "Potential insecure memory buffer bounds restriction in call 'sprintf'":
		return "unbounded-formatted-output"
	}
	return "unknown"
}

func decodePlist(b []byte, root, dir, tu string, inv map[string]*file) ([]finding, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	var m map[string]any
	for {
		t, e := d.Token()
		if e != nil {
			return nil, e
		}
		if s, ok := t.(xml.StartElement); ok && s.Name.Local == "dict" {
			v, e := value(d, s, 0)
			if e != nil {
				return nil, e
			}
			m, _ = v.(map[string]any)
			break
		}
	}
	files, ok := m["files"].([]any)
	if !ok {
		return nil, errors.New("missing plist files")
	}
	diags, ok := m["diagnostics"].([]any)
	if !ok || len(diags) > 10000 {
		return nil, errors.New("invalid diagnostic count")
	}
	out := []finding{}
	for _, v := range diags {
		r, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("bad diagnostic")
		}
		rule, ok := r["check_name"].(string)
		if !ok || !checkerPattern.MatchString(rule) {
			return nil, errors.New("bad checker")
		}
		loc, ok := r["location"].(map[string]any)
		if !ok {
			return nil, errors.New("missing location")
		}
		idx, iok := loc["file"].(int)
		line, lok := loc["line"].(int)
		col, cok := loc["col"].(int)
		if !iok || !lok || !cok || idx < 0 || idx >= len(files) || line < 1 || col < 1 {
			return nil, errors.New("bad coordinates")
		}
		name, ok := files[idx].(string)
		if !ok {
			return nil, errors.New("bad path")
		}
		p, e := resolve(root, dir, name)
		if e != nil {
			return nil, e
		}
		rel, e := relative(root, p)
		if e != nil || inv[rel] == nil {
			return nil, errors.New("diagnostic outside applicable input")
		}
		b, e := os.ReadFile(p)
		if e != nil || line > bytes.Count(b, []byte{'\n'})+1 {
			return nil, errors.New("line outside file")
		}
		out = append(out, finding{rule, diagnosticType(rule, r["type"]), rel, line, col, tu})
	}
	return out, nil
}

type capWriter struct {
	b        bytes.Buffer
	overflow bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n > maxBytes-c.b.Len() {
		c.overflow = true
		p = p[:maxBytes-c.b.Len()]
	}
	c.b.Write(p)
	return n, nil
}

// Make dependency output is data, never executed. Reject unrecognized dependency escaping.
func depPaths(b []byte, root, dir, resource string, inv map[string]*file, headers ...string) ([]string, error) {
	s := strings.ReplaceAll(string(b), "\\\n", " ")
	_, tail, ok := strings.Cut(s, ":")
	if !ok {
		return nil, errors.New("missing dependencies")
	}
	var fields []string
	var word strings.Builder
	esc := false
	for _, c := range tail {
		if esc {
			word.WriteRune(c)
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == ' ' || c == '\n' || c == '\t' || c == '\r' {
			if word.Len() > 0 {
				fields = append(fields, word.String())
				word.Reset()
			}
			continue
		}
		if c == '$' || c == '#' {
			return nil, errors.New("unsupported dependency escaping")
		}
		word.WriteRune(c)
	}
	if esc {
		return nil, errors.New("bad dependency escape")
	}
	if word.Len() > 0 {
		fields = append(fields, word.String())
	}
	paths := []string{}
	for _, p := range fields {
		if strings.HasPrefix(p, filepath.Join(resource, "include")+string(filepath.Separator)) {
			continue
		}
		// Only the separately qualified, immutable header tree may supply system dependencies.
		system := false
		for _, h := range headers {
			if filepath.IsAbs(p) && filepath.Clean(p) == p && strings.HasPrefix(p, h+string(filepath.Separator)) {
				resolved, err := filepath.EvalSymlinks(p)
				info, statErr := os.Stat(p)
				if err != nil || statErr != nil || resolved != p || !info.Mode().IsRegular() {
					return nil, errors.New("invalid controlled system header")
				}
				system = true
				break
			}
		}
		if system {
			continue
		}
		p, e := resolve(root, dir, p)
		if e != nil {
			return nil, e
		}
		r, e := relative(root, p)
		if e != nil {
			return nil, e
		}
		if inv[r] != nil {
			paths = append(paths, r)
		}
	}
	return paths, nil
}
func execute(ctx context.Context, binary, resource, root string, v invocation, inv map[string]*file, headers ...string) ([]finding, []string, error) {
	td, e := os.MkdirTemp("", "sc-clang-")
	if e != nil {
		return nil, nil, e
	}
	defer os.RemoveAll(td)
	out := filepath.Join(td, "report.plist")
	dep := filepath.Join(td, "deps.d")
	args := []string{"--analyze", "-resource-dir", resource, "-nostdinc"}
	// libc++ wrappers must precede Clang resource and C library headers.
	cpp := filepath.Ext(v.source) != ".c"
	for i := 0; i+1 < len(v.args); i++ {
		if v.args[i] == "-x" && v.args[i+1] == "c++" {
			cpp = true
		}
	}
	for _, h := range headers {
		if cpp {
			args = append(args, "-isystem", filepath.Join(h, "c++", "v1"))
		}
	}
	args = append(args, "-isystem", filepath.Join(resource, "include"))
	for _, h := range headers {
		args = append(args, "-isystem", h)
	}
	args = append(args, "-Xanalyzer", "-analyzer-output=plist-multi-file", "-Xanalyzer", "-analyzer-checker="+strings.ReplaceAll(checkers, " ", ""), "-MD", "-MF", dep, "-MT", "proof", "-o", out)
	args = append(args, v.args...)
	args = append(args, v.source)
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = v.dir
	cmd.Env = []string{"HOME=/tmp", "TMPDIR=/tmp", "LANG=C", "LC_ALL=C", "TZ=UTC"}
	var stdout, stderr capWriter
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if e = cmd.Run(); e != nil || stdout.overflow || stderr.overflow {
		return nil, nil, errors.New("native analyzer failed or exceeded bound")
	}
	read := func(p string) ([]byte, error) {
		i, e := os.Stat(p)
		if e != nil || i.Size() > maxBytes {
			return nil, errors.New("missing or oversized native output")
		}
		return os.ReadFile(p)
	}
	b, e := read(out)
	if e != nil {
		return nil, nil, e
	}
	tu, _ := relative(root, v.source)
	findings, e := decodePlist(b, root, v.dir, tu, inv)
	if e != nil {
		return nil, nil, e
	}
	b, e = read(dep)
	if e != nil {
		return nil, nil, e
	}
	paths, e := depPaths(b, root, v.dir, resource, inv, headers...)
	if e != nil {
		return nil, nil, e
	}
	if !contains(paths, tu) {
		return nil, nil, errors.New("translation unit absent from native dependencies")
	}
	return findings, paths, nil
}
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func scan(ctx context.Context, binary, resource, root, expectedSHA, toolVersion string, headers ...string) (report, error) {
	r := report{Schema: 1, Tool: "clang", Version: toolVersion, Binary: expectedSHA, Files: []file{}, Findings: []finding{}, Issues: []string{}}
	h, e := digest(binary)
	if e != nil || h != expectedSHA {
		return r, errors.New("native binary integrity")
	}
	inv, dbs, e := inventory(root)
	if e != nil {
		return r, e
	}
	attempts := map[string]int{}
	failed := map[string]bool{}
	covered := map[string]int{}
	successful := map[string]int{}
	for _, db := range dbs {
		i, e := os.Stat(db)
		if e != nil || i.Size() > maxBytes {
			r.Issues = append(r.Issues, "missing or oversized compilation database")
			continue
		}
		b, e := os.ReadFile(db)
		if e != nil {
			return r, e
		}
		var entries []entry
		if e = json.Unmarshal(b, &entries); e != nil || len(entries) > 10000 || entries == nil {
			r.Issues = append(r.Issues, "invalid compilation database")
			continue
		}
		for _, x := range entries {
			if ctx.Err() != nil {
				return r, ctx.Err()
			}
			dir, er := resolve(root, filepath.Dir(db), x.Directory)
			src, er2 := resolve(root, dir, x.File)
			if er != nil || er2 != nil {
				r.Issues = append(r.Issues, "unmapped compilation database entry")
				continue
			}
			rel, _ := relative(root, src)
			if inv[rel] == nil || kind(src) != "tu" {
				r.Issues = append(r.Issues, "compilation entry outside applicable snapshot")
				continue
			}
			attempts[rel]++
			v, e := prepare(root, db, x)
			if e != nil {
				failed[rel] = true
				inv[rel].Reason = "unsupported compilation context"
				continue
			}
			f, paths, e := execute(ctx, binary, resource, root, v, inv, headers...)
			if e != nil {
				failed[rel] = true
				inv[rel].Reason = "native analyzer or context failed"
				continue
			}
			successful[rel]++
			r.Findings = append(r.Findings, f...)
			if len(r.Findings) > 10000 {
				return r, errors.New("finding count bound")
			}
			for _, p := range paths {
				covered[p]++
			}
		}
	}
	r.Complete = len(inv) > 0 && len(r.Issues) == 0
	for p, f := range inv {
		f.Contexts = covered[p]
		if failed[p] {
			f.State = "failed"
		} else if kind(p) == "tu" && attempts[p] > 0 && successful[p] == attempts[p] {
			f.State = "analyzed"
			f.Reason = ""
		} else if kind(p) == "header" && covered[p] > 0 {
			f.State = "included"
			f.Reason = ""
		}
		if f.State != "analyzed" && f.State != "included" {
			r.Complete = false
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
	ctx, cancel := context.WithTimeout(context.Background(), 850*time.Second)
	defer cancel()
	r, e := scan(ctx, "/opt/clang/bin/clang", "/opt/clang/lib/clang/23", "/input", nativeSHA, version, "/opt/clang/sysroot/include")
	if e != nil {
		fmt.Fprintln(os.Stderr, "controlled Clang worker failed:", e)
		os.Exit(2)
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > maxBytes {
		os.Exit(2)
	}
	f, e := os.OpenFile("/output/clang-report.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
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

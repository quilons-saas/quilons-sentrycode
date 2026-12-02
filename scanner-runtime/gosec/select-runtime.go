// Build-time helper. Select the fixed Linux/amd64, CGO-disabled Go standard library
// compilation inputs and only the tools needed by the package loader. No OS image files.
package main

import (
	"bufio"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type pkg struct {
	Dir, ImportPath                                                                                                     string
	Standard                                                                                                            bool
	GoFiles, CgoFiles, CFiles, CXXFiles, MFiles, HFiles, FFiles, SFiles, SwigFiles, SwigCXXFiles, SysoFiles, EmbedFiles []string
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func static(p string) {
	f, e := elf.Open(p)
	must(e)
	defer f.Close()
	if f.Machine != elf.EM_X86_64 || f.Class != elf.ELFCLASS64 {
		panic("unexpected ELF " + p)
	}
	for _, x := range f.Progs {
		if x.Type == elf.PT_INTERP || x.Type == elf.PT_DYNAMIC {
			panic("dynamic interpreter " + p)
		}
	}
	libs, e := f.ImportedLibraries()
	must(e)
	if len(libs) > 0 {
		panic("dynamic libraries " + p)
	}
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "--elf" {
		static(os.Args[2])
		return
	}
	if len(os.Args) != 5 {
		panic("usage: select-runtime GOROOT std.json manifest rootfs")
	}
	root, listing, manifest, dst := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	m := map[string]string{}
	f, e := os.Open(manifest)
	must(e)
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if len(line) < 67 || line[64:66] != "  " {
			panic("invalid digest line")
		}
		rel, e := filepath.Rel(root, line[66:])
		must(e)
		if rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
			panic("outside toolchain")
		}
		if _, ok := m[rel]; ok {
			panic("duplicate toolchain path")
		}
		m[rel] = line[:64]
	}
	must(s.Err())
	f.Close()
	selected := map[string]bool{}
	add := func(rel string) {
		if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) || filepath.Clean(rel) != rel {
			panic("unsafe relative file " + rel)
		}
		selected[rel] = true
	}
	for _, rel := range []string{"bin/go", "pkg/tool/linux_amd64/asm", "pkg/tool/linux_amd64/compile", "pkg/tool/linux_amd64/link", "VERSION", "go.env", "LICENSE", "PATENTS", "src/go.mod", "src/go.sum", "src/vendor/modules.txt", "src/runtime/cgo/abi_amd64.h"} {
		if _, ok := m[rel]; !ok {
			panic("missing runtime prerequisite " + rel)
		}
		add(rel)
	}
	for rel := range m {
		if strings.HasPrefix(rel, "pkg/include/") {
			add(rel)
		}
		if strings.HasPrefix(rel, "src/vendor/") && (strings.HasSuffix(rel, "/LICENSE") || strings.HasSuffix(rel, "/PATENTS")) {
			add(rel)
		}
	}
	f, e = os.Open(listing)
	must(e)
	d := json.NewDecoder(f)
	count := 0
	for {
		var p pkg
		e = d.Decode(&p)
		if e == io.EOF {
			break
		}
		must(e)
		if !p.Standard || p.Dir == "" {
			panic("nonstandard package " + p.ImportPath)
		}
		base, e := filepath.Rel(root, p.Dir)
		must(e)
		if !strings.HasPrefix(base, "src/") {
			panic("unexpected package path " + base)
		}
		if strings.HasPrefix(p.ImportPath, "runtime/race/internal/") || p.ImportPath == "internal/trace/traceviewer" || strings.HasPrefix(p.ImportPath, "internal/trace/traceviewer/") {
			continue
		}
		if len(p.CgoFiles)+len(p.CFiles)+len(p.CXXFiles)+len(p.MFiles)+len(p.FFiles)+len(p.SwigFiles)+len(p.SwigCXXFiles)+len(p.SysoFiles) > 0 {
			panic("native inputs selected " + p.ImportPath)
		}
		for _, set := range [][]string{p.GoFiles, p.HFiles, p.SFiles, p.EmbedFiles} {
			for _, name := range set {
				if filepath.IsAbs(name) || strings.HasPrefix(name, "../") || filepath.Clean(name) != name {
					panic("unsafe compiler input")
				}
				add(filepath.Join(base, name))
			}
		}
		count++
	}
	f.Close()
	if count < 100 {
		panic("incomplete std package list")
	}
	keys := make([]string, 0, len(selected))
	for k := range selected {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		source := filepath.Join(root, rel)
		st, e := os.Lstat(source)
		must(e)
		if !st.Mode().IsRegular() {
			panic("nonregular toolchain file " + rel)
		}
		b, e := os.ReadFile(source)
		must(e)
		if digest(b) != m[rel] {
			panic("reviewed hash mismatch " + rel)
		}
		mode := os.FileMode(0644)
		if strings.HasPrefix(rel, "bin/") || strings.HasPrefix(rel, "pkg/tool/") {
			static(source)
			mode = 0755
		} else if len(b) >= 4 && string(b[:4]) == "\x7fELF" {
			panic("unexpected native object " + rel)
		}
		target := filepath.Join(dst, "go", rel)
		must(os.MkdirAll(filepath.Dir(target), 0755))
		must(os.WriteFile(target, b, mode))
		fmt.Printf("%s  go/%s\n", m[rel], rel)
	}
	fmt.Fprintf(os.Stderr, "Selected %d standard packages and %d exact runtime files\n", count, len(keys))
}

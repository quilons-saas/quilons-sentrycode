#!/bin/sh
set -eu
umask 022
export HOME=/tmp LANG=C LC_ALL=C TZ=UTC GOTOOLCHAIN=local GOENV=off GOWORK=off GOTELEMETRY=off GOFLAGS= GOOS=linux GOARCH=amd64 GOAMD64=v1 GOMAXPROCS=2 GOPROXY=off GOSUMDB=off GOVCS='*:off' CGO_ENABLED=0 GO111MODULE=off GOCACHE=/tmp/go-cache GOTMPDIR=/go-work PYTHONDONTWRITEBYTECODE=1
mkdir -p "$GOCACHE" "$GOTMPDIR" /evidence/bridge-notices
# Fail early if the administrative execution mount is missing or not executable.
probe="$GOTMPDIR/.exec-probe"
printf '#!/bin/sh\nexit 0\n' > "$probe"
chmod 0700 "$probe"
if ! "$probe"; then
    rm -f "$probe"
    echo 'Administrative Go test execution mount is not executable: /go-work' >&2
    exit 1
fi
rm -f "$probe"
echo 'ADMINISTRATIVE GO TEST EXECUTION MOUNT PASS' 
[ "$(go version)" = 'go version go1.27.2 linux/amd64' ]
[ "$(sha256sum /work/build/bin/clang | cut -d ' ' -f1)" = '6d93a53ad8e1f52e1f6a241126c71c580df8035de6424a4a9644231127f06ab0' ]
python3 -B /package/headers.py
cd /package/worker
CLANG_TEST_BINARY=/work/build/bin/clang CLANG_TEST_RESOURCE=/work/build/lib/clang/23 CLANG_QUAL_FIXTURES=/package/fixtures.json go test -count=1 -v worker.go worker_test.go qualification_test.go > /evidence/worker-tests.txt 2>&1 || { cat /evidence/worker-tests.txt; exit 1; }
cat /evidence/worker-tests.txt
CLANG_TEST_BINARY=/work/build/bin/clang CLANG_TEST_RESOURCE=/work/build/lib/clang/23 CLANG_HEADER_PROOF=/tmp/qualified-headers/include CLANG_QUAL_FIXTURES=/package/fixtures.json go test -count=1 -v worker.go worker_test.go header_test.go severity_test.go -run "TestControlledHeaderScan|TestControlledDependencyBoundary|TestPrivateHeaderSearchOrder|TestDiagnosticTypes|TestPinnedDiagnosticTypes" > /evidence/header-severity-tests.txt 2>&1 || { cat /evidence/header-severity-tests.txt; exit 1; }
cat /evidence/header-severity-tests.txt
grep -q -- "--- PASS: TestPinnedDiagnosticTypes" /evidence/header-severity-tests.txt
go build -trimpath -buildvcs=false -o /evidence/quilons-clang worker.go
go version -m /evidence/quilons-clang > /evidence/bridge-buildinfo.txt
go list -deps -json worker.go > /evidence/bridge-dependencies.jsons
readelf -l -d /evidence/quilons-clang > /evidence/bridge-elf.txt
if grep -E 'INTERP|NEEDED|Requesting program interpreter' /evidence/bridge-elf.txt; then exit 1; fi
cp /usr/local/go/LICENSE /evidence/bridge-notices/LICENSE
[ ! -f /usr/local/go/PATENTS ] || cp /usr/local/go/PATENTS /evidence/bridge-notices/PATENTS
python3 -B /package/bridge-notices.py /evidence/bridge-dependencies.jsons /evidence/bridge-notices

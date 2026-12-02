set -eu
umask 022
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPATH=/work/gopath GOMODCACHE=/work/modules GOCACHE=/work/cache GOPROXY=off GOSUMDB=off GOVCS='*:off' GOFLAGS= CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTELEMETRY=off GOEXPERIMENT= GOFIPS140=off
[ "$(go env GOVERSION)" = go1.27.4 ]
for n in effective-build.mod effective-build.sum checksum-additions.txt compiled-module-inventory.json gosec-buildinfo.txt go-toolchain-files.sha256; do cmp "/evidence/$n" "/package/reviewed-$n"; done
printf '%s\n' '7e08fec8c135dd9833d0063c0bacd352b10ba3da03ee10f5b4343bdbf5d3941e  /work/bin/gosec' | sha256sum -c -
cd /package
GO111MODULE=off go test -count=1 -v worker.go worker_test.go > /evidence/worker-tests.txt
GO111MODULE=off go build -trimpath -buildvcs=false -o /work/bin/quilons-gosec worker.go
GO111MODULE=off go build -trimpath -buildvcs=false -o /work/bin/select-runtime select-runtime.go
/work/bin/select-runtime --elf /work/bin/gosec
/work/bin/select-runtime --elf /work/bin/quilons-gosec
go version -m /work/bin/quilons-gosec > /evidence/bridge-buildinfo.txt
for executable in /usr/local/go/bin/go /usr/local/go/pkg/tool/linux_amd64/asm /usr/local/go/pkg/tool/linux_amd64/compile /usr/local/go/pkg/tool/linux_amd64/link; do go version -m "$executable"; done > /evidence/selected-toolchain-buildinfo.txt
sha256sum /work/bin/quilons-gosec > /evidence/bridge-sha256.txt
mkdir /work/rootfs
# No test data, command sources, C runtime, race objects or base OS are copied.
go list -deps -json std > /work/std.json
/work/bin/select-runtime /usr/local/go /work/std.json /package/reviewed-go-toolchain-files.sha256 /work/rootfs > /evidence/selected-runtime.sha256
cp /work/bin/gosec /work/bin/quilons-gosec /work/rootfs/
mkdir -p /work/rootfs/third-party/gosec /work/rootfs/third-party/toolchain
cp -R /evidence/notices/. /work/rootfs/third-party/gosec/
(cd /evidence/toolchain-notices; find . -type f \( -name LICENSE -o -name PATENTS -o -name NOTICE -o -name COPYING \) ! -path '*/testdata/*' ! -path '*/_gen/*' -exec cp --parents '{}' /work/rootfs/third-party/toolchain/ \;)
# Remove write permissions from all shipped files; permit non-root runtime read access.
find /work/rootfs -type d -exec chmod 0755 '{}' +
find /work/rootfs -type f -exec chmod 0644 '{}' +
chmod 0755 /work/rootfs/gosec /work/rootfs/quilons-gosec /work/rootfs/go/bin/go /work/rootfs/go/pkg/tool/linux_amd64/asm /work/rootfs/go/pkg/tool/linux_amd64/compile /work/rootfs/go/pkg/tool/linux_amd64/link
# Record embedded data and source license markers for the final exact worker review.
(cd /work/rootfs; find go/src -type f ! -name '*.go' ! -name '*.s' ! -name '*.h' -print | sort) > /evidence/runtime-non-source-files.txt
(cd /work/rootfs; grep -rInE -m 5 'SPDX-License-Identifier:|GNU General Public License|GNU Lesser General Public License|GNU Affero General Public License|[Nn]on[Cc]ommercial|[Nn]on-commercial|Copyright .*' go/src --include='*.go' --include='*.h' --include='*.s' || test "$?" = 1) > /evidence/runtime-source-license-markers.txt
(cd /work/rootfs; find . -type f -print0 | sort -z | xargs -0 sha256sum) > /evidence/rootfs.sha256
# Build context contains a tar of the controlled root only. No source or OS builder layers.
tar --format=posix --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner --pax-option=delete=atime,delete=ctime -C /work/rootfs -cf /context/rootfs.tar .
sha256sum /context/rootfs.tar > /evidence/rootfs-tar.sha256

set -eu
umask 022
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPATH=/work/gopath GOMODCACHE=/work/modules GOCACHE=/work/cache GOPROXY=off GOSUMDB=off GOVCS='*:off' GOFLAGS= CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 GOTELEMETRY=off GOEXPERIMENT= GOFIPS140=off
[ "$(go env GOVERSION)" = go1.27.4 ]
printf '%s\n' '55c1df22eee411e36b39ce7879d333bb5b2748acf7b966aded554b8d502fd4db  /prior/rootfs.tar' | sha256sum -c -
cd /package
GO111MODULE=off go test -count=1 -v worker.go worker_test.go > /evidence/worker-tests.txt
GO111MODULE=off go build -trimpath -buildvcs=false -o /work/quilons-gosec worker.go
GO111MODULE=off go build -trimpath -buildvcs=false -o /work/select-runtime select-runtime.go
/work/select-runtime --elf /work/quilons-gosec
go version -m /work/quilons-gosec > /evidence/bridge-buildinfo.txt
sha256sum /work/quilons-gosec > /evidence/bridge-sha256.txt
mkdir /work/rootfs
tar --no-same-owner -xf /prior/rootfs.tar -C /work/rootfs
cp /work/quilons-gosec /work/rootfs/quilons-gosec
chmod 0755 /work/rootfs/quilons-gosec
(cd /work/rootfs; find . -type f -print0 | sort -z | xargs -0 sha256sum) > /evidence/rootfs.sha256
tar --format=posix --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner --pax-option=delete=atime,delete=ctime -C /work/rootfs -cf /context/rootfs.tar .
sha256sum /context/rootfs.tar > /evidence/rootfs-tar.sha256

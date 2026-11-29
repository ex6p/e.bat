#!/bin/sh
# Cross-compile e.bat for many platforms (including Termux/Android).
set -e
mkdir -p dist

TARGETS="
linux/amd64
linux/arm64
linux/arm
linux/386
linux/riscv64
linux/mips
linux/mipsle
linux/s390x
linux/ppc64le
freebsd/amd64
darwin/amd64
darwin/arm64
"

for t in $TARGETS; do
  os=${t%/*}
  arch=${t#*/}
  out="dist/e.bat-$os-$arch"
  [ "$os" = "windows" ] && out="$out.exe"
  echo ">> $t -> $out"
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$out" .
done

echo "done:"
ls -lh dist
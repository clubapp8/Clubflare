#!/bin/sh
set -e
for t in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64 android/arm64; do
  os=${t%/*}; arch=${t#*/}; ext=; [ $os = windows ] && ext=.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o dist/clubflare-$os-$arch$ext .
done

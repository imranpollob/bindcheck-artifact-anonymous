#!/bin/sh
# usage: pin.sh <dest-dir> <github-owner/repo> <sha>   (exact-commit fetch, no history)
set -e
d="$1"; r="$2"; s="$3"
mkdir -p "$d"; cd "$d"
git init -q .; git remote add origin "https://github.com/$r" 2>/dev/null || true
git fetch -q --depth 1 origin "$s"; git checkout -q FETCH_HEAD
echo "$d @ $(git rev-parse HEAD)"

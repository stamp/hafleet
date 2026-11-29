#!/bin/sh
# Usage: scripts/release.sh 0.2.0
# Sets the HA app version, commits and tags. Push with: git push --follow-tags
set -eu

version="${1:?usage: $0 X.Y.Z}"
case "$version" in
  v*) echo "give the version without a leading v" >&2; exit 1 ;;
esac

if [ -n "$(git status --porcelain)" ]; then
  echo "working tree is not clean" >&2
  exit 1
fi

sed -i.bak -E "s/^version: .*/version: \"$version\"/" apps/haos/config.yaml
rm -f apps/haos/config.yaml.bak

git add apps/haos/config.yaml
git commit -m "Release v$version"
git tag -a "v$version" -m "v$version"
echo "Tagged v$version. Push with: git push --follow-tags"

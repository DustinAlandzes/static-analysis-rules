#!/usr/bin/env bash
# Download pre/post source tarballs for every entry in cves.json into work/<id>/{pre,post}.
# Uses codeload.github.com (git clone of upstream repos is unavailable in this sandbox).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p work/cache
python3 - <<'PY' | while read -r id repo sha side; do
import json
for c in json.load(open("cves.json"))["cves"]:
    for side in ("pre", "post"):
        print(c["id"], c["repo"], c[side + "_sha"], side)
PY
  dest="work/$id/$side"
  if [ -n "$(ls -A "$dest" 2>/dev/null)" ]; then continue; fi
  tarball="work/cache/$(echo "$repo" | tr / _)-$sha.tar.gz"
  [ -s "$tarball" ] || curl -fsSL --retry 3 -o "$tarball" "https://codeload.github.com/$repo/tar.gz/$sha"
  mkdir -p "$dest"
  tar -xzf "$tarball" -C "$dest" --strip-components=1
  echo "fetched $id $side ($sha)"
done

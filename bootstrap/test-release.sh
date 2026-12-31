#!/bin/bash
# Test the published layout without relying on a host Git or Python.
set -euo pipefail
url=$1 tag=$2 rev=$3
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
tar -xf "/dist/mio-$tag-linux-x86_64.tar"
kit="$work/mio-$tag-linux-x86_64"
tar -xzf "$kit/git.tar.gz"
export PATH="$work/bin:$PATH" GIT_EXEC_PATH="$work/libexec/git-core"
git init -q --template= --object-format=sha256 framework
git -C framework fetch --no-tags "$url" "refs/tags/$tag:refs/tags/$tag"
test "$(git -C framework rev-parse "$tag^{commit}")" = "$rev"
git -C framework bundle create "$work/framework.bundle" "refs/tags/$tag"
git init -q --template= --object-format=sha256 -b main site
cat >site/framework.lock <<LOCK
schema = 1
[framework]
repository = "$url"
version = "$tag"
object_format = "sha256"
commit = "$rev"
tree = "$(git -C framework rev-parse "$rev^{tree}")"
[compatibility]
config = 1
hook = 1
receipt = 1
state = 1
[runtime]
python_minimum = "3.12"
python_series = "3.14"
LOCK
git -C site add framework.lock
git -C site -c user.name=Test -c user.email=test@example.invalid commit -qm fixture
git -C site bundle create "$work/site.bundle" refs/heads/main
site_rev=$(git -C site rev-parse HEAD)
unset GIT_EXEC_PATH
export PATH=/usr/bin:/bin
pin=$(sha256sum "$kit/bootstrap.lock" | cut -d' ' -f1)
"$kit/bootstrap.sh" "$kit" "$pin" "$work/ready" "$work/site.bundle" "$site_rev" main "$url" "$work/framework.bundle"
ready/python/*/bin/python3.14 -IBS ready/framework/bootstrap/stage1.py new --target "$work/demo" --site demo --zone UTC

#!/bin/bash
# Build on Debian 11 amd64. Arguments: tag, commit, tree, new output directory.
set -euo pipefail
umask 022
tag=$1 commit=$2 tree=$3 out=$4
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]
[[ $commit =~ ^[0-9a-f]{64}$ && $tree =~ ^[0-9a-f]{64}$ && $out = /* ]]
[[ $(uname -sm) = 'Linux x86_64' ]]
src=$(cd "$(dirname "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
fetch() {
    curl -qfsSL --retry 3 --proto '=https' --proto-redir '=https' -o "$1" "$2"
    echo "$3  $1" | sha256sum --check
}

gv=2.98.0
pv=3.14.11
datecode=20261215
fetch git.tar.xz "https://www.kernel.org/pub/software/scm/git/git-$gv.tar.xz" \
    e47d8a27b093a7f1c3bb7dd0b11af9a9f187b14b62349033f45e7e3c7ad15725
fetch python.tar.zst "https://github.com/astral-sh/python-build-standalone/releases/download/$datecode/cpython-$pv%2B$datecode-x86_64-unknown-linux-gnu-pgo%2Blto-full.tar.zst" \
    10dca0b1914c61388687fa58b5df47b9aed7ced8aa0738c19775577d65a8ea74

tar -xf git.tar.xz
tar --zstd -xf python.tar.zst python/install python/licenses
make -s -C "git-$gv" -j"$(nproc)" prefix=/usr NO_GETTEXT=1 NO_PERL=1 NO_PYTHON=1 \
    NO_TCLTK=1 NO_RUST=1 NO_OPENSSL=1 NO_EXPAT=1 CFLAGS='-O2' git git-remote-http
mkdir -p git/bin git/libexec/git-core
install -m 755 "git-$gv/git" git/bin/
for name in git git-upload-pack; do
    install -m 755 git/bin/git "git/libexec/git-core/$name"
done
for name in git-remote-http git-remote-https; do
    install -m 755 "git-$gv/git-remote-http" "git/libexec/git-core/$name"
done
cp "git-$gv/COPYING" git/
archive=(tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --hard-dereference)
"${archive[@]}" -czf git.tar.gz -C git bin libexec COPYING
"${archive[@]}" --dereference --exclude=__pycache__ --exclude=site-packages \
    -czf python.tar.gz -C python/install bin/python3.14 lib/python3.14 lib/libpython3.14.so.1.0

name="mio-$tag-linux-x86_64"
python/install/bin/python3.14 -IBS "$src/bootstrap/pack.py" "$name" \
    --python "$pv+$datecode" python.tar.gz --git "$gv" git.tar.gz
cp "$src/LICENSE" "$src/bootstrap/release.sh" "$src/bootstrap/pack.py" "$name/"
cp -r python/licenses "$name/"
cp git.tar.xz "$name/git-$gv.tar.xz"
printf 'commit %s\ntree %s\n' "$commit" "$tree" > "$name/REVISION"
chmod 755 "$name/bootstrap.sh"
cat > "$name/README.txt" <<'HELP'
Mio bootstrap for Debian 11/12/13 x86_64. Requires ca-certificates, libcurl,
zlib and tzdata. Use a private working directory and a verified release archive.
For a running Docker host, set reuse_docker = true under [host] in site.toml
with [features] docker enabled. Omit APT inputs and --target in Stage 2.
Docker APT initialization is available on Debian 12/13 only.
Set DEPLOY to the HTTPS deployment repository URL, REV to its SHA-256
commit, BRANCH to its branch and FRAMEWORK to the trusted framework URL.
Use .git URLs without credentials. From the extracted directory run

  pin=$(sha256sum bootstrap.lock | cut -d' ' -f1)
  ./bootstrap.sh "$PWD" "$pin" "$PWD/ready" "$DEPLOY" "$REV" "$BRANCH" "$FRAMEWORK"

For offline use, set DEPLOY to an absolute bundle path and append the
absolute path of the framework bundle as the last argument. Check
ready/acquired.json before continuing. No services are started.
HELP
mkdir "$out"
"${archive[@]}" -cf "$out/$name.tar" "$name"
(cd "$out" && sha256sum "$name.tar" | tee SHA256SUMS)

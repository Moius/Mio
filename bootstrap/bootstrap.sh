#!/bin/sh
# The operator verifies this entry point independently before running it.
set -eu
umask 077
unset CDPATH ENV BASH_ENV TAR_OPTIONS GZIP PYTHONHOME PYTHONPATH
[ "$#" -eq 7 ] || [ "$#" -eq 8 ] || exit 2
source=$1 pin=$2 root=$3
shift 3
case "$source" in https://*@*|https://*\?*|https://*\#*) exit 2;; esac
case "$root" in /*) ;; *) exit 2;; esac
[ ! -e "$root" ] && [ ! -L "$root" ] || exit 2
echo "$pin" | grep -Eq '^[0-9a-f]{64}$' && [ "${#pin}" = 64 ] || exit 2
tmp=$(mktemp -d "$root.tmp.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP TERM INT
get() {
    case "$source" in
      https://*) curl -q --proto '=https' --fail --silent --show-error --max-time 600 -o "$tmp/$1" "$source/$1" ;;
      /*) cp -- "$source/$1" "$tmp/$1" ;;
      *) exit 2;;
    esac
    printf '%s  %s\n' "$2" "$1" | (cd "$tmp" && sha256sum --check --status -)
}
get bootstrap.lock "$pin"
{
  read -r py a pv
  read -r git b gv
  read -r app c api
  if read -r extra; then exit 2; fi
} < "$tmp/bootstrap.lock"
[ "$a $b $c $api" = "python.tar.gz git.tar.gz stage.pyz 1" ] || exit 2
for hash in "$py" "$git" "$app"; do
    [ "${#hash}" = 64 ] && echo "$hash" | grep -Eq '^[0-9a-f]{64}$' || exit 2
done
get python.tar.gz "$py"
get git.tar.gz "$git"
get stage.pyz "$app"
mkdir "$tmp/seed"
tar --no-same-owner -xzf "$tmp/python.tar.gz" -C "$tmp/seed"
seed="$tmp/seed/bin/python3"
[ -x "$seed" ] || seed="$tmp/seed/bin/python3.14"
"$seed" -IBS "$tmp/stage.pyz" "$tmp" "$@"
mv -T -- "$tmp/ready" "$root"

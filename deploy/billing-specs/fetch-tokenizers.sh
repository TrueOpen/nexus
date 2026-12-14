#!/usr/bin/env bash
# fetch-tokenizers.sh: download the tokenizer files the billing specs pin, and verify each one
# against the sha256 in SOURCES.tsv (the same sha256 the spec files pin as tokenizer_sha256 /
# tokenizer_config_sha256, and the registered models' manifests pin for tokenizer.json).
#
# Usage: fetch-tokenizers.sh [-s SOURCES.tsv] [DEST_DIR]
#
#   DEST_DIR     where the files go, at their local_file paths (default: the directory of
#                SOURCES.tsv, i.e. next to the spec files, which is where the specs look).
#   -s FILE      the sources table (default: SOURCES.tsv next to this script).
#
# Environment:
#   HF_ENDPOINT  base URL to download from (default https://huggingface.co); a mirror must serve
#                <base>/<repo>/resolve/<commit>/<file> like Hugging Face.
#   HF_TOKEN     optional bearer token for gated repositories.
#
# Each file is fetched at the pinned commit, written to a temporary file, and moved into place only
# when its sha256 matches; a file already present with the right sha256 is kept. A mismatch or a
# download failure never puts the downloaded bytes in place, and makes the script exit 1 (after
# trying the remaining rows). The sha256 is the only thing that makes a copy trustworthy, not the
# mirror; the Builder checks it again when it loads the specs.
set -u -o pipefail

here=$(cd "$(dirname "$0")" && pwd)
sources="$here/SOURCES.tsv"
while getopts "s:h" opt; do
	case "$opt" in
	s) sources=$OPTARG ;;
	h)
		sed -n '2,21p' "$0"
		exit 0
		;;
	*) exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[ -r "$sources" ] || { echo "fetch-tokenizers: cannot read $sources" >&2; exit 2; }
dest=${1:-$(cd "$(dirname "$sources")" && pwd)}
base=${HF_ENDPOINT:-https://huggingface.co}
base=${base%/}

if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
	echo "fetch-tokenizers: need sha256sum or shasum" >&2
	exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "fetch-tokenizers: need curl" >&2; exit 2; }

auth=()
if [ -n "${HF_TOKEN:-}" ]; then
	auth=(-H "Authorization: Bearer $HF_TOKEN")
fi

failed=0
fetched=0
line=0
while IFS=$'\t' read -r local_file repo commit upstream_file want _rest; do
	line=$((line + 1))
	[ "$line" -eq 1 ] && continue # header
	[ -z "${local_file:-}" ] && continue
	want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
	case "$local_file" in
	/* | *..*)
		echo "FAIL $local_file: local_file must be a relative path inside DEST_DIR" >&2
		failed=1
		continue
		;;
	esac
	if ! printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$' || ! printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$'; then
		echo "FAIL $local_file: SOURCES.tsv row needs a 40-hex commit and a 64-hex sha256" >&2
		failed=1
		continue
	fi
	target="$dest/$local_file"
	mkdir -p "$(dirname "$target")"
	if [ -f "$target" ] && [ "$(sha256 "$target")" = "$want" ]; then
		echo "OK   $local_file (already present, sha256 $want)"
		fetched=$((fetched + 1))
		continue
	fi
	url="$base/$repo/resolve/$commit/$upstream_file"
	tmp=$(mktemp "$target.partial.XXXXXX") || { failed=1; continue; }
	if ! curl -fsSL --retry 3 --connect-timeout 20 ${auth[@]+"${auth[@]}"} -o "$tmp" "$url"; then
		echo "FAIL $local_file: download $url failed" >&2
		rm -f "$tmp"
		failed=1
		continue
	fi
	got=$(sha256 "$tmp")
	if [ "$got" != "$want" ]; then
		echo "FAIL $local_file: $url has sha256 $got, SOURCES.tsv pins $want" >&2
		rm -f "$tmp"
		failed=1
		continue
	fi
	chmod 0644 "$tmp"
	mv -f "$tmp" "$target"
	echo "OK   $local_file (sha256 $want, from $url)"
	fetched=$((fetched + 1))
done <"$sources"

if [ "$failed" -ne 0 ]; then
	echo "fetch-tokenizers: FAILED ($fetched ok); a spec whose tokenizer is missing is skipped by the Builder" >&2
	exit 1
fi
echo "fetch-tokenizers: $fetched files verified in $dest"

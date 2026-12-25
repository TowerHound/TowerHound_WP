#!/usr/bin/env bash
# Builds dist/towerhound-<version>.zip from the working tree, leaving out paths listed in .distignore.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^ \* Version: *//p' towerhound.php | head -n1)
out="dist/towerhound-${version}.zip"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/towerhound" dist
excludes=()
while IFS= read -r line; do
  [ -n "$line" ] && excludes+=(--exclude="./$line")
done < .distignore
tar -cf - "${excludes[@]}" . | tar -xf - -C "$stage/towerhound"
rm -f "$out"
if command -v zip >/dev/null 2>&1; then
  (cd "$stage" && zip -qr - towerhound) > "$out"
else
  php -r '$z = new ZipArchive(); $z->open($argv[2], ZipArchive::CREATE); $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($argv[1], FilesystemIterator::SKIP_DOTS)); foreach ($it as $f) { $z->addFile($f->getPathname(), substr($f->getPathname(), strlen($argv[1]) + 1)); } $z->close();' "$stage" "$PWD/$out"
fi
echo "$out"
if grep -q 'const RULE_KEYS = array();' src/Connect/Trust.php; then
  echo "Warning: Trust::RULE_KEYS is empty. This build never downloads signatures; do not release it." >&2
fi

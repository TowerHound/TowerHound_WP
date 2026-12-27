#!/usr/bin/env bash
# Builds dist/towerhound-<version>.zip from the working tree, leaving out paths listed in .distignore.
# With "directory" it builds dist/towerhound-<version>-directory.zip for WordPress.org, which must not update itself.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:-}
[ -z "$target" ] || [ "$target" = directory ] || { echo "usage: $0 [directory]" >&2; exit 2; }
version=$(sed -n 's/^ \* Version: *//p' towerhound.php | head -n1)
out="dist/towerhound-${version}${target:+-$target}.zip"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/towerhound" dist
excludes=()
while IFS= read -r line; do
  [ -n "$line" ] && excludes+=(--exclude="./$line")
done < .distignore
tar -cf - "${excludes[@]}" . | tar -xf - -C "$stage/towerhound"
plugin="$stage/towerhound"
if [ "$target" = directory ]; then
  rm -r "$plugin/src/Update"
  sed -i.bak '/^ \* Update URI:/d' "$plugin/towerhound.php"
  sed -i.bak '/^<!-- updates -->$/,/^<!-- \/updates -->$/d' "$plugin/readme.txt"
  rm "$plugin/towerhound.php.bak" "$plugin/readme.txt.bak"
  if grep -rnE 'get\.towerhound\.com|Update URI: +https|site_transient_update|upgrader_pre|plugins_api' "$plugin" --include='*.php' --include='*.txt'; then
    echo "The build for the directory still has parts of the updater." >&2
    exit 1
  fi
else
  sed -i.bak '/^<!-- \/\{0,1\}updates -->$/d' "$plugin/readme.txt"
  rm "$plugin/readme.txt.bak"
fi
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

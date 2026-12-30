#!/usr/bin/env bash
# Installs a WordPress network with the plugin from the working tree and checks it from the outside and the inside.
#
#   tests/multisite/run.sh subdir|subdomain
#
# Needs PHP with curl and mysqli, WP-CLI and an empty database. Settings, all from the environment:
#   WP_CLI       path of wp-cli.phar
#   WP_SOURCE    folder with WordPress; it is copied
#   DB_HOST, DB_USER, DB_PASSWORD, DB_NAME   the database, whose tables are deleted
#   LAB_PORT     port for the test server on 127.0.0.1; it takes the next one as well
set -euo pipefail
layout=$1
here=$(cd "$(dirname "$0")" && pwd)
export LAB_PORT=${LAB_PORT:-8890}
export LAB; LAB=$(mktemp -d)
servers=()
cleanup() { [ ${#servers[@]} = 0 ] || kill "${servers[@]}" 2>/dev/null || true; [ -n "${KEEP_LAB:-}" ] || rm -rf "$LAB"; }
trap cleanup EXIT

wp() { php -d display_errors=0 -d memory_limit=512M -d error_reporting=8191 "$WP_CLI" --path="$LAB/site" "$@"; }

cp -r "$WP_SOURCE" "$LAB/site"
mkdir -p "$LAB/site/wp-content/mu-plugins" "$LAB/site/wp-content/plugins/towerhound"
cp "$here/lab.php" "$LAB/site/wp-content/mu-plugins/"
(cd "$here/../.." && tar -cf - $(ls -A | grep -vxFf .distignore)) | tar -xf - -C "$LAB/site/wp-content/plugins/towerhound"
# The panel of this test signs with the key pair of the unit tests.
key=Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=
sed -i "s#'cmd-2026-a' => '[^']*'#'test' => '$key'#" "$LAB/site/wp-content/plugins/towerhound/src/Connect/Trust.php"

wp config create --skip-check --dbhost="$DB_HOST" --dbname="$DB_NAME" --dbuser="$DB_USER" --dbpass="${DB_PASSWORD:-}" --extra-php <<PHP
define( 'WP_DEBUG', true );
define( 'WP_DEBUG_DISPLAY', false );
define( 'WP_DEBUG_LOG', true );
define( 'DISABLE_WP_CRON', true );
define( 'AUTOMATIC_UPDATER_DISABLED', true );
PHP
wp db reset --yes >/dev/null
flags=(); [ "$layout" = subdomain ] && flags=(--subdomains)
wp core multisite-install "${flags[@]}" --url=http://network.test --title=Main --admin_user=root --admin_password=root-pass --admin_email=root@network.test --skip-email >/dev/null
for site in one two; do wp site create --slug=$site >/dev/null; done
main=http://network.test
if [ "$layout" = subdomain ]; then one=http://one.network.test; two=http://two.network.test; else one=$main/one; two=$main/two; fi
# Anna administrates the main site and one other site, which is as much as somebody can without the network.
wp user create anna anna@network.test --role=administrator --user_pass=anna-pass --url=$main >/dev/null
wp user set-role anna administrator --url=$one >/dev/null

# Two of them: before PHP 7.4 a server answers one request at a time, and the site sends requests to itself.
for port in "$LAB_PORT" "$((LAB_PORT + 1))"; do
  PHP_CLI_SERVER_WORKERS=5 php -d display_errors=0 -d opcache.enable_cli=1 -d opcache.revalidate_freq=0 -d error_reporting=8191 -d memory_limit=256M -S "127.0.0.1:$port" "$here/router.php" >"$LAB/server-$port.log" 2>&1 &
  servers+=($!)
done
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$((LAB_PORT + 1))/wp-includes/version.php" && break; sleep 0.1; done

echo "== $layout, WordPress $(wp core version), PHP $(php -r 'echo PHP_VERSION;')"
export MAIN=$main ONE=$one TWO=$two
echo "-- A single site"
if wp plugin activate towerhound --url=$one >"$LAB/out.txt" 2>&1; then echo "FAIL: activated for one site"; exit 1; fi
grep -q 'cannot be activated for a single site' "$LAB/out.txt" || { cat "$LAB/out.txt"; echo "FAIL: no explanation"; exit 1; }
[ -z "$(wp db query "SHOW TABLES LIKE '%th\\_%'" --skip-column-names)" ] || { echo "FAIL: tables without an activation"; exit 1; }
echo "ok   is refused with an explanation, and nothing is left"
# Left over from the time before the site became a network.
wp option update towerhound_settings '{"login_max_attempts":4}' --format=json --url=$main >/dev/null
echo "-- The network"
wp plugin activate towerhound --network >/dev/null
wp eval-file "$here/check.php" --url=$main
echo "-- Without the plugin"
wp plugin deactivate towerhound --network >/dev/null
wp eval-file "$here/gone.php" deactivated --url=$main --skip-plugins
wp plugin uninstall towerhound >/dev/null
wp eval-file "$here/gone.php" deleted --url=$main
log="$LAB/site/wp-content/debug.log"
if [ -f "$log" ] && grep -iE 'towerhound|translation loading' "$log"; then echo "FAIL: messages in the error log"; exit 1; fi
echo "ok   nothing in the error log"

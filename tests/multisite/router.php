<?php
/**
 * Router for the web server that is built into PHP: does what the rewrite rules of a WordPress network do. The server listens
 * on another port than the addresses of the sites say, see lab.php. X-Test-Remote names the address of the visitor.
 *
 * @package TowerHound
 */

$root = getenv( 'LAB' ) . '/site';
if ( isset( $_SERVER['HTTP_X_TEST_REMOTE'] ) ) {
	$_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_TEST_REMOTE'];
}
$_SERVER['SERVER_PORT'] = '80';
$_SERVER['SERVER_ADDR'] = '127.0.0.1';

$path = rawurldecode( (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH ) );
foreach ( array( $path, preg_replace( '~^/[_0-9a-zA-Z-]+(?=/(wp-|.*\.php$))~', '', $path ) ) as $name ) {
	$file = $root . $name;
	if ( is_dir( $file ) && is_file( rtrim( $file, '/' ) . '/index.php' ) ) {
		$name = rtrim( $name, '/' ) . '/index.php';
		$file = $root . $name;
	}
	if ( is_file( $file ) && '/' !== $path ) {
		break;
	}
	$file = '';
}
if ( '' !== $file && '.php' !== substr( $file, -4 ) ) {
	readfile( $file );
	return;
}
$name                       = '' === $file ? '/index.php' : $name;
$_SERVER['SCRIPT_NAME']     = $name;
$_SERVER['PHP_SELF']        = $name;
$_SERVER['SCRIPT_FILENAME'] = $root . $name;
unset( $path, $file );
chdir( dirname( $root . $name ) );
require $root . $name;

<?php
/**
 * Prepares a release of the plugin, see "How the plugin is updated" in README.md.
 *
 *   php bin/release.php manifest <zip>                                     prints the text to sign
 *   php bin/release.php seal <zip> <manifest> <signature> [<key ID>]       prints stable.json
 *
 * @package TowerHound
 */

// phpcs:disable WordPress -- command line tool, runs without WordPress and is not part of the zip.

define( 'ABSPATH', __DIR__ . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';
if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) && is_file( dirname( __DIR__ ) . '/vendor/autoload.php' ) ) {
	require dirname( __DIR__ ) . '/vendor/autoload.php'; // Brings sodium_compat.
}

use TowerHound\Update\Release;

function fail( $message ) {
	fwrite( STDERR, $message . "\n" );
	exit( 1 );
}

function manifest( $file ) {
	$zip = new ZipArchive();
	if ( true !== $zip->open( $file ) ) {
		fail( 'Cannot open ' . $file );
	}
	$plugin = (string) $zip->getFromName( 'towerhound/towerhound.php' );
	$readme = (string) $zip->getFromName( 'towerhound/readme.txt' );
	if ( false === $zip->locateName( 'towerhound/src/Update/Release.php' ) ) {
		fail( 'This is the build for the WordPress.org directory.' );
	}
	$zip->close();
	$head    = function ( $text, $name ) {
		return preg_match( '/^[ \t*]*' . preg_quote( $name, '/' ) . ':[ \t]*(\S+)[ \t]*$/m', $text, $m ) ? $m[1] : fail( 'No header "' . $name . '"' );
	};
	$version = $head( $plugin, 'Version' );
	if ( $version !== $head( $readme, 'Stable tag' ) ) {
		fail( 'towerhound.php and readme.txt have different versions.' );
	}
	if ( ! preg_match( '/^= ' . preg_quote( $version, '/' ) . ' =\n((?:\* .+\n)+)/m', $readme, $m ) ) {
		fail( 'readme.txt has no changelog for ' . $version );
	}
	$changes = array_map(
		function ( $line ) {
			return str_replace( array( '**', '`' ), '', substr( $line, 2 ) );
		},
		explode( "\n", trim( $m[1] ) )
	);
	return array(
		'v'            => 1,
		'product'      => Release::PRODUCT,
		'version'      => $version,
		'released_at'  => time(),
		'size'         => filesize( $file ),
		'sha256'       => hash_file( 'sha256', $file ),
		'requires'     => $head( $plugin, 'Requires at least' ),
		'requires_php' => $head( $plugin, 'Requires PHP' ),
		'tested'       => $head( $readme, 'Tested up to' ),
		'changes'      => $changes,
	);
}

$command = isset( $argv[1] ) ? $argv[1] : '';
if ( 'manifest' === $command && 3 === $argc ) {
	echo json_encode( manifest( $argv[2] ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
} elseif ( 'seal' === $command && $argc >= 5 ) {
	$text     = (string) file_get_contents( $argv[3] );
	$envelope = array(
		'key_id'       => isset( $argv[5] ) ? $argv[5] : 'rel-2026-a',
		'manifest'     => base64_encode( $text ),
		'manifest_sig' => preg_replace( '/\s+/', '', $argv[4] ),
	);
	$release  = Release::open( $envelope );
	if ( ! $release ) {
		fail( 'The signature does not belong to this manifest.' );
	}
	if ( ! Release::is_package( $release, $argv[2] ) ) {
		fail( 'The zip is not the one in the manifest.' );
	}
	// The site and people read the version and the checksum from here. Only the signed manifest counts for the plugin.
	echo json_encode( array( 'version' => $release['version'], 'url' => $release['url'], 'sha256' => $release['sha256'] ) + $envelope, JSON_UNESCAPED_SLASHES ) . "\n";
} else {
	fail( "usage: php bin/release.php manifest <zip>\n       php bin/release.php seal <zip> <manifest> <signature> [<key ID>]" );
}

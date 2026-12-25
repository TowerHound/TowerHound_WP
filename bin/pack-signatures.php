<?php
/**
 * Writes data/signatures.json, the set that comes with the plugin, from the readable resources/signatures.json.
 *
 * The plugin must not contain the patterns as plain text: they look like the malware they describe, and the scanner of a
 * hosting company would report the plugin. The format is the one of the packages from TowerHound (src/Rules/Package.php).
 *
 * Usage: php bin/pack-signatures.php
 */

// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.DiscouragedPHPFunctions -- runs without WordPress.

$source = json_decode( file_get_contents( dirname( __DIR__ ) . '/resources/signatures.json' ), true );
$packed = array(
	'version'  => $source['version'],
	'patterns' => array(),
);
foreach ( $source['signatures'] as $rule ) {
	$rule['anchors']      = array_map( 'base64_encode', $rule['anchors'] );
	$rule['pattern']      = base64_encode( $rule['pattern'] );
	$packed['patterns'][] = $rule;
}
file_put_contents( dirname( __DIR__ ) . '/data/signatures.json', json_encode( $packed, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n" );

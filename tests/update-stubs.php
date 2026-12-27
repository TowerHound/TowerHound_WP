<?php
/**
 * What the updater needs in addition to repair-stubs.php. The key that signs releases is replaced by one of the tests.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/repair-stubs.php';

define( 'TOWERHOUND_FILE', TOWERHOUND_DIR . 'towerhound.php' );

class WP_Error {
	public $code;
	public function __construct( $code, $message ) {
		$this->code = $code;
	}
}
function plugin_basename( $file ) {
	return substr( $file, strlen( WP_PLUGIN_DIR ) + 1 );
}
function plugins_url( $path, $file ) {
	return 'http://site.test/wp-content/plugins/' . dirname( plugin_basename( $file ) ) . '/' . $path;
}
function esc_html__( $text, $domain ) {
	return esc_html( $text );
}
// Stores no more than the limit, like the original.
function wp_safe_remote_get( $url, $args ) {
	$GLOBALS['th_site']['limit'] = $args['limit_response_size'];

	$response = wp_remote_get( $url, $args );
	file_put_contents( $args['filename'], substr( file_get_contents( $args['filename'] ), 0, $args['limit_response_size'] ) );
	return $response;
}

define( 'TOWERHOUND_TEST_SEED', base64_encode( str_repeat( 'r', 32 ) ) );
$file = tempnam( sys_get_temp_dir(), 'th' );
file_put_contents(
	$file,
	preg_replace(
		"/('rel-2026-a' => ')[^']+/",
		'${1}' . TowerHound\Connect\KeyPair::from_seed( TOWERHOUND_TEST_SEED )->public_key(),
		file_get_contents( dirname( __DIR__ ) . '/src/Update/Release.php' )
	)
);
require $file;
unlink( $file );

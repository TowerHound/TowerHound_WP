<?php
// Ordinary plugin code that must not match any signature.
function example_handle_upload() {
	if ( ! isset( $_POST['nonce'] ) || ! wp_verify_nonce( sanitize_key( $_POST['nonce'] ), 'upload' ) ) {
		return;
	}
	$name = sanitize_file_name( wp_unslash( $_FILES['file']['name'] ) );
	$data = base64_decode( 'aGVsbG8=' );
	$cmd  = escapeshellarg( 'ls' );
	echo esc_html( $name . $data . $cmd );
	$json = json_decode( file_get_contents( 'php://input' ), true );
	include __DIR__ . '/templates/view.php';
	$result = preg_replace( '/[^a-z]/i', '', 'abc' );
	add_action( 'init', 'example_init' );
}

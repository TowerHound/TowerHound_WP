<?php
/**
 * PHPUnit bootstrap: loads the WordPress-independent classes (rules, signature engine, helpers).
 *
 * @package TowerHound
 */

define( 'ABSPATH', sys_get_temp_dir() . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';
require __DIR__ . '/dns-stubs.php'; // No test asks the real DNS.

// Texts are translated by WordPress at run time; the tests read the originals.
if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}

// Short versions of the WordPress functions that the firewall uses. They remove what the originals remove.
if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return is_array( $value ) ? array_map( 'wp_unslash', $value ) : ( is_string( $value ) ? stripslashes( $value ) : $value );
	}
	function wp_parse_url( $url, $component = -1 ) {
		return parse_url( $url, $component );
	}
	function wp_check_invalid_utf8( $text, $strip = false ) {
		if ( 1 === preg_match( '//u', $text ) ) {
			return $text;
		}
		return $strip ? mb_convert_encoding( $text, 'UTF-8', 'UTF-8' ) : '';
	}
	function sanitize_text_field( $text ) {
		$text = preg_replace( '@<(script|style)[^>]*?>.*?</\\1>@si', '', wp_check_invalid_utf8( $text ) );
		$text = preg_replace( '/[\r\n\t ]+/', ' ', strip_tags( $text ) );
		do {
			$text = preg_replace( '/%[a-f0-9]{2}/i', '', $text, -1, $count );
		} while ( $count > 0 );
		return trim( $text );
	}
	function esc_url_raw( $url ) {
		return str_ireplace( array( '%0d', '%0a' ), '', preg_replace( '|[^a-z0-9-~+_.?#=!&;,/:%@$\|*\'()\[\]\x80-\xff]|i', '', $url ) );
	}
	function trailingslashit( $path ) {
		return rtrim( $path, '/\\' ) . '/';
	}
	function wp_normalize_path( $path ) {
		return str_replace( '\\', '/', $path );
	}
}

// The HTTP and transient functions that the checksum download uses. A test sets the response and reads what was stored.
if ( ! function_exists( 'wp_remote_get' ) ) {
	define( 'DAY_IN_SECONDS', 86400 );
	function get_bloginfo( $show = '' ) {
		return '7.2';
	}
	function get_locale() {
		return 'en_US';
	}
	function add_query_arg( $args, $url ) {
		return $url . '?' . http_build_query( $args );
	}
	function get_transient( $key ) {
		return isset( $GLOBALS['th_transients'][ $key ] ) ? $GLOBALS['th_transients'][ $key ] : false;
	}
	function set_transient( $key, $value, $expiration = 0 ) {
		$GLOBALS['th_transients'][ $key ] = $value;
		return true;
	}
	function wp_remote_get( $url, $args = array() ) {
		return $GLOBALS['th_response'];
	}
	function is_wp_error( $thing ) {
		return false;
	}
	function wp_remote_retrieve_response_code( $response ) {
		return $response['code'];
	}
	function wp_remote_retrieve_body( $response ) {
		return $response['body'];
	}
	function validate_file( $file ) {
		if ( false !== strpos( $file, '..' ) || false !== strpos( $file, './' ) ) {
			return 1;
		}
		return ':' === substr( $file, 1, 1 ) ? 2 : 0;
	}
}

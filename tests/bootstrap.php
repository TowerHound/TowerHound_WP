<?php
/**
 * PHPUnit bootstrap: loads the WordPress-independent classes (rules, signature engine, helpers).
 *
 * @package TowerHound
 */

// A directory of its own, because some tests change files below the WordPress root and delete them afterwards.
define( 'ABSPATH', sys_get_temp_dir() . '/towerhound-tests/' );
if ( ! is_dir( ABSPATH ) ) {
	mkdir( ABSPATH );
}
require dirname( __DIR__ ) . '/src/autoload.php';
require __DIR__ . '/dns-stubs.php'; // No test asks the real DNS.

// Texts are translated by WordPress at run time; the tests read the originals.
if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
	function _n( $single, $plural, $number, $domain = 'default' ) {
		return 1 === $number ? $single : $plural;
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

// Reads the headers from the first 8 KB of a file, like the original.
if ( ! function_exists( 'get_file_data' ) ) {
	function get_file_data( $file, $headers ) {
		$start = str_replace( "\r", "\n", (string) file_get_contents( $file, false, null, 0, 8192 ) );
		foreach ( $headers as $key => $name ) {
			$found           = preg_match( '/^(?:[ \t]*<\?php)?[ \t\/*#@]*' . preg_quote( $name, '/' ) . ':(.*)$/mi', $start, $m );
			$headers[ $key ] = $found ? trim( preg_replace( '/\s*(?:\*\/|\?>).*/', '', $m[1] ) ) : '';
		}
		return $headers;
	}
}

<?php
/**
 * Codes of an authenticator app.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

defined( 'ABSPATH' ) || exit;

/**
 * Time-based one-time passwords (RFC 6238) with what every authenticator app supports: SHA-1, 6 digits, 30 seconds.
 *
 * The number of a period is called a step here. Whether a step was used already is up to the caller.
 */
final class Totp {

	const PERIOD = 30;
	const DIGITS = 6;

	/**
	 * Steps before and after the current one whose codes count, for clocks that differ a little and for people who type slowly.
	 */
	const WINDOW = 1;

	/** Letters of base32 (RFC 4648). */
	const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * Makes a new secret of 160 bits.
	 *
	 * @return string Base32.
	 */
	public static function new_secret() {
		$secret = '';
		for ( $i = 0; $i < 32; $i++ ) {
			$secret .= self::LETTERS[ random_int( 0, 31 ) ];
		}
		return $secret;
	}

	/**
	 * Step at a time.
	 *
	 * @param int $time Unix time.
	 * @return int
	 */
	public static function step( $time ) {
		return (int) floor( $time / self::PERIOD );
	}

	/**
	 * Code of a step.
	 *
	 * @param string $secret Base32.
	 * @param int    $step   Step.
	 * @return string Six digits.
	 */
	public static function code( $secret, $step ) {
		$hash   = hash_hmac( 'sha1', pack( 'N2', (int) floor( $step / 4294967296 ), $step % 4294967296 ), self::decode( $secret ), true );
		$offset = ord( $hash[19] ) & 15;
		$number = unpack( 'N', substr( $hash, $offset, 4 ) )[1] & 0x7fffffff;
		return str_pad( (string) ( $number % pow( 10, self::DIGITS ) ), self::DIGITS, '0', STR_PAD_LEFT );
	}

	/**
	 * Finds the step that a code belongs to.
	 *
	 * @param string $secret Base32.
	 * @param string $code   Code.
	 * @param int    $time   Unix time.
	 * @return int 0 when it is not one of the codes that count now.
	 */
	public static function find( $secret, $code, $time ) {
		$now   = self::step( $time );
		$found = 0;
		for ( $step = $now - self::WINDOW; $step <= $now + self::WINDOW; $step++ ) {
			if ( hash_equals( self::code( $secret, $step ), $code ) ) { // All are compared, so that the time it takes says nothing.
				$found = $step;
			}
		}
		return $found;
	}

	/**
	 * Address that hands a secret to an authenticator app, usually as a QR code.
	 *
	 * @param string $secret  Base32.
	 * @param string $site    Name of the site.
	 * @param string $account Name of the account.
	 * @return string
	 */
	public static function uri( $secret, $site, $account ) {
		$site = rawurlencode( str_replace( ':', ' ', $site ) ); // The colon separates the two names.
		return 'otpauth://totp/' . $site . ':' . rawurlencode( $account ) . '?secret=' . $secret . '&issuer=' . $site;
	}

	/**
	 * Decodes base32.
	 *
	 * @param string $text Base32 without padding.
	 * @return string
	 */
	private static function decode( $text ) {
		$bytes  = '';
		$buffer = 0;
		$bits   = 0;
		foreach ( str_split( $text ) as $letter ) {
			$buffer = ( $buffer << 5 | (int) strpos( self::LETTERS, $letter ) ) & 0xfff;
			$bits  += 5;
			if ( $bits >= 8 ) {
				$bits  -= 8;
				$bytes .= chr( $buffer >> $bits & 255 );
			}
		}
		return $bytes;
	}
}

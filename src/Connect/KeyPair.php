<?php
/**
 * Key pair of the site.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- keys and signatures are sent as base64.
// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- keys and signatures are stored as base64.

/**
 * Ed25519 signatures. PHP has them with the sodium extension; without it WordPress brings its own version since 5.2.
 */
final class KeyPair {

	/**
	 * Secret key, 64 bytes.
	 *
	 * @var string
	 */
	private $secret;

	/**
	 * Public key, 32 bytes.
	 *
	 * @var string
	 */
	private $public;

	/**
	 * Constructor.
	 *
	 * @param string $seed 32 bytes.
	 */
	private function __construct( $seed ) {
		$pair         = sodium_crypto_sign_seed_keypair( $seed );
		$this->secret = sodium_crypto_sign_secretkey( $pair );
		$this->public = sodium_crypto_sign_publickey( $pair );
	}

	/**
	 * Whether this server can sign.
	 *
	 * @return bool
	 */
	public static function is_available() {
		return function_exists( 'sodium_crypto_sign_seed_keypair' ) && function_exists( 'sodium_crypto_sign_detached' ) && function_exists( 'sodium_crypto_sign_verify_detached' );
	}

	/**
	 * Makes the seed of a new key pair.
	 *
	 * @return string Base64.
	 */
	public static function new_seed() {
		return base64_encode( random_bytes( 32 ) );
	}

	/**
	 * Key pair of a stored seed.
	 *
	 * @param string $seed Base64.
	 * @return self|null Null when the seed is damaged or this server cannot sign.
	 */
	public static function from_seed( $seed ) {
		$raw = base64_decode( $seed, true );
		return self::is_available() && is_string( $raw ) && 32 === strlen( $raw ) ? new self( $raw ) : null;
	}

	/**
	 * Public key.
	 *
	 * @return string Base64.
	 */
	public function public_key() {
		return base64_encode( $this->public );
	}

	/**
	 * Signs a text.
	 *
	 * @param string $text Text.
	 * @return string Base64.
	 */
	public function sign( $text ) {
		return base64_encode( sodium_crypto_sign_detached( $text, $this->secret ) );
	}

	/**
	 * Checks a signature.
	 *
	 * @param string $signature  Base64.
	 * @param string $text       Signed text.
	 * @param string $public_key Base64.
	 * @return bool
	 */
	public static function verify( $signature, $text, $public_key ) {
		$raw = base64_decode( $signature, true );
		$key = base64_decode( $public_key, true );
		if ( ! self::is_available() || ! is_string( $raw ) || 64 !== strlen( $raw ) || ! is_string( $key ) || 32 !== strlen( $key ) ) {
			return false;
		}
		try {
			return sodium_crypto_sign_verify_detached( $raw, $text, $key );
		} catch ( \Exception $e ) { // SodiumException for values that are not on the curve.
			return false;
		}
	}
}

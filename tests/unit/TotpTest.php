<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Login\Totp;

/**
 * Codes of authenticator apps.
 */
final class TotpTest extends TestCase {

	/** "12345678901234567890", the secret of the examples in RFC 4226 and RFC 6238. */
	const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

	public function examples() {
		return array( // Unix time, the last six of the eight digits in RFC 6238, appendix B.
			array( 59, '287082' ),
			array( 1111111109, '081804' ),
			array( 1111111111, '050471' ),
			array( 1234567890, '005924' ),
			array( 2000000000, '279037' ),
			array( 20000000000, '353130' ),
		);
	}

	/**
	 * @dataProvider examples
	 */
	public function test_the_codes_are_those_of_the_standard( $time, $code ) {
		$this->assertSame( $code, Totp::code( self::SECRET, Totp::step( $time ) ) );
		$this->assertSame( Totp::step( $time ), Totp::find( self::SECRET, $code, $time ) );
	}

	public function test_a_clock_may_be_one_step_off_but_not_two() {
		$now = 1800000000;
		foreach ( array( -2 => false, -1 => true, 0 => true, 1 => true, 2 => false ) as $steps => $counts ) {
			$step = Totp::step( $now ) + $steps;
			$this->assertSame( $counts ? $step : 0, Totp::find( self::SECRET, Totp::code( self::SECRET, $step ), $now ), $steps );
		}
	}

	public function test_secrets_are_long_and_differ() {
		$this->assertMatchesPattern( '/^[A-Z2-7]{32}$/D', Totp::new_secret() );
		$this->assertNotSame( Totp::new_secret(), Totp::new_secret() );
	}

	public function test_names_cannot_add_anything_to_the_address() {
		$uri = Totp::uri( self::SECRET, 'A: B & C?secret=X', 'jane&secret=Y' );
		$this->assertSame( 'otpauth://totp/A%20%20B%20%26%20C%3Fsecret%3DX:jane%26secret%3DY?secret=' . self::SECRET . '&issuer=A%20%20B%20%26%20C%3Fsecret%3DX', $uri );
	}

	private function assertMatchesPattern( $pattern, $text ) {
		$this->assertSame( 1, preg_match( $pattern, $text ), $text );
	}
}

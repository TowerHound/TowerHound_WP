<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Login\QrCode;

/**
 * QR codes. The expected ones were made by another encoder, and a decoder reads them.
 */
final class QrCodeTest extends TestCase {

	public function texts() {
		return array( // Text, modules per side, SHA-256 of the rows as lines of 0 and 1.
			'version 1'  => array( 'TowerHound', 21, '963244386c8496b37ce2de53abccb7fcd0814ebd646ac4b41986fd52fa7dfb50' ),
			'version 6'  => array( 'otpauth://totp/Example%20Site:jane?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20Site', 41, '3e51378c025494891516328b99ea574d459d83292dace2c81a4e8efc76794740' ),
			'version 13' => array( 'otpauth://totp/' . str_repeat( 'a', 300 ), 69, '22da91128e83e87baab9aa0b7f4fd94e5e4860b3adeb9d6119b61383a1e50ced' ),
		);
	}

	/**
	 * @dataProvider texts
	 */
	public function test_is_the_same_as_that_of_another_encoder( $text, $size, $hash ) {
		$lines = array();
		foreach ( QrCode::modules( $text ) as $row ) {
			$lines[] = implode( '', array_map( 'intval', $row ) );
		}
		$this->assertCount( $size, $lines );
		$this->assertSame( $hash, hash( 'sha256', implode( "\n", $lines ) ) );
	}

	public function test_a_text_that_is_too_long_has_no_code() {
		$this->assertNotNull( QrCode::modules( str_repeat( 'a', 666 ) ) );
		$this->assertNull( QrCode::modules( str_repeat( 'a', 667 ) ) );
		$this->assertSame( '', QrCode::svg( str_repeat( 'a', 667 ), 'x' ) );
	}
}

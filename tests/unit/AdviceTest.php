<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Advice;

final class AdviceTest extends TestCase {

	public function rules() {
		$rules  = array( 'core.modified', 'core.missing', 'core.unverified', 'core.unknown_file', 'core.unknown_root_php', 'location.php_in_uploads', 'location.php_in_media', 'scan.too_large', 'scan.unreadable', 'scan.incomplete', 'php.webshell.0123456789abcdef' );
		$source = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/resources/signatures.json' ), true );
		$cases  = array();
		foreach ( array_merge( $rules, array_column( $source['signatures'], 'id' ) ) as $rule ) {
			$cases[ $rule ] = array( $rule );
		}
		return $cases;
	}

	/**
	 * @dataProvider rules
	 */
	public function test_every_rule_has_its_own_explanation( $rule ) {
		$advice = Advice::get( $rule );
		$this->assertNotSame( Advice::get( 'no.such.rule' )['why'], $advice['why'] );
		$this->assertGreaterThanOrEqual( 1, count( $advice['steps'] ) );
	}

	public function test_unknown_rules_get_general_advice() {
		$advice = Advice::get( 'no.such.rule' );
		$this->assertNotSame( '', $advice['why'] );
		$this->assertNotEmpty( $advice['steps'] );
	}
}

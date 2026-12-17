<?php
/**
 * Signature engine tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\FileTypes;
use TowerHound\Scanner\SignatureEngine;

/**
 * Bundled signatures against defanged samples and clean code.
 */
final class SignatureEngineTest extends TestCase {

	/**
	 * Engine with the bundled signature set.
	 *
	 * @return SignatureEngine
	 */
	private function engine() {
		return SignatureEngine::from_file( dirname( __DIR__, 2 ) . '/data/signatures.json' );
	}

	public function test_bundled_signatures_are_all_valid() {
		$engine = $this->engine();
		$this->assertSame( array(), $engine->invalid() );
		$this->assertGreaterThan( 20, $engine->count() );
		$this->assertNotSame( '0', $engine->version() );
	}

	/**
	 * Each fixture file is named after the signature it must trigger.
	 *
	 * @return array
	 */
	public function malware_samples() {
		$cases = array();
		foreach ( glob( dirname( __DIR__ ) . '/fixtures/malware/*.txt' ) as $file ) {
			$id           = basename( $file, '.txt' );
			$cases[ $id ] = array( $id, base64_decode( trim( file_get_contents( $file ) ) ) );
		}
		return $cases;
	}

	/**
	 * @dataProvider malware_samples
	 *
	 * @param string $expected_id Signature that must match.
	 * @param string $content     Decoded sample.
	 */
	public function test_sample_matches_expected_signature( $expected_id, $content ) {
		$target = 0 === strpos( $expected_id, 'js.' ) ? FileTypes::JS : ( 0 === strpos( $expected_id, 'server.' ) ? FileTypes::SERVER : FileTypes::PHP );
		$ids    = array_column( $this->engine()->scan( $content, $target ), 'id' );
		$this->assertContains( $expected_id, $ids );
	}

	public function test_clean_code_has_no_matches() {
		$engine = $this->engine();
		$this->assertSame( array(), $engine->scan( file_get_contents( dirname( __DIR__ ) . '/fixtures/clean/plugin.php' ), FileTypes::PHP ) );
		$this->assertSame( array(), $engine->scan( file_get_contents( dirname( __DIR__ ) . '/fixtures/clean/script.js' ), FileTypes::JS ) );
	}

	public function test_test_signature_reports_line_and_excerpt() {
		// Built at runtime so this file does not trigger the scanner itself.
		$marker  = 'TOWERHOUND-SCANNER-' . 'TEST-FILE-0123ABCD';
		$matches = $this->engine()->scan( "<?php\n\n// " . $marker . "\n", FileTypes::PHP );
		$this->assertCount( 1, $matches );
		$this->assertSame( 'test.signature', $matches[0]['id'] );
		$this->assertSame( 3, $matches[0]['line'] );
		$this->assertSame( $marker, $matches[0]['excerpt'] );
	}

	public function test_target_filter_applies() {
		$php = base64_decode( trim( file_get_contents( dirname( __DIR__ ) . '/fixtures/malware/php.exec_request.txt' ) ) );
		$this->assertSame( array(), $this->engine()->scan( $php, FileTypes::JS ) );
	}

	public function test_invalid_pattern_is_skipped_not_fatal() {
		$engine = new SignatureEngine(
			array(
				'version'    => 't',
				'signatures' => array(
					array( 'id' => 'bad', 'targets' => array( 'any' ), 'anchors' => array( 'x' ), 'pattern' => '/(unclosed/' ),
					array( 'id' => 'good', 'targets' => array( 'any' ), 'anchors' => array( 'x' ), 'pattern' => '/x+/' ),
				),
			)
		);
		$this->assertSame( array( 'bad' ), $engine->invalid() );
		$this->assertSame( 'good', $engine->scan( 'xxx', 'php' )[0]['id'] );
	}
}

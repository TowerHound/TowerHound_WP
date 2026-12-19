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

	/**
	 * Decoded fixtures of a directory, keyed by file name.
	 *
	 * @param string $dir Directory below tests/fixtures.
	 * @return array
	 */
	private static function fixtures( $dir ) {
		$cases = array();
		foreach ( glob( dirname( __DIR__ ) . '/fixtures/' . $dir . '/*.txt' ) as $file ) {
			$cases[ basename( $file, '.txt' ) ] = array( basename( $file, '.txt' ), base64_decode( trim( file_get_contents( $file ) ) ) );
		}
		return $cases;
	}

	/**
	 * Comments, docblocks and string literals that only describe dangerous calls.
	 *
	 * @return array
	 */
	public function benign_samples() {
		return self::fixtures( 'benign' );
	}

	/**
	 * @dataProvider benign_samples
	 *
	 * @param string $name    Fixture name.
	 * @param string $content Decoded sample.
	 */
	public function test_comments_and_strings_do_not_match( $name, $content ) {
		$this->assertSame( array(), $this->engine()->scan( $content, FileTypes::PHP ), $name );
	}

	/**
	 * Real calls written in ways that the code view must not hide. "<id>--<variant>.txt".
	 *
	 * @return array
	 */
	public function malware_variants() {
		return self::fixtures( 'malware-variants' );
	}

	/**
	 * @dataProvider malware_variants
	 *
	 * @param string $name    Fixture name.
	 * @param string $content Decoded sample.
	 */
	public function test_real_calls_still_match( $name, $content ) {
		$expected = explode( '--', $name )[0];
		$target   = false !== strpos( $name, 'in-image' ) ? FileTypes::UPLOADED : FileTypes::PHP;
		$this->assertContains( $expected, array_column( $this->engine()->scan( $content, $target ), 'id' ), $name );
	}

	public function test_code_view_keeps_length_and_lines() {
		foreach ( array_merge( self::fixtures( 'benign' ), self::fixtures( 'malware-variants' ) ) as $case ) {
			$view = SignatureEngine::code_view( $case[1] );
			$this->assertSame( strlen( $case[1] ), strlen( $view ), $case[0] );
			$this->assertSame( substr_count( $case[1], "\n" ), substr_count( $view, "\n" ), $case[0] );
		}
	}

	public function test_code_view_line_and_excerpt_point_at_the_call() {
		$sample  = base64_decode( trim( file_get_contents( dirname( __DIR__ ) . '/fixtures/malware-variants/php.exec_request--after-docblock.txt' ) ) );
		$matches = $this->engine()->scan( "<?php\n// first\n" . substr( $sample, 6 ), FileTypes::PHP );
		$this->assertSame( 'php.exec_request', $matches[0]['id'] );
		$this->assertSame( 4, $matches[0]['line'] );
		$this->assertStringStartsWith( 'system(', $matches[0]['excerpt'] );
	}

	public function test_raw_scope_still_sees_strings() {
		// Payloads usually sit inside string literals, so signatures without a scope keep matching them.
		$payload = '<?php $x = "' . str_repeat( '\\x41', 45 ) . '";';
		$this->assertContains( 'php.hex_obfuscation', array_column( $this->engine()->scan( $payload, FileTypes::PHP ), 'id' ) );
	}

	public function test_large_files_are_tokenized_only_when_memory_allows() {
		$this->assertTrue( SignatureEngine::fits_in_memory( 100000, '40M', 30 * 1048576 ) );
		$this->assertTrue( SignatureEngine::fits_in_memory( 1048576, '256M', 40 * 1048576 ) );
		$this->assertFalse( SignatureEngine::fits_in_memory( 1048576, '64M', 30 * 1048576 ) );
		$this->assertTrue( SignatureEngine::fits_in_memory( 8388608, '-1', 0 ) );
	}

	public function test_comment_lines_are_skipped_when_the_file_cannot_be_tokenized() {
		$method = new ReflectionMethod( SignatureEngine::class, 'first_match' );
		$method->setAccessible( true );
		$sig    = $this->engine()->get( 'php.backtick_request' );
		$doc    = base64_decode( trim( file_get_contents( dirname( __DIR__ ) . '/fixtures/benign/docblock-request-backtick.txt' ) ) );
		$this->assertNull( $method->invoke( null, $sig['pattern'], $doc, true ) );
		$this->assertNotNull( $method->invoke( null, $sig['pattern'], $doc, false ) );

		$real = $doc . 'echo `$_REQUEST[c]`;' . "\n";
		$m    = $method->invoke( null, $sig['pattern'], $real, true );
		$this->assertSame( strpos( $real, 'echo' ) + 5, $m[1] );
	}
}

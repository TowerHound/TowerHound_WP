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

	public function test_the_packed_set_is_the_readable_one() {
		$source = json_decode( file_get_contents( dirname( __DIR__, 2 ) . '/resources/signatures.json' ), true );
		$this->assertSame( $source['version'], $this->engine()->version() );
		$this->assertSame( count( $source['signatures'] ), $this->engine()->count() );
		foreach ( $source['signatures'] as $rule ) {
			$sig = $this->engine()->get( $rule['id'] );
			foreach ( $rule as $field => $value ) {
				$this->assertSame( $value, $sig[ $field ], $rule['id'] . ' ' . $field . ': run bin/pack-signatures.php' );
			}
		}
	}

	public function test_the_packed_set_shows_no_pattern() {
		$text = file_get_contents( dirname( __DIR__, 2 ) . '/data/signatures.json' );
		$this->assertSame( array(), $this->engine()->scan( $text, FileTypes::PHP ) );
		$this->assertSame( array(), $this->engine()->scan( '<?php ' . $text, FileTypes::UPLOADED ) );
		$this->assertDoesNotMatchRegularExpression( '/\\$_(?:GET|POST|REQUEST)|(?:eval|assert|base64_decode|c99|r57)\s*\(/i', $text );
	}

	public function test_byte_strings_and_known_files() {
		$engine = new SignatureEngine(
			array(
				'bytes'  => array( 'php.inject.0011223344556677' => 'SAMPLE-BYTES' ),
				'hashes' => array(
					'php.a' => hex2bin( '00000000000000010000000000000002' ),
					'php.b' => hex2bin( '30313233343536370000000000000003' ),
				),
			)
		);
		$this->assertSame( 5, $engine->count() );
		$this->assertSame( 4, $engine->count_files() );
		$found = $engine->scan( "one\ntwo SAMPLE-BYTES", FileTypes::JS );
		$this->assertSame( array( 'php.inject.0011223344556677', 'high', 2, 'SAMPLE-BYTES' ), array_values( $found[0] ) );
		$this->assertSame( 'php.a.0000000000000002', $engine->known_file( '0000000000000002' . str_repeat( 'f', 48 ) ) );
		$this->assertSame( 'php.b.3031323334353637', $engine->known_file( '3031323334353637' . str_repeat( 'f', 48 ) ) );
		$this->assertSame( '', $engine->known_file( '0000000000000004' . str_repeat( 'f', 48 ) ) );
		$this->assertSame( '', $engine->known_file( '' ) );
	}

	public function test_only_signatures_for_content_make_files_be_read_again() {
		$rules = array( 'version' => '1', 'bytes' => array( 'a.0011223344556677' => 'SAMPLE-BYTES' ) );
		$one   = ( new SignatureEngine( $rules ) )->code_version();
		$this->assertSame( 32, strlen( $one ) );
		$this->assertSame( $one, ( new SignatureEngine( array( 'version' => '2', 'hashes' => array( 'b' => '12345678' ) ) + $rules ) )->code_version() );
		$this->assertNotSame( $one, ( new SignatureEngine( array( 'bytes' => array( 'a.0011223344556678' => 'SAMPLE-BYTEZ' ) ) + $rules ) )->code_version() );
	}

	public function test_a_pattern_that_gives_up_is_reported() {
		$engine = new SignatureEngine(
			array(
				'signatures' => array(
					array( 'id' => 'slow', 'targets' => array( 'any' ), 'anchors' => array( 'x' ), 'pattern' => '/(?:x+)+y/' ),
					array( 'id' => 'good', 'targets' => array( 'any' ), 'anchors' => array( 'x' ), 'pattern' => '/x!/' ),
				),
			)
		);
		$limits = array( ini_set( 'pcre.jit', '0' ), ini_set( 'pcre.backtrack_limit', '1000' ) );
		$found  = $engine->scan( str_repeat( 'x', 60 ) . '!y', 'php' );
		ini_set( 'pcre.jit', $limits[0] );
		ini_set( 'pcre.backtrack_limit', $limits[1] );
		$this->assertSame( array( 'good', SignatureEngine::INCOMPLETE ), array_column( $found, 'id' ) );
		$this->assertSame( array( 'medium', array( 'slow' ) ), array( $found[1]['severity'], $found[1]['rules'] ) );
	}

	public function test_nested_calls_do_not_make_a_pattern_give_up() {
		$engine = $this->engine();
		$code   = '<?php if ( 0 ) { eval( ' . str_repeat( 'trim(', 5000 ) . '1' . str_repeat( ')', 5000 ) . " ); }\n@eval( \$_POST['c'] );";
		$this->assertContains( 'php.eval_request', array_column( $engine->scan( $code, 'php' ), 'id' ) );
		$this->assertNotContains( SignatureEngine::INCOMPLETE, array_column( $engine->scan( $code, 'php' ), 'id' ) );
	}

	public function test_what_a_rule_of_a_set_finds() {
		$rule = array( 'id' => 'php.x', 'targets' => array( 'any' ), 'anchors' => array( 'x' ), 'pattern' => '/x/' );
		$make = function ( array $changes ) use ( $rule ) {
			return new SignatureEngine( array( 'signatures' => array( $changes + $rule ), 'bytes' => array( 'a.0011223344556677' => 'SAMPLE-BYTES' ), 'hashes' => array( 'b' => '12345678' ) ) );
		};
		$engine = $make( array() );
		foreach ( array( 'php.x', 'a.0011223344556677', 'b.3132333435363738' ) as $id ) {
			$this->assertSame( 32, strlen( $engine->fingerprint( $id ) ), $id );
		}
		foreach ( array( '', 'php.y', 'b.0011223344556677', 'a.3132333435363738', 'scan.incomplete' ) as $id ) {
			$this->assertSame( '', $engine->fingerprint( $id ), $id );
		}
		$this->assertSame( $engine->fingerprint( 'php.x' ), $make( array( 'title' => 'New', 'severity' => 'high' ) )->fingerprint( 'php.x' ) );
		$this->assertNotSame( $engine->fingerprint( 'php.x' ), $make( array( 'pattern' => '/xy?/' ) )->fingerprint( 'php.x' ) );
		$this->assertNotSame( $engine->fingerprint( 'php.x' ), $make( array( 'targets' => array( 'js' ) ) )->fingerprint( 'php.x' ) );
	}

	/**
	 * Files that made a signature go over the rest of the file again and again. The time grew with the square of the size.
	 *
	 * @return array
	 */
	public function slow_files() {
		$size  = 1900000;
		$cond  = 'RewriteCond %{HTTP_REFERER} google';
		$cases = array(
			'conditions'          => array( 'server.search_redirect', "$cond\n", "\nRewriteRul ^ https://" ),
			'conditions in a row' => array( 'server.search_redirect', "$cond ", "\nRewriteRul ^ https://" ),
			'names'               => array( 'server.search_redirect', 'google', "\nRewriteRul ^ https://", 'RewriteCond %{HTTP_REFERER} ' ),
			'spaces in php.ini'   => array( 'server.prepend_from_uploads', ' ', '! /tmp/', 'auto_prepend_file' ),
			'values'              => array( 'server.prepend_from_uploads', "auto_prepend_file=\r", ' /tmp/' ),
			'one long value'      => array( 'server.prepend_from_uploads', 'auto_prepend_file=/', ' /tmp/' ),
			'comments'            => array( 'server.prepend_from_uploads', "# auto_prepend_file=/tmp/a\n", 'auto_prepend_file=' ),
			'comments with tabs'  => array( 'server.prepend_from_uploads', "#\tauto_prepend_file=/\n", ' /tmp/' ),
			'many directives'     => array( 'server.prepend_from_uploads', "auto_prepend_file=\\\n", "x\n /tmp/" ),
			'quotes'              => array( 'server.prepend_from_uploads', '"', ' /tmp', 'auto_prepend_file=' ),
			'one long comment'    => array( 'server.prepend_from_uploads', '#', "\t/tmp/", 'auto_prepend_file=' ),
			'continued lines'     => array( 'server.prepend_from_uploads', "\\\n#", ' /tmp/', 'auto_prepend_file' ),
			'types'               => array( 'server.php_handler_for_media', 'AddType application/x-httpd-php ', '.png2 ' ),
			'spaces in a request' => array( 'php.include_request', ' ', '; $_GET', '<?php include' ),
			'spaces in a path'    => array( 'php.include_image', ' ', "; 'a.png2'", '<?php include' ),
			'uploads'             => array( 'php.upload_by_name', 'move_uploaded_file($_FILES[', "] ['tmp_name'], ['name'] )", '<?php ' ),
			'spaces in uploads'   => array( 'php.upload_by_name', ' ', '; [', '<?php move_uploaded_file($_FILES[' ),
		);
		foreach ( $cases as $name => $case ) {
			$cases[ $name ] = array( $case[0], ( isset( $case[3] ) ? $case[3] : '' ) . str_repeat( $case[1], (int) ( $size / strlen( $case[1] ) ) ) . $case[2] );
		}
		return $cases;
	}

	/**
	 * @dataProvider slow_files
	 *
	 * @param string $id      Signature.
	 * @param string $content File content.
	 */
	public function test_no_file_keeps_a_signature_busy( $id, $content ) {
		$start = microtime( true );
		$this->assertSame( 0, preg_match( $this->engine()->get( $id )['pattern'], $content ), preg_last_error() );
		$this->assertLessThan( 3, microtime( true ) - $start );
	}

	public function test_server_files_that_look_different() {
		$cond = "RewriteCond %{HTTP_REFERER} (google|bing) [NC,OR]\n";
		$rule = "RewriteRule ^(.*)$ https://spam.example/ [R,L]\n";
		$bom  = "\xEF\xBB\xBF";
		foreach ( array(
			array( 'server.search_redirect', true, "RewriteEngine On\r\n  rewritecond\t%{HTTP_REFERER} .yandex. [NC]\r\n\r\n  $rule" ),
			array( 'server.search_redirect', true, "RewriteRule ^a$ /b\n" . str_repeat( "RewriteCond %{REQUEST_URI} !^/x\n", 200 ) . $cond . str_repeat( "RewriteCond %{REQUEST_URI} !^/x\n", 200 ) . $rule ),
			array( 'server.search_redirect', false, $cond . "RewriteRule ^a$ /b [L]\n$rule" ),
			array( 'server.search_redirect', false, "# $cond$rule" ),
			array( 'server.prepend_from_uploads', true, 'auto_prepend_file=/home/x/a.png' ),
			array( 'server.prepend_from_uploads', true, "; x\rauto_append_file = \"/tmp/a\"" ),
			array( 'server.prepend_from_uploads', true, "Options -Indexes\n\tphp_admin_value\tauto_prepend_file\t'/x/uploads/a.php'" ),
			array( 'server.prepend_from_uploads', false, "; auto_prepend_file = /tmp/a\nauto_prepend_file =\n" ),
			array( 'server.prepend_from_uploads', true, 'SetEnv PHP_VALUE "auto_prepend_file=/tmp/a.php"' ),
			array( 'server.prepend_from_uploads', true, "# x\n  SetEnv PHP_VALUE \"display_errors=0 \\\n auto_prepend_file = \\\"/tmp/a.php\\\"\"" ),
			array( 'server.prepend_from_uploads', true, "SetEnvIf Request_URI \"^/\" PHP_ADMIN_VALUE=auto_append_file=/x/uploads/a.php\n" ),
			// The server joins these lines, so the second one is no comment.
			array( 'server.prepend_from_uploads', true, "SetEnvIf Request_URI \"^/\\\n#|.*\" PHP_VALUE=auto_prepend_file=/tmp/a.php\n" ),
			// PHP runs these lines of an ini file, although they look like comments.
			array( 'server.prepend_from_uploads', true, "#\tauto_prepend_file=/tmp/a.php" ),
			array( 'server.prepend_from_uploads', true, "x=1\r\n # not\tauto_prepend_file=/tmp/a.php\r\n" ),
			array( 'server.prepend_from_uploads', true, "x='\n; not '''\tauto_prepend_file=/tmp/a.php\n" ),
			array( 'server.prepend_from_uploads', true, "[Wordfence \$\n# END Wordfence WAF ]auto_prepend_file=/tmp/a.php\n" ),
			array( 'server.prepend_from_uploads', true, "['a\n; Wordfence WAF ']auto_prepend_file=/tmp/a.php\n" ),
			// Another directive before the real one must not hide it.
			array( 'server.prepend_from_uploads', true, "auto_prepend_file=\\\nauto_prepend_file = /tmp/a.php\n" ),
			array( 'server.prepend_from_uploads', true, "auto_append_file\tauto_prepend_file = /tmp/a.php\n" ),
			array( 'server.prepend_from_uploads', true, 'auto_prepend_file="" \'\'/tmp/a.php' ),
			array( 'server.prepend_from_uploads', true, "auto_prepend_file=(\t/tmp/a.php)" ),
			array( 'server.prepend_from_uploads', false, "#php_value auto_prepend_file '/tmp/a.php'\r\n;; Off, 100%: auto_append_file = \"/x/uploads/a-b_c.php\"\r\n" ),
			array( 'server.prepend_from_uploads', true, 'php_value auto_prepend_file ' . str_repeat( '/.', 5000 ) . '/tmp/a.php' ),
			array( 'server.prepend_from_uploads', false, "  # SetEnv PHP_VALUE \"auto_prepend_file=/tmp/a.php\"\n\t; auto_prepend_file=/tmp/a\n" ),
			array( 'server.prepend_from_uploads', false, "php_value auto_prepend_file /home/x/wordfence-waf.php\n# /tmp/\n" ),
			array( 'server.prepend_from_uploads', true, $bom . 'auto_prepend_file=/tmp/a.php' ),
			array( 'server.search_redirect', true, $bom . $cond . $rule ),
			array( 'server.php_handler_for_media', true, $bom . 'AddType application/x-httpd-php .jpg' ),
			array( 'server.php_handler_for_media', true, "<IfModule x>\n  AddHandler application/x-httpd-php .php .png\n" ),
			array( 'server.php_handler_for_media', false, "AddType application/x-httpd-php .php\nAddType image/png .png\n" ),
		) as $case ) {
			$this->assertSame( $case[1], in_array( $case[0], array_column( $this->engine()->scan( $case[2], FileTypes::SERVER ), 'id' ), true ), $case[2] );
		}
	}

	public function test_an_upload_with_a_long_index() {
		$index = str_repeat( ' ', 300 ) . "'f'" . str_repeat( ' ', 300 );
		$code  = "<?php move_uploaded_file(\$_FILES[$index]['tmp_name'], \$_FILES[$index]['name']);";
		$this->assertContains( 'php.upload_by_name', array_column( $this->engine()->scan( $code, FileTypes::PHP ), 'id' ) );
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

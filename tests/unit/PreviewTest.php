<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\Preview;

final class PreviewTest extends TestCase {

	/**
	 * @dataProvider secret_paths
	 */
	public function test_files_that_hold_credentials_are_not_shown( $path, $expected ) {
		$this->assertSame( $expected, Preview::is_secret_path( $path ) );
	}

	public function secret_paths() {
		return array(
			array( '/site/wp-config.php', true ),
			array( '/site/wp-config.php.bak-20261025', true ),
			array( '/site/wp-config-old.php', true ),
			array( '/site/.env', true ),
			array( '/site/.env.production', true ),
			array( '/site/.htpasswd', true ),
			array( '/site/backup.sql', true ),
			array( '/site/id_rsa', true ),
			array( '/site/wp-content/uploads/shell.php', false ),
			array( '/site/index.php', false ),
		);
	}

	public function test_content_of_a_configuration_file_is_not_shown_under_another_name() {
		$preview = Preview::excerpt( "<?php\ndefine( 'DB_PASSWORD', 'hunter2' );\n" );
		$this->assertSame( 'secret', $preview['status'] );
		$this->assertStringNotContainsString( 'hunter2', serialize( $preview ) );
	}

	/**
	 * @dataProvider credentials
	 */
	public function test_values_that_look_like_credentials_are_masked( $line, $secret ) {
		$masked = Preview::mask( $line );
		$this->assertStringNotContainsString( $secret, $masked );
		$this->assertStringContainsString( Preview::MASK, $masked );
	}

	public function credentials() {
		return array(
			array( "\$smtp_password = 'hunter2';", 'hunter2' ),
			array( "'api_key' => \"abc123\",", 'abc123' ),
			array( 'SECRET_TOKEN=abc123', 'abc123' ),
			array( "define( 'MY_SECRET', 'abc123' );", 'abc123' ),
			array( '{"access_token": "abc123"}', 'abc123' ),
			array( 'ftp://user:abc123@example.com/', 'abc123' ),
			array( "\$pass = 'abc123';", 'abc123' ),
			array( "\$db_pass = 'abc123';", 'abc123' ),
			array( "\$dbPass = 'abc123';", 'abc123' ),
			array( "\$userpass = 'abc123';", 'abc123' ),
			array( "\$passphrase = 'abc123';", 'abc123' ),
			array( "define( 'DB_PASS', 'abc123' );", 'abc123' ),
			array( 'SMTP_PASS=abc123', 'abc123' ),
			array( "\$mail->setPassword( 'abc123' );", 'abc123' ),
			array( "\$password = trim( 'abc123' );", 'abc123' ),
			array( "\$password = 'ab\\'abc123';", 'abc123' ),
			array( "\$password = 'ab\\\\\\'abc123';", 'abc123' ),
			array( '$password = "ab\\"abc123";', 'abc123' ),
			array( "\$password = 'abc123", 'abc123' ),
			array( "\$password = 'abc123\\", 'abc123' ),
			array( "\$password =\n\t'abc123';", 'abc123' ),
			array( str_repeat( 'a', 1100000 ) . "\n\$password = 'abc123';", 'abc123' ),
		);
	}

	/**
	 * @dataProvider masked
	 */
	public function test_the_length_of_what_is_masked_is_shown( $line, $expected ) {
		$this->assertSame( $expected, Preview::mask( $line ) );
	}

	public function masked() {
		return array(
			'code in a comment'   => array( '/*token=\'*/eval( $_POST["x"] );', "/*token='******** [22 characters masked]" ),
			'without quotes'      => array( '/*token=*/eval($_POST[1]);', '/*token=******** [17 characters masked];' ),
			'one character'       => array( '$pwd = "x";', '$pwd = "******** [1 character masked]";' ),
			'not bytes'           => array( '$pwd = "çç";', '$pwd = "******** [2 characters masked]";' ),
			'end after backslash' => array( "\$pwd = 'a\\\\'; x( 'b' );", "\$pwd = '******** [3 characters masked]'; x( 'b' );" ),
			'end of the line'     => array( "\$pwd = 'a\\\nx( 'b' );", "\$pwd = '******** [2 characters masked]\nx( 'b' );" ),
			'two values'          => array( "'pwd' => 'a', 'salt' => 'bc'", "'pwd' => '******** [1 character masked]', 'salt' => '******** [2 characters masked]'" ),
			'address'             => array( '"ftp://u:abc@h/"', '"ftp://u:******** [3 characters masked]@h/"' ),
		);
	}

	/**
	 * @dataProvider harmless
	 */
	public function test_code_that_names_a_credential_stays_visible( $line ) {
		$this->assertSame( $line, Preview::mask( $line ) );
	}

	public function harmless() {
		return array(
			array( "\$password = '';" ),
			array( "\$password = \$_POST['x'];" ),
			array( "\$token = eval( \$_POST['x'] );" ),
			array( "\$token = system(\$x);" ),
			array( "WP_Session_Tokens::get_instance( 1 );" ),
			array( "\$passed = 'yes'; \$compass = 'north'; \$bypass = 'no';" ),
		);
	}

	public function test_a_private_key_is_not_shown() {
		$this->assertSame( 'secret', Preview::excerpt( "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc123" )['status'] );
		$this->assertSame( 'secret', Preview::excerpt( "-----BEGIN RSA PRIVATE KEY-----\nabc123" )['status'] );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_what_cannot_be_checked_is_not_shown() {
		ini_set( 'pcre.jit', '0' );
		ini_set( 'pcre.backtrack_limit', '3' );
		$this->assertNull( Preview::mask( 'token=abc123' ) );
		$this->assertSame( array( 'x();', Preview::unchecked() ), Preview::excerpt( "x();\ntoken=abc123" )['lines'] );
		$this->assertTrue( Preview::has_credentials( "'x', 'DB_PASSWORD', 'abc123'" ) );
	}

	public function test_code_without_credentials_is_unchanged() {
		$line = "<?php echo \$page['title']; // 5 = 5";
		$this->assertSame( $line, Preview::mask( $line ) );
	}

	/**
	 * Lines that an attacker can write to keep the server busy.
	 *
	 * @dataProvider slow_lines
	 */
	public function test_masking_takes_no_long_time( $line ) {
		$start = microtime( true );
		$this->assertSame( $line, Preview::mask( $line ) );
		$this->assertLessThan( 5, microtime( true ) - $start );
	}

	public function slow_lines() {
		return array(
			array( str_repeat( 'pwd', 200000 ) ),
			array( 'salt' . str_repeat( ' ', 600000 ) . '.' ),
			array( str_repeat( 'aGVsbG8', 290000 ) ),
			array( str_repeat( 'token ', 340000 ) ),
			array( str_repeat( '://a:b', 340000 ) ),
			array( '://a:' . str_repeat( 'b', 2000000 ) ),
		);
	}

	public function test_lines_around_the_reported_line() {
		$preview = Preview::excerpt( implode( "\n", range( 101, 120 ) ), 10 );
		$this->assertSame( 8, $preview['first'] );
		$this->assertSame( 10, $preview['mark'] );
		$this->assertCount( Preview::LINES, $preview['lines'] );
		$this->assertSame( '108', $preview['lines'][0] );
	}

	public function test_a_line_that_no_longer_exists_falls_back_to_the_start() {
		$preview = Preview::excerpt( "one\ntwo", 99 );
		$this->assertSame( 1, $preview['first'] );
		$this->assertSame( array( 'one', 'two' ), $preview['lines'] );
	}

	public function test_binary_and_very_long_lines_stay_displayable() {
		$preview = Preview::excerpt( "\x00\xff\x1b[31m" . str_repeat( 'A', 5000 ) );
		$line    = $preview['lines'][0];
		$this->assertLessThan( 1100, strlen( $line ) );
		$this->assertSame( 1, preg_match( '//u', $line ), 'valid UTF-8' );
		$this->assertSame( 0, preg_match( '/[\x00-\x08\x0b-\x1f]/', $line ) );
	}

	public function test_missing_file() {
		$preview = Preview::read( __DIR__ . '/does-not-exist.php' );
		$this->assertSame( 'unavailable', $preview['status'] );
	}
}

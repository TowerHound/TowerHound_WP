<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\FileTypes;
use TowerHound\Scanner\IniFile;
use TowerHound\Scanner\SignatureEngine;

/**
 * What PHP makes of a .user.ini, compared with what its text looks like.
 */
final class IniFileTest extends TestCase {

	const WAF = "; Wordfence WAF\nauto_prepend_file = '/home/shop/public_html/wordfence-waf.php'\n; END Wordfence WAF\n";

	private static function scan( $content, $path = '.user.ini' ) {
		return SignatureEngine::from_file( dirname( __DIR__, 2 ) . '/data/signatures.json' )->scan( $content, FileTypes::SERVER, $path );
	}

	public function hidden_paths() {
		return array(
			'two strings'                => array( 'auto_prepend_file="/tm""p/a.php"' ),
			'a variable'                 => array( 'auto_prepend_file=${a}"" /tmp/a.php' ),
			'append'                     => array( "x=1\nauto_append_file = '/dev/s''hm/a.php'" ),
			'dots'                       => array( 'auto_prepend_file=/home/x/../../t""mp/./a.php' ),
			'dots and slashes'           => array( 'auto_prepend_file=/home/tmp""//./b/../a.php' ),
			'relative'                   => array( 'auto_prepend_file=a.php', 'wp-content/uploads/2026/.user.ini' ),
			'relative with dots'         => array( 'auto_prepend_file=../up""loads/a.php', 'wp-content/themes/.user.ini' ),
			'include path'               => array( "auto_prepend_file=a.php\ninclude_path=.:/tmp" ),
			'a picture'                  => array( 'auto_prepend_file=wp-includes/a.p""ng' ),
			'a filter'                   => array( 'auto_prepend_file="php://filter/convert.base64-decode/resource=/home/x/a"' ),
			'data'                       => array( 'auto_prepend_file="data:text/plain,x"' ),
			'php.ini'                    => array( 'auto_prepend_file="/tm""p/a.php"', 'wp-admin/PHP.ini' ),
			'byte order mark'            => array( "\xEF\xBB\xBFauto_prepend_file=\"/tm\"\"p/a.php\"" ),
			'a harmless one comes later' => array( "auto_prepend_file=\"/tm\"\"p/a.php\"\nauto_prepend_file=/home/x/a.php" ),
			'hidden by sections'         => array( "[a]\nauto_prepend_file=\"/tm\"\"p/a.php\"\n[PATH=/x]\nauto_prepend_file=/home/x/a.php\n[a]\n" ),
			'an open variable in a text' => array( "x='\${'\nauto_prepend_file=\"/tm\"\"p/a.php\"\ny='}'" ),
			'backslash in a name'        => array( 'auto_prepend_file="/tm""p/x\..\..\home/a.php"' ),
			'constant of an extension'   => array( 'auto_prepend_file="/tm""p/"DIRECTORY_SEPARATOR"/../a.php"', 'php.ini' ),
			'archive in include path'    => array( "include_path=\".:phar:///home/x/a.phar\"\nauto_prepend_file=a.php" ),
			// To PHP the name is plain text, because WordPress defines the constant later.
			'constant of WordPress'      => array( 'auto_prepend_file=/ABSPATH"/../tm""p/a.php"' ),
		);
	}

	/**
	 * @dataProvider hidden_paths
	 */
	public function test_a_path_that_the_text_does_not_show( $content, $path = '.user.ini' ) {
		$found = self::scan( $content, $path );
		$this->assertSame( array( IniFile::RULE ), array_column( $found, 'id' ) );
		$this->assertSame( 'high', $found[0]['severity'] );
	}

	public function test_line_and_text_of_the_directive() {
		$found = self::scan( "x=1\r\n\r\nauto_prepend_file=\"/tm\"\"p/a.php\"\r\ny=2" );
		$this->assertSame( 3, $found[0]['line'] );
		$this->assertSame( 'auto_prepend_file="/tm""p/a.php"', $found[0]['excerpt'] );
	}

	public function test_samples_of_the_signature_are_found_once() {
		foreach ( array(
			"#\tauto_prepend_file=/tmp/a.php",
			"x='\n; not '''\tauto_prepend_file=/tmp/a.php\n",
			"[Wordfence \$\n# END Wordfence WAF ]auto_prepend_file=/tmp/a.php\n",
			"['a\n; Wordfence WAF ']auto_prepend_file=/tmp/a.php\n",
			"auto_append_file\tauto_prepend_file = /tmp/a.php\n",
			"auto_prepend_file=\\\nauto_prepend_file = /tmp/a.php\n",
		) as $content ) {
			$this->assertSame( array( IniFile::RULE ), array_column( self::scan( $content ), 'id' ), $content );
			if ( false !== @parse_ini_string( $content ) ) {
				$this->assertIsArray( IniFile::find( $content, '.user.ini' ), $content );
			}
		}
	}

	public function harmless_files() {
		return array(
			'security plugin'   => array( self::WAF ),
			'relative'          => array( 'auto_prepend_file = wordfence-waf.php' ),
			'include path'      => array( "include_path=.:/usr/share/php\nauto_prepend_file=waf.php" ),
			// The tests run in a directory below /tmp.
			'the site itself'   => array( 'auto_prepend_file=./waf.php', 'wp-content/.user.ini' ),
			'switched off'      => array( "auto_prepend_file = none\nauto_append_file =\n" ),
			'comments'          => array( ";auto_prepend_file=\"/tm\"\"p/a.php\"\n  ; auto_append_file = /tmp/a.php\nx=1 ; auto_prepend_file=/tm\"\"p/a.php\n" ),
			'other names'       => array( "my_auto_prepend_file=\"/tm\"\"p/a\"\nx.auto_prepend_file=\"/tm\"\"p/a\"\nauto_prepend_file.x=\"/tm\"\"p/a\"\n" ),
			'dots'              => array( 'auto_prepend_file=/home/x/tm""p/../waf.php' ),
			'the word null'     => array( 'auto_prepend_file=NULL' ),
			'folder named data' => array( "include_path=/srv/data:/usr/share//php\nauto_prepend_file=waf.php" ),
			'other mistakes'    => array( "x = a(b)\n)" ),
		);
	}

	/**
	 * @dataProvider harmless_files
	 */
	public function test_a_harmless_file( $content, $path = '.user.ini' ) {
		$this->assertSame( array(), self::scan( $content, $path ) );
	}

	public function uncertain_files() {
		return array(
			'mistake after the directive' => array( "auto_prepend_file=\"/tm\"\"p/a.php\"\n)" ),
			'null byte'                   => array( "x=1\0\nauto_prepend_file=\"/tm\"\"p/a.php\"" ),
			'variable'                    => array( 'auto_prepend_file=${TOWERHOUND_NOT_SET}/a.php' ),
			'escaped variable'            => array( "x=\$\${'}'\nauto_prepend_file=\"/tm\"\"p/a.php\"" ),
			'variable after a backslash'  => array( "x=\$\\\${'}'\nauto_prepend_file=\"/tm\"\"p/a.php\"" ),
			'constant of PHP'             => array( 'auto_prepend_file=PHP_BINARY"/a.php"' ),
			'variable in include path'    => array( "include_path=\${TOWERHOUND_NOT_SET}\nauto_prepend_file=a.php" ),
			'large'                       => array( "auto_prepend_file=/a.php\n" . str_repeat( ";\n", IniFile::MAX_BYTES / 2 ) ),
		);
	}

	/**
	 * @dataProvider uncertain_files
	 */
	public function test_a_file_that_is_not_certain_is_not_clean( $content ) {
		$found = self::scan( $content );
		$this->assertSame( array( SignatureEngine::INCOMPLETE ), array_column( $found, 'id' ) );
		$this->assertSame( array( IniFile::RULE ), $found[0]['rules'] );
	}

	public function test_the_text_decides_when_the_parser_cannot() {
		$this->assertSame( array( IniFile::RULE ), array_column( self::scan( "auto_prepend_file=/tmp/a.php\n)" ), 'id' ) );
	}

	public function test_other_server_files_are_not_parsed() {
		$this->assertSame( array(), self::scan( 'php_value auto_prepend_file "/home/x/waf.php")', '.htaccess' ) );
	}

	public function test_a_long_file_is_no_problem() {
		$start = microtime( true );
		$this->assertNull( IniFile::find( str_repeat( "auto_prepend_file=/a\ninclude_path=/b:/c\n", 24000 ), '.user.ini' ) );
		$this->assertNull( IniFile::find( "auto_prepend_file=/a\n" . str_repeat( "a\n", 500000 ), '.user.ini' ) );
		$this->assertLessThan( 5, microtime( true ) - $start );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_without_the_parser() {
		require dirname( __DIR__ ) . '/ini-stubs.php';
		$this->assertSame( array( SignatureEngine::INCOMPLETE ), array_column( self::scan( self::WAF ), 'id' ) );
		$this->assertSame( array( IniFile::RULE ), array_column( self::scan( 'auto_prepend_file=/tmp/a.php' ), 'id' ) );
		$this->assertSame( array(), self::scan( 'memory_limit=256M' ) );
	}
}

<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Repair\Comparison;
use TowerHound\Repair\Originals;
use TowerHound\Scanner\CoreChecksums;
use TowerHound\Scanner\Preview;

/**
 * Comparison of files with their originals. Runs in processes of its own, because it defines where the site is.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class ComparisonTest extends TestCase {

	const PATH     = 'wp-includes/load.php';
	const ORIGINAL = "<?php\n// One.\n// Two.\n// Three.\n// Four.\n// Five.\n";

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Table_Database();
		$GLOBALS['th_site']    = array(
			'transients' => array(),
			'downloads'  => array(),
		);
		if ( ! is_dir( ABSPATH . 'wp-includes' ) ) {
			mkdir( ABSPATH . 'wp-includes' );
		}
	}

	protected function tearDown(): void {
		foreach ( glob( ABSPATH . 'wp-includes/*' ) as $file ) {
			unlink( $file );
		}
		rmdir( ABSPATH . 'wp-includes' );
		foreach ( glob( ABSPATH . '*.php' ) as $file ) {
			unlink( $file );
		}
	}

	private function compare( $current, $original = self::ORIGINAL, $path = self::PATH, $sums = null ) {
		$sums = null === $sums ? array( $path => md5( $original ) ) : $sums;
		$GLOBALS['th_site']['transients'][ CoreChecksums::CACHE_PREFIX . md5( '7.2|en_US' ) ] = $sums;
		$GLOBALS['th_site']['downloads'][ Originals::CORE_ENDPOINT . '7.2/' . $path ]         = $original;
		if ( null !== $current ) {
			file_put_contents( ABSPATH . $path, $current );
		}
		$GLOBALS['th_site']['asked'] = array();
		return Comparison::of( $path );
	}

	private static function text( array $result ) {
		$text = '';
		foreach ( $result['parts'] as $part ) {
			foreach ( $part as $line ) {
				$text .= $line['kind'] . ( $line['number'] ? $line['number'] : '' ) . ' ' . $line['text'] . "\n";
			}
			$text .= "--\n";
		}
		return $text;
	}

	public function test_changed_lines_with_what_is_around_them() {
		$result = $this->compare( "<?php\neval( \$_POST['x'] );\n// One.\n// Two.\n// Three.\n// 4.\n// Five.\n" );
		$this->assertSame( Comparison::DIFFERENT, $result['status'] );
		$this->assertSame( '7.2', $result['version'] );
		$this->assertSame( array( 2, 1, 0, 0 ), array( $result['added'], $result['removed'], $result['more_added'], $result['more_removed'] ) );
		$this->assertSame( " 1 <?php\n+2 eval( \$_POST['x'] );\n 3 // One.\n 4 // Two.\n 5 // Three.\n- // Four.\n+6 // 4.\n 7 // Five.\n 8 \n--\n", self::text( $result ) );
	}

	public function test_changes_far_apart_are_separate_parts() {
		$lines   = array_map( 'strval', range( 1, 60 ) );
		$current = $lines;
		$current[9]  = 'x';
		$current[49] = 'y';
		$result  = $this->compare( implode( "\n", $current ), implode( "\n", $lines ) );
		$this->assertCount( 2, $result['parts'] );
		$this->assertSame( array( 7, 47 ), array( $result['parts'][0][0]['number'], $result['parts'][1][0]['number'] ) );
		$this->assertCount( 8, $result['parts'][0] );
	}

	public function test_line_endings_alone() {
		$this->assertSame( Comparison::SAME, $this->compare( str_replace( "\n", "\r\n", self::ORIGINAL ) )['status'] );
		$this->assertSame( array(), $GLOBALS['th_site']['asked'], 'nothing is downloaded for that' );
		$this->assertSame( Comparison::LINE_ENDINGS, $this->compare( str_replace( "\n", "\r", self::ORIGINAL ) )['status'] );
	}

	public function test_windows_line_endings_do_not_make_every_line_different() {
		$result = $this->compare( "\xEF\xBB\xBF" . str_replace( "\n", "\r\n", self::ORIGINAL . "x();\n" ) );
		$this->assertSame( array( 1, 0 ), array( $result['added'], $result['removed'] ) );
	}

	public function test_code_after_a_single_carriage_return_is_a_line_of_its_own() {
		$result = $this->compare( str_replace( '// One.', "// One.\rsystem( \$_GET['c'] );", self::ORIGINAL ) );
		$this->assertStringContainsString( "+3 system( \$_GET['c'] );\n", self::text( $result ) );
	}

	/* ---- Secrets ---- */

	public function test_a_file_with_the_configuration_of_a_site_is_not_shown() {
		$result = $this->compare( self::ORIGINAL . "define( 'DB_PASSWORD', 'hunter2' );\n" );
		$this->assertSame( Comparison::SECRET, $result['status'] );
		$this->assertStringNotContainsString( 'hunter2', serialize( $result ) );
		$this->assertSame( 1, $result['added'] );
	}

	public function test_names_of_keys_in_the_original_are_no_secret() {
		$original = self::ORIGINAL . "\$names = array( 'AUTH_KEY', 'DB_PASSWORD', 'NONCE_SALT' );\n";
		$this->assertSame( Comparison::DIFFERENT, $this->compare( $original . "x();\n", $original )['status'] );
	}

	/**
	 * @dataProvider secret_files
	 */
	public function test_files_for_credentials_are_never_read( $path ) {
		$result = $this->compare( "<?php\n\$x = 'hunter2';\n", self::ORIGINAL, $path );
		$this->assertSame( array( 'status' => Comparison::SECRET ), $result );
		$this->assertSame( array(), $GLOBALS['th_site']['asked'] );
	}

	public function secret_files() {
		return array( array( 'wp-config.php' ), array( 'wp-config-sample.php' ) );
	}

	/**
	 * @dataProvider secrets
	 */
	public function test_values_in_added_lines_are_masked( $code ) {
		$result = $this->compare( self::ORIGINAL . $code . "\nend();\n" );
		$this->assertSame( Comparison::DIFFERENT, $result['status'] );
		$this->assertStringNotContainsString( 'hunter2', serialize( $result ) );
		$this->assertStringContainsString( Preview::MASK, self::text( $result ) );
		$this->assertStringContainsString( 'end();', self::text( $result ) );
	}

	public function secrets() {
		return array(
			'one line'    => array( "\$smtp_password = 'hunter2';" ),
			'next line'   => array( "\$smtp_password =\n\t'hunter2';" ),
			'array'       => array( "'api_key'\n=>\n\"hunter2\"," ),
			'no end'      => array( "\$token = 'hunter2" ),
			'long line'   => array( str_repeat( 'a();', 300 ) . "\$token = 'hunter2';" . str_repeat( 'a();', 300 ) . "\n\$token = 'hunter2';" ),
			'address'     => array( 'ftp://user:hunter2@example.com/' ),
			'other name'  => array( "define( 'DB_PASS', 'hunter2' );" ),
			'escaped'     => array( "\$password = 'ab\\'hunter2';" ),
			'call'        => array( "\$mail->setPassword( 'hunter2' );" ),
		);
	}

	public function test_a_value_after_a_name_that_was_there_before_is_masked() {
		$original = "<?php\n\$password =\n\t'';\nx();\n";
		$result   = $this->compare( str_replace( "''", "'hunter2'", $original ), $original );
		$this->assertStringContainsString( "+3     '******** [7 characters masked]';\n", self::text( $result ) );
	}

	public function test_it_says_when_something_is_masked() {
		$this->assertFalse( $this->compare( self::ORIGINAL . "/******** x ********/\n" )['masked'] );
		$result = $this->compare( self::ORIGINAL . "/*token='*/eval( \$_POST[\"x\"] );\n" );
		$this->assertTrue( $result['masked'] );
		$this->assertStringContainsString( "+7 /*token='******** [22 characters masked]\n", self::text( $result ) );
	}

	/**
	 * @dataProvider long_lines
	 */
	public function test_a_very_long_line_does_not_hide_the_lines_around_it( $line ) {
		$text = self::text( $this->compare( self::ORIGINAL . "first();\n{$line}\nsystem( \$x );\n" ) );
		$this->assertStringContainsString( "+7 first();\n", $text );
		$this->assertStringContainsString( '+8 ' . substr( $line, 0, 5 ), $text );
		$this->assertStringContainsString( "+9 system( \$x );\n", $text );
	}

	public function long_lines() {
		return array(
			'word'    => array( str_repeat( 'aGVsbG8', 430000 ) ),
			'quotes'  => array( "\$token = '" . str_repeat( 'aGVsbG8+', 370000 ) . "';" ),
			'no end'  => array( 'token="' . str_repeat( 'a b ', 700000 ) ),
			'spaces'  => array( 'token=' . str_repeat( ' ', 3000000 ) . "'" ),
			'names'   => array( str_repeat( 'token ', 500000 ) ),
			'address' => array( '://a:' . str_repeat( 'b', 3000000 ) ),
		);
	}

	public function test_a_line_that_cannot_be_checked_says_so() {
		ini_set( 'pcre.jit', '0' );
		ini_set( 'pcre.backtrack_limit', '3' );
		$result = Comparison::texts( "1\n2", "1\nx();\ntoken=hunter2\ny();\n2" );
		$this->assertSame( " 1 1\n+2 x();\n+3 " . Preview::unchecked() . "\n+4 y();\n 5 2\n--\n", self::text( $result ) );
		$this->assertTrue( $result['masked'] );
	}

	public function test_a_link_is_not_followed() {
		file_put_contents( ABSPATH . 'other.php', 'hunter2' );
		symlink( ABSPATH . 'other.php', ABSPATH . self::PATH );
		$this->assertSame( array( 'status' => Comparison::LINK ), $this->compare( null ) );
	}

	/* ---- Files that cannot be shown line by line ---- */

	public function test_an_image_has_no_lines() {
		$result = $this->compare( '<?php x();', "GIF89a\0\1\n\2", 'wp-includes/blank.gif' );
		$this->assertSame( array( Comparison::BINARY, 10, 10 ), array( $result['status'], $result['size'], $result['original_size'] ) );
		$this->assertArrayNotHasKey( 'parts', $result );
	}

	public function test_a_zero_byte_does_not_hide_a_change() {
		$result = $this->compare( self::ORIGINAL . "x();\0\n" );
		$this->assertStringContainsString( "+7 x();?\n", self::text( $result ) );
	}

	public function test_a_large_file_is_not_compared() {
		$handle = fopen( ABSPATH . self::PATH, 'wb' );
		ftruncate( $handle, Comparison::MAX_BYTES + 1 );
		fclose( $handle );
		$this->assertSame(
			array(
				'status' => Comparison::LARGE,
				'size'   => Comparison::MAX_BYTES + 1,
			),
			$this->compare( null )
		);
		$this->assertSame( array(), $GLOBALS['th_site']['asked'] );
	}

	public function test_a_large_original_is_not_compared() {
		$this->assertSame( Comparison::LARGE, $this->compare( 'x', str_repeat( "line\n", 1300000 ) )['status'] );
	}

	public function test_a_file_with_countless_lines_is_not_compared() {
		$this->assertSame( Comparison::LARGE, $this->compare( str_repeat( "\n", 5000000 ) )['status'] );
		$this->assertSame( Comparison::LARGE, $this->compare( str_repeat( "\r", 5000000 ) )['status'] );
	}

	public function test_long_lists_end_and_say_so() {
		$result = $this->compare( self::ORIGINAL . str_repeat( "x();\n", 2000 ) );
		$this->assertSame( array( 2000, 2000 - Comparison::MAX_LINES ), array( $result['added'], $result['more_added'] ) );
		$this->assertCount( Comparison::MAX_LINES + Comparison::CONTEXT, $result['parts'][0] );
	}

	private static function count_kind( array $result, $kind ) {
		return array_sum(
			array_map(
				function ( $part ) use ( $kind ) {
					return count( array_keys( array_column( $part, 'kind' ), $kind, true ) );
				},
				$result['parts']
			)
		);
	}

	public function test_malware_instead_of_a_long_file_is_shown() {
		$result = $this->compare( "<?php eval( \$_POST['x'] );", "<?php\n" . implode( "\n", range( 1, 1700 ) ) );
		$text   = self::text( $result );
		$this->assertSame( array( 1, 1701, 0, 1651 ), array( $result['added'], $result['removed'], $result['more_added'], $result['more_removed'] ) );
		$this->assertStringContainsString( "- [1651 more lines of the original]\n+1 <?php eval( \$_POST['x'] );\n", $text );
	}

	public function test_removed_lines_do_not_use_up_the_limit_of_added_ones() {
		$original = array();
		$current  = array();
		for ( $i = 0; $i < 20; $i++ ) {
			for ( $n = 0; $n < 100; $n++ ) {
				$original[] = "old $i $n";
			}
			$current[]  = "new_$i();";
			$original[] = "same $i";
			$current[]  = "same $i";
		}
		$result = $this->compare( implode( "\n", $current ), implode( "\n", $original ) );
		$this->assertSame( array( 0, 2000 - Comparison::REMOVED ), array( $result['more_added'], $result['more_removed'] ) );
		$this->assertSame( 20, self::count_kind( $result, '+' ) );
		$this->assertStringContainsString( "- [100 more lines of the original]\n+39 new_19();\n", self::text( $result ) );
	}

	public function test_places_where_only_lines_were_removed_end_the_list_at_some_time() {
		$original = array();
		$current  = array();
		for ( $i = 0; $i < 1000; $i++ ) {
			array_push( $original, "a $i", "b $i", "same $i" );
			$current[] = "same $i";
		}
		$current[] = 'evil();';
		$result    = $this->compare( implode( "\n", $current ), implode( "\n", $original ) );
		$this->assertSame( Comparison::REMOVED, self::count_kind( $result, '-' ) );
		$this->assertSame( 2000 - Comparison::REMOVED, $result['more_removed'] );
		$this->assertStringContainsString( "+1001 evil();\n", self::text( $result ) );
	}

	/* ---- Long lines ---- */

	public function test_the_difference_in_a_long_line_is_shown() {
		$start  = str_repeat( 'abcdefghij', 3000 );
		$end    = str_repeat( 'klmnopqrst', 3000 );
		$result = $this->compare( "first();\n{$start}EVIL{$end}\nlast", "{$start}{$end}\nlast" );
		$lines  = $result['parts'][0];
		$this->assertSame( array( '-', '+', '+', ' ' ), array_column( $lines, 'kind' ) );
		$this->assertStringStartsWith( '...' . substr( $start, -Comparison::BEFORE ) . 'EVILklm', $lines[2]['text'] );
		$this->assertSame( strlen( $end ) + 4 + Comparison::BEFORE - Comparison::WIDTH, $lines[2]['rest'] );
		$this->assertLessThan( 1000, strlen( $lines[0]['text'] ) );
	}

	public function test_a_masked_value_before_the_difference_in_a_long_line_does_not_hide_it() {
		$start  = str_repeat( 'a(b);', 200 ) . "token='x';" . str_repeat( 'a(b);', 200 );
		$result = $this->compare( "{$start}EVIL();c();", "{$start}c();" );
		$this->assertStringContainsString( 'a(b);EVIL();c();', $result['parts'][0][1]['text'] );
		$this->assertStringContainsString( 'a(b);c();', $result['parts'][0][0]['text'] );
	}

	public function test_code_behind_many_spaces_is_shown() {
		$result = $this->compare( '<?php' . str_repeat( ' ', 5000 ) . 'eval( $x );' . substr( self::ORIGINAL, 5 ) );
		$this->assertStringContainsString( "+1 <?php[5000 spaces]eval( \$x );\n", self::text( $result ) );
	}

	public function test_characters_are_not_cut_in_half() {
		$result = $this->compare( self::ORIGINAL . 'a' . str_repeat( 'ç', 500 ) );
		$text   = $result['parts'][0][ count( $result['parts'][0] ) - 1 ]['text'];
		$this->assertSame( 'a' . str_repeat( 'ç', 199 ), $text );
	}

	/* ---- No comparison ---- */

	public function test_only_the_official_file_is_used() {
		$this->assertSame( array( 'status' => Originals::FAILED ), $this->compare( 'x', 'forged', self::PATH, array( self::PATH => md5( self::ORIGINAL ) ) ) );
	}

	public function test_other_files_have_no_original() {
		$this->assertSame( array( 'status' => Originals::NONE ), $this->compare( 'x', self::ORIGINAL, self::PATH, array( 'index.php' => md5( '' ) ) ) );
		$this->assertSame( array( 'status' => Comparison::UNAVAILABLE ), Comparison::of( 'wp-includes/gone.php' ) );
	}
}

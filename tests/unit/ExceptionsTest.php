<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Labels;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\Request;
use TowerHound\Support\Settings;

/**
 * Log only mode, and exceptions that are made from log entries.
 */
final class ExceptionsTest extends TestCase {

	const SQL    = '1 UNION SELECT 1';
	const SCRIPT = '<script>alert(1)</script>';

	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$this->globals         = array( $_GET, $_POST, $_SERVER );
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_test']    = array(
			'hooks' => array(),
			'can'   => false,
		);
		Settings::flush_cache();
		Settings::sync_boot();
		Blocks::install();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		unset( $GLOBALS['wpdb'] );
	}

	/**
	 * Sends a request through the firewall.
	 *
	 * @param string $uri  Address.
	 * @param array  $post Form fields.
	 * @return array {whether it was refused, entries it left in the log}
	 */
	private function send( $uri, array $post = array() ) {
		$query = (string) substr( (string) strstr( $uri, '?' ), 1 );
		parse_str( $query, $_GET );
		$_POST   = $post;
		$_SERVER = array(
			'REMOTE_ADDR'     => '198.51.100.20',
			'REQUEST_METHOD'  => 'POST',
			'REQUEST_URI'     => $uri,
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
		);
		Settings::flush_cache();
		$GLOBALS['wpdb']->queries = array();
		$is_refused               = false;
		try {
			Firewall::check_address();
			Firewall::inspect();
		} catch ( \TowerHound_Request_Ended $end ) {
			$is_refused = true;
		}
		$entries = array();
		foreach ( preg_grep( '/^INSERT wp_th_firewall_log /', $GLOBALS['wpdb']->queries ) as $query ) {
			$entries[] = json_decode( substr( $query, strlen( 'INSERT wp_th_firewall_log ' ) ), true );
		}
		return array( $is_refused, $entries );
	}

	/**
	 * Makes an exception from the entry that a request leaves in the log.
	 */
	private function except( $uri, array $post = array() ) {
		$item = Exceptions::from_entry( $this->send( $uri, $post )[1][0] );
		$this->assertNotNull( $item );
		$this->assertSame( 'exception_added', Exceptions::add( $item ) );
	}

	public function test_without_the_setting_a_match_is_refused_as_before() {
		foreach ( array( array(), array( 'firewall_enabled' => true ) ) as $stored ) { // Settings of an older version do not have the new one.
			update_option( Settings::OPTION, $stored, false );
			list( $is_refused, $entries ) = $this->send( '/', array( 'q' => self::SQL ) );
			$this->assertTrue( $is_refused );
			$this->assertSame( 0, $entries[0]['log_only'] );
		}
	}

	public function test_log_only_lets_a_match_through_and_marks_the_entry() {
		Settings::update( array( 'firewall_log_only' => '1' ) );
		list( $is_refused, $entries ) = $this->send( '/', array( 'q' => self::SQL ) );
		$this->assertFalse( $is_refused );
		$this->assertCount( 1, $entries );
		$this->assertSame( array( 1, 'sqli.union_select' ), array( $entries[0]['log_only'], $entries[0]['rule_id'] ) );

		$this->assertSame( array( false, array() ), $this->send( '/', array( 'q' => 'hello world' ) ) );
	}

	public function test_blocked_addresses_are_refused_in_log_only_mode() {
		Settings::update( array( 'firewall_log_only' => true ) );
		Blocks::add( '198.51.100.0/24', 'hour' );
		list( $is_refused, $entries ) = $this->send( '/' );
		$this->assertTrue( $is_refused );
		$this->assertSame( array( 0, 'ip.blocked' ), array( $entries[0]['log_only'], $entries[0]['rule_id'] ) );
	}

	public function test_an_exception_covers_one_rule_in_one_field_of_one_path() {
		$this->except( '/contact/?from=menu', array( 'message' => self::SCRIPT ) );

		$this->assertSame( array( false, array() ), $this->send( '/contact/', array( 'message' => self::SCRIPT ) ) );
		$this->assertSame( array( false, array() ), $this->send( '/contact/?x=%0A', array( 'message' => self::SCRIPT ) ) );

		$this->assertTrue( $this->send( '/contact/', array( 'message' => self::SQL ) )[0], 'other rule' );
		$this->assertTrue( $this->send( '/contact/', array( 'message' => self::SCRIPT . self::SQL ) )[0], 'other rule in the same text' );
		$this->assertTrue( $this->send( '/contact/', array( 'message' => self::SCRIPT, 'name' => self::SCRIPT ) )[0], 'other field' );
		$this->assertTrue( $this->send( '/contact/', array( 'message' => array( 'x' => self::SCRIPT ) ) )[0], 'field inside' );
		$this->assertTrue( $this->send( '/contact/?message=' . rawurlencode( self::SCRIPT ) )[0], 'parameter of the same name' );
		$this->assertTrue( $this->send( '/', array( 'message' => self::SCRIPT ) )[0], 'other path' );
	}

	public function paths() {
		return array(
			array( '/contact' ),
			array( '/Contact/' ),
			array( '/contact/more' ),
			array( '/contact/%0d' ),
			array( '/%0Acontact/' ),
			array( '/%0%0dacontact/' ),
			array( '/x/../contact/' ),
			array( '//contact/' ),
			array( '//xmlrpc.php/contact/' ), // As a URL this is the path "/contact/" of the host "xmlrpc.php".
			array( 'http://example.org/contact/' ),
			array( '/xmlrpc.php#/contact/' ),
			array( '' ),
		);
	}

	/**
	 * @dataProvider paths
	 */
	public function test_another_spelling_of_the_path_is_not_covered( $uri ) {
		$this->except( '/contact/', array( 'message' => self::SCRIPT ) );
		$this->assertTrue( $this->send( $uri, array( 'message' => self::SCRIPT ) )[0] );
	}

	public function targets() {
		return array(
			'REST route in the query'    => array( '/contact/?rest_route=/other/v1/save', array() ),
			'REST route in the form'     => array( '/contact/', array( 'rest_route' => '/other/v1/save' ) ),
			'REST route as an array'     => array( '/contact/?rest_route[]=/other/v1/save', array() ),
			'REST route, other spelling' => array( '/contact/?rest.route=/other/v1/save', array() ),
			'action in the query'        => array( '/contact/?action=other', array() ),
			'action in the form'         => array( '/contact/', array( 'action' => 'other' ) ),
			'shop endpoint'              => array( '/contact/?wc-ajax=other', array() ),
		);
	}

	/**
	 * @dataProvider targets
	 */
	public function test_an_exception_does_not_follow_the_path_to_another_target( $uri, $fields ) {
		$post = array( 'message' => self::SCRIPT );
		$this->except( '/contact/', $post );
		$this->assertTrue( $this->send( $uri, $fields + $post )[0] );

		// The other way round: an exception for this target covers neither the plain path nor a third one.
		update_option( Exceptions::OPTION, array(), false );
		$this->except( $uri, $fields + $post );
		$this->assertFalse( $this->send( $uri, $fields + $post )[0] );
		$this->assertTrue( $this->send( '/contact/', $post )[0] );
		$this->assertTrue( $this->send( '/contact/?rest_route=/third', $post )[0] );
	}

	public function test_ajax_actions_are_kept_apart() {
		$uri  = '/wp-admin/admin-ajax.php';
		$post = array( 'message' => self::SCRIPT );
		$this->except( $uri, array( 'action' => 'one' ) + $post );
		$this->assertFalse( $this->send( $uri, array( 'action' => 'one' ) + $post )[0] );
		$this->assertTrue( $this->send( $uri, array( 'action' => 'two' ) + $post )[0] );
		$this->assertTrue( $this->send( $uri . '?action=two', array( 'action' => 'one' ) + $post )[0], 'both are sent' );
		$this->assertTrue( $this->send( $uri . '?action=one', $post )[0], 'query instead of form' );
	}

	public function test_a_target_that_was_cut_does_not_stand_for_others() {
		$uri = '/?rest_route=/' . str_repeat( 'a', 300 );
		$this->assertNull( Exceptions::from_entry( $this->send( $uri, array( 'q' => self::SCRIPT ) )[1][0] ) );
	}

	public function test_long_parameters_are_cut_one_by_one() {
		$long  = str_repeat( 'a', 300 );
		$uri   = '/wp-admin/admin-ajax.php?action=' . $long;
		$first = $this->send( $uri, array( 'action' => 'one', 'q' => self::SCRIPT ) )[1][0];
		$this->assertMatchesRegularExpression( '/^query%5Baction%5D=a{27}~[0-9a-f]{12}&body%5Baction%5D=one$/D', $first['target'] );
		$this->assertNull( Exceptions::from_entry( $first ) );
		$this->assertNotSame( $first['target'], $this->send( $uri . 'b', array( 'action' => 'one', 'q' => self::SCRIPT ) )[1][0]['target'], 'the same start' );

		$all = array_fill_keys( Request::TARGETS, $long );
		$one = $this->send( '/?' . http_build_query( $all ), $all + array( 'q' => self::SCRIPT ) )[1][0]['target'];
		$two = $this->send( '/?' . http_build_query( $all ), array( 'wc-api' => 'x' ) + $all + array( 'q' => self::SCRIPT ) )[1][0]['target'];
		$this->assertLessThanOrEqual( Request::MAX_TARGET, strlen( $one ) );
		$this->assertNotSame( $one, $two );
	}

	public function test_a_target_that_fits_is_recorded_as_before() {
		$_GET = array( 'rest_route' => "/a/it\\'s", 'action' => array( 'x' => array( '1', '' ) ), 'other' => 'y' );
		$body = array( 'wc-api' => 'a~b c', 'action' => array( 'token' => 'k' ) );
		$was  = http_build_query( array( 'query' => array_diff_key( $_GET, array( 'other' => 1 ) ), 'body' => array( 'wc-api' => 'a~b c', 'action' => array( 'token' => '***' ) ) ), '', '&' );
		$this->assertSame( $was, ( new Request( array(), wp_unslash( $_GET ), $body ) )->target() );
		$this->assertFalse( Request::is_cut( $was ) );
	}

	public function test_an_entry_of_an_older_version_does_not_know_its_target() {
		$entry = $this->send( '/', array( 'q' => self::SCRIPT ) )[1][0];
		$this->assertNotNull( Exceptions::from_entry( $entry ) );
		$this->assertNull( Exceptions::from_entry( array( 'target' => null ) + $entry ) );
	}

	public function names() {
		$message = array( 'message' => self::SCRIPT );
		return array(
			'octet at the end'  => array( $message, array( 'message%41' => self::SCRIPT ) ),
			'script in octets'  => array( $message, array( 'message' . '%3C%73%63%72%69%70%74%3E' => '1' ) ),
			'tab at the end'    => array( $message, array( "message\t" => self::SCRIPT ) ),
			'space at the end'  => array( $message, array( 'message ' => self::SCRIPT ) ),
			'two spaces'        => array( array( 'a b' => self::SCRIPT ), array( 'a  b' => self::SCRIPT ) ),
			'line break'        => array( array( 'a b' => self::SCRIPT ), array( "a\nb" => self::SCRIPT ) ),
			'invalid UTF-8'     => array( $message, array( "message\xff" => self::SCRIPT ) ),
			'colon in the name' => array( array( 'a' => array( 'b' => self::SCRIPT ) ), array( 'a:b' => self::SCRIPT ) ),
			'escaped colon'     => array( array( 'a:b' => self::SCRIPT ), array( 'a\\3Ab' => self::SCRIPT ) ),
			'brackets'          => array( array( 'a<b>' => self::SCRIPT ), array( 'a[b]' => self::SCRIPT ) ),
		);
	}

	/**
	 * @dataProvider names
	 */
	public function test_names_that_look_alike_are_kept_apart( $one, $other ) {
		foreach ( array( array( $one, $other ), array( $other, $one ) ) as $pair ) {
			update_option( Exceptions::OPTION, array(), false );
			$this->except( '/', $pair[0] );
			$this->assertFalse( $this->send( '/', $pair[0] )[0] );
			$this->assertTrue( $this->send( '/', $pair[1] )[0] );
		}
	}

	public function test_paths_and_fields_that_the_log_shows_in_another_form() {
		$name = "a<b> \xc3\xa9";
		$this->except( '/caf%C3%A9/', array( $name => self::SCRIPT ) );
		$this->except( '/a"b/', array( $name => self::SCRIPT ) );
		foreach ( array( '/caf%C3%A9/', "/caf\xc3\xa9/", '/a"b/' ) as $uri ) {
			$this->assertFalse( $this->send( $uri, array( $name => self::SCRIPT ) )[0], $uri );
		}
	}

	public function test_path_and_browser_rules() {
		$this->except( '/files/backup.zip' );
		$this->assertFalse( $this->send( '/files/backup.zip' )[0] );
		$this->assertTrue( $this->send( '/backup.zip' )[0] );
		$this->assertTrue( $this->send( '/files/backup.zip', array( 'q' => self::SQL ) )[0] );
	}

	public function test_code_in_an_encoded_file() {
		$file = 'data:image/png;base64,' . base64_encode( '<?php echo 1;' );
		$this->except( '/upload/', array( 'file' => $file ) );
		$this->assertFalse( $this->send( '/upload/', array( 'file' => $file ) )[0] );
		$this->assertTrue( $this->send( '/upload/', array( 'other' => $file ) )[0] );
	}

	public function test_an_exception_works_in_log_only_mode() {
		Settings::update( array( 'firewall_log_only' => true ) );
		$this->except( '/contact/', array( 'message' => self::SCRIPT ) );
		$this->assertSame( array( false, array() ), $this->send( '/contact/', array( 'message' => self::SCRIPT ) ) );
	}

	public function test_a_name_that_was_cut_does_not_stand_for_others() {
		$long = str_repeat( 'a', 300 );
		$this->assertNull( Exceptions::from_entry( $this->send( '/', array( $long => self::SCRIPT ) )[1][0] ) );
		$this->assertNull( Exceptions::from_entry( $this->send( '/', array( str_repeat( "\xc3\xa9", 150 ) => self::SCRIPT ) )[1][0] ) );
		$this->assertNull( Exceptions::from_entry( $this->send( '/' . str_repeat( 'a', 1100 ), array( 'q' => self::SCRIPT ) )[1][0] ) );
		$this->assertNotNull( Exceptions::from_entry( $this->send( '/?' . str_repeat( 'a', 1100 ), array( 'q' => self::SCRIPT ) )[1][0] ) );

		$this->except( '/', array( 'message' => self::SCRIPT ) );
		$this->assertTrue( $this->send( '/', array( 'message' . str_repeat( '%41', 100 ) => array( 'x' => self::SCRIPT ) ) )[0] );
	}

	public function test_entries_that_are_not_about_a_rule() {
		$entry = array( 'rule_id' => 'x', 'uri' => '/', 'target' => '', 'location' => 'body:q' );
		foreach ( array( 'address', 'login', 'limit' ) as $category ) {
			$this->assertNull( Exceptions::from_entry( $entry + array( 'category' => $category ) ) );
		}
		$this->assertNotNull( Exceptions::from_entry( $entry + array( 'category' => 'sqli' ) ) );
	}

	public function test_exceptions_are_read_only_after_a_match_and_once() {
		$this->send( '/', array( 'q' => 'hello world' ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		$this->except( '/', array( 'q' => self::SCRIPT ) );
		$this->send( '/', array( 'q' => self::SCRIPT, 'r' => self::SCRIPT ) );
		$this->assertCount( 1, preg_grep( '/' . Exceptions::OPTION . '/', $GLOBALS['wpdb']->queries ) );
	}

	public function test_list() {
		$item = array( 'rule_id' => 'xss.script_tag', 'category' => 'xss', 'path' => '/a', 'target' => '', 'location' => 'body:q' );
		$this->assertSame( 'exception_added', Exceptions::add( $item ) );
		$this->assertSame( 'exception_added', Exceptions::add( $item ), 'the same again' );
		$this->assertSame( 'exception_added', Exceptions::add( array( 'path' => '/b' ) + $item ) );
		$this->assertSame( array( '/b', '/a' ), array_column( Exceptions::all(), 'path' ) );

		$key = Exceptions::key( $item );
		$this->assertSame( 'exception_removed', Exceptions::remove( $key ) );
		$this->assertSame( 'exception_missing', Exceptions::remove( $key ) );
		$this->assertSame( array( '/b' ), array_column( Exceptions::all(), 'path' ) );

		$GLOBALS['wpdb']->is_locked = true;
		$this->assertSame( 'exception_failed', Exceptions::add( $item ) );
		$GLOBALS['wpdb']->is_locked = false;

		for ( $i = 1; $i < Exceptions::MAX; $i++ ) {
			$this->assertSame( 'exception_added', Exceptions::add( array( 'path' => '/' . $i ) + $item ) );
		}
		$this->assertSame( 'exception_full', Exceptions::add( $item ) );
	}

	public function test_a_damaged_option_is_ignored() {
		foreach ( array( 'x', array( 'x', array( 'rule_id' => 'x' ) ), null ) as $value ) {
			update_option( Exceptions::OPTION, $value, false );
			$this->assertSame( array(), Exceptions::all() );
			$this->assertTrue( $this->send( '/', array( 'q' => self::SQL ) )[0] );
		}
	}

	public function test_how_a_destination_is_shown() {
		$entry = $this->send( '/x.php?rest_route=/a/v1/b', array( 'action' => '<i>save', 'q' => self::SCRIPT ) )[1][0];
		$this->assertSame( '/x.php (rest_route=/a/v1/b&action=[i]save)', Labels::destination( '/x.php', $entry['target'] ) );
		$this->assertSame( '/x.php', Labels::destination( '/x.php', '' ) );
	}

	public function test_every_kind_of_entry_can_be_listed() {
		$this->assertSame( array( '', 'blocked', 'log_only', 'recorded' ), array_keys( Log::KINDS ) );
	}
}

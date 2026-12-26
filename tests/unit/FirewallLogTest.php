<?php
/**
 * Firewall log tests: the rules see the original request, the log only gets sanitized values.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\Rules;

/**
 * Attacks in every part of the request are detected and stored in a harmless form.
 */
final class FirewallLogTest extends TestCase {

	/**
	 * Request globals before the test.
	 *
	 * @var array[]
	 */
	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$this->globals         = array( $_GET, $_POST, $_SERVER );
		$GLOBALS['wpdb']       = new TowerHound_Counting_Database();
		$GLOBALS['th_options'] = array();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		unset( $GLOBALS['wpdb'] );
	}

	/**
	 * Requests: query, form fields, server values, expected category, expected location, text the log must keep.
	 *
	 * @return array
	 */
	public function requests() {
		return array(
			'script in a query value'   => array( array( 'q' => '<script>alert(1)</script>' ), array(), array(), 'xss', 'query:q', '[script]alert(1)[/script]' ),
			'encoded script'            => array( array( 'q' => '%3Cscript%3Ealert(1)%3C/script%3E' ), array(), array(), 'xss', 'query:q', '[script]alert(1)' ),
			'handler in a form field'   => array( array(), array( 'comment' => 'hi <img src=x onerror=alert(1)>' ), array(), 'xss', 'body:comment', '[img src=x onerror=alert(1)]' ),
			'script in a field name'    => array( array(), array( 'a<script>x</script>' => '1' ), array(), 'xss', 'body:a[script]x[/script]', '[script]' ),
			'nested field name'         => array( array(), array( '<b>' => array( 'c' => '1 UNION SELECT 2' ) ), array(), 'sqli', 'body:[b]:c', 'UNION SELECT' ),
			'PHP code in a form field'  => array( array(), array( 'x' => '<?php system("id"); ?>' ), array(), 'rce', 'body:x', '[?php system("id"); ?]' ),
			'slashed quotes'            => array( array( 'id' => "1\\' or \\'1\\'=\\'1" ), array(), array(), 'sqli', 'query:id', "' or '1'='1" ),
			'invalid UTF-8'             => array( array( 'q' => "\xff<script>" ), array(), array(), 'xss', 'query:q', '[script]' ),
			'attack tool with a tag'    => array( array(), array(), array( 'HTTP_USER_AGENT' => 'sqlmap/1.7 <script>x</script>' ), 'scanner', 'header:user-agent', 'sqlmap/1.7' ),
			'probe for a config backup' => array( array(), array(), array( 'REQUEST_URI' => '/wp-config.php.bak?<script>' ), 'probe', 'path', '/wp-config.php.bak' ),
		);
	}

	/**
	 * @dataProvider requests
	 *
	 * @param array  $get      Query.
	 * @param array  $post     Form fields.
	 * @param array  $server   Server values.
	 * @param string $category Expected category.
	 * @param string $location Expected stored location.
	 * @param string $kept     Text that the stored excerpt contains.
	 */
	public function test_attack_is_detected_and_stored_sanitized( $get, $post, $server, $category, $location, $kept ) {
		$_GET    = $get;
		$_POST   = $post;
		$_SERVER = $server + array(
			'REQUEST_METHOD'  => 'POST',
			'REQUEST_URI'     => '/?q=<script>"x"</script>',
			'HTTP_USER_AGENT' => "Mozilla/5.0 <b onclick=x>\xff",
		);

		$hit = Firewall::evaluate();
		$this->assertCount( 1, $hit );
		$hit = $hit[0];
		$this->assertSame( $category, $hit['category'] );

		$entry = Log::sanitize(
			array(
				'ip'         => '203.0.113.9',
				'rule_id'    => $hit['id'],
				'category'   => $hit['category'],
				'method'     => $_SERVER['REQUEST_METHOD'],
				'uri'        => $_SERVER['REQUEST_URI'],
				'location'   => $hit['location'],
				'excerpt'    => $hit['excerpt'],
				'user_agent' => $_SERVER['HTTP_USER_AGENT'],
			)
		);
		$this->assertSame( $hit['id'], $entry['rule_id'] );
		$this->assertSame( $location, $entry['location'] );
		$this->assertStringContainsString( $kept, $entry['excerpt'] );
		foreach ( $entry as $name => $value ) {
			$this->assertDoesNotMatchRegularExpression( '/[<>\x00-\x1F]/', $value, $name );
			$this->assertSame( 1, preg_match( '//u', $value ), $name );
		}
	}

	/**
	 * Result for a request with these form fields.
	 *
	 * @param array $post Form fields.
	 * @return array|null
	 */
	private function inspect( array $post ) {
		$_GET    = array();
		$_POST   = $post;
		$_SERVER = array();
		$matches = Firewall::evaluate();
		return $matches ? $matches[0] : null;
	}

	public function test_an_attack_cannot_hide_behind_padding() {
		$attack = '1 UNION SELECT 1';
		$this->assertSame( 'sqli', $this->inspect( array_fill( 0, 1001, 'two words' ) + array( 'z' => $attack ) )['category'] );
		$this->assertSame( 'sqli', $this->inspect( array( 'a' => str_repeat( ' ', 65536 ) . $attack ) )['category'] );
		$this->assertSame( 'sqli', $this->inspect( array( 'a' => str_repeat( 'b', 3000000 ), 'z' => $attack ) )['category'] );
		$this->assertSame( 'sqli', $this->inspect( array( 'a' => ';base64,' . str_repeat( 'b', 3000000 ) . $attack ) )['category'] );
		$this->assertSame( 'xss', $this->inspect( array( 'a' => '/*' . str_repeat( '/*', 40000 ) . '<script>' ) )['category'] );

		$deep = $attack;
		for ( $i = 0; $i < 60; $i++ ) {
			$deep = array( 'a' => $deep );
		}
		$this->assertSame( 'sqli', $this->inspect( $deep )['category'] );
	}

	public function test_what_is_not_looked_at_is_reported() {
		$attack = '1 UNION SELECT 1';
		$hit    = $this->inspect( array( 'a' => str_repeat( 'two words ', 250000 ), 'z' => $attack ) );
		$this->assertSame( array( 'limit', 'request.limit', 'body:a' ), array( $hit['category'], $hit['id'], $hit['location'] ) );
		$this->assertSame( 'limit', $this->inspect( array_fill( 0, 50001, 'two words' ) + array( 'z' => $attack ) )['category'] );

		// Files that are encoded in a field, and long lists of plain values, are not what this is about.
		$file = str_repeat( 'abc/etc/proc/', 300000 ) . base64_encode( random_bytes( 3000 ) );
		$this->assertNull( $this->inspect( array( 'a' => $file, 'b' => 'data:image/png;base64,' . $file ) ) );
		$this->assertNull( $this->inspect( array( 'html' => '<p>It is me:</p><img src="data:image/png;base64,' . $file . '">' ) ) );
		$this->assertNull( $this->inspect( array_fill( 0, 300000, 'plain' ) ) );
	}

	public function test_a_path_of_letters_only_is_not_taken_for_an_encoded_file() {
		foreach ( array( '/etc/passwd', 'etc/passwd', '/etc//shadow', '/proc/self/environ', '/proc//self/environ' ) as $value ) {
			$this->assertSame( 'lfi', $this->inspect( array( 'file' => $value ) )['category'], $value );
		}
	}

	public function test_code_in_an_encoded_file() {
		$code = base64_encode( " <?php system('id');" );
		foreach ( array( 'data:image/png;base64,' . $code, 'data:text/plain;base64,' . $code, 'data://text/plain;base64,' . $code, 'data:image/png;base64,' . base64_encode( '<?=`id`;' ) ) as $value ) {
			$this->assertNotNull( $this->inspect( array( 'page' => $value ) ), $value );
		}
		$this->assertNull( $this->inspect( array( 'a' => 'data:image/svg+xml;base64,' . base64_encode( '<?xml version="1.0"?><svg/>' ) ) ) );
	}

	public function test_code_in_a_large_encoded_file() {
		$send = function ( $file ) {
			$hit = $this->inspect( array( 'page' => 'data:image/png;base64,' . base64_encode( $file ) ) );
			return $hit ? $hit['id'] : null;
		};
		$pad  = str_repeat( "\x89PNG", 5000 );
		$this->assertSame( 'rce.php_code', $send( '<?=`id`;?>' . $pad ) );
		$this->assertSame( 'rce.php_code', $send( substr( $pad, 0, Rules::CODE_START - 3 ) . '<?=`id`;?>' . $pad ), 'the last place' );
		$this->assertSame( 'rce.php_code', $send( $pad . '<?php echo 1;' ), 'the long form anywhere' );
		// Every other picture of some megabytes has these three bytes somewhere.
		$this->assertNull( $send( $pad . '<?=' . $pad ) );
		$this->assertNull( $send( '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>' . $pad ) );
	}

	/**
	 * PHP runs a file with "<?=" only if it can read all of what follows.
	 */
	public function test_the_short_tag_in_a_picture_counts_only_with_code_behind_it() {
		$is_found = function ( $file ) {
			return Rules::has_code( 'data:image/png;base64,' . base64_encode( $file ) );
		};
		$picture  = "\x89PNG\r\n\x1a\n\0\0\0\rIHDR";
		foreach ( array(
			'plain'                    => "<?=system('id');",
			'white space'              => "<?=\r\n\t system('id');",
			'bytes in a comment'       => "<?=/*\xff\x01*/system('id');",
			'bytes in a line'          => "<?=#\xff\x01\nsystem('id');",
			'bytes in a string'        => "<?=(~\"\x8c\x86\x8c\x8b\x9a\x92\x01\")('id');",
			'bytes without quotes'     => "<?=(~\x8c\x86\x8c\x8b\x9a\x92)('id');",
			'a name of bytes'          => "<?=\xff\xfe();function \xff\xfe(){system('id');}",
			'a picture after the code' => "<?=system('id')?>\x01\x02\xff\0",
			'data after the code'      => "<?=system('id');__halt_compiler();\x01\x02\xff\0",
			'a comment without an end' => "<?=system('id')/*" . str_repeat( "\xff\x01", 20000 ),
		) as $name => $code ) {
			$this->assertTrue( $is_found( $picture . $code ), $name );
		}
		foreach ( array( "<?=\x92\x11\xfe", "<?=\0\0\0", "<?=a\x7fb", "<?=' '\x02", "<?=\xe9\xf1\x8a('\x01')\x1f" ) as $chance ) {
			$this->assertSame( PHP_VERSION_ID < 70400, $is_found( $picture . $chance . str_repeat( "\x89PNG", 5000 ) ), bin2hex( $chance ) );
		}
	}

	public function test_which_fields_hold_a_secret() {
		foreach ( array( 'pwd', 'pass1', 'pass2', 'pass1-text', 'user_pass', 'post_password', 'password', 'newPassword', 'smtp_pass', 'access_token', 'stripeToken', 'client_secret' ) as $name ) {
			$this->assertNull( $this->inspect( array( $name => '1 UNION SELECT 1' ) ), $name );
		}
		foreach ( array( 'passenger', 'compass', 'bypass', 'passport_no', 'secretary', 'tokenize' ) as $name ) {
			$this->assertNotNull( $this->inspect( array( $name => '1 UNION SELECT 1' ) ), $name );
		}
	}

	public function test_sanitizing_first_would_hide_the_attack() {
		$_POST   = array( 'q' => sanitize_text_field( '<script>alert(1)</script>' ) );
		$_GET    = array();
		$_SERVER = array();
		$this->assertSame( array(), Firewall::evaluate() );
	}

	public function test_stored_values_fit_their_columns() {
		$entry = Log::sanitize(
			array(
				'ip'         => '203.0.113.9',
				'rule_id'    => 'xss.script_tag',
				'category'   => 'xss',
				'method'     => "GET\r\nX: <i>",
				'uri'        => "/caf\xc3\xa9 \"<b>\r\n" . str_repeat( 'a', 2000 ),
				'location'   => 'query:' . str_repeat( "\xc3\xa9", 300 ),
				'excerpt'    => 'x',
				'user_agent' => str_repeat( "\xc3\xa9", 300 ),
			)
		);
		$this->assertSame( 'GET X: [i]', $entry['method'] );
		$this->assertStringStartsWith( '/caf%C3%A9%20%22%3Cb%3Eaaa', $entry['uri'] );
		$this->assertSame( 1000, strlen( $entry['uri'] ) );
		$this->assertSame( 191, mb_strlen( $entry['location'], 'UTF-8' ) );
		$this->assertSame( str_repeat( "\xc3\xa9", 255 ), $entry['user_agent'] );
	}
}

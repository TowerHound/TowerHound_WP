<?php
/**
 * Firewall log tests: the rules see the original request, the log only gets sanitized values.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;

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
		$this->globals = array( $_GET, $_POST, $_SERVER );
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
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
		$this->assertNotNull( $hit );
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

	public function test_sanitizing_first_would_hide_the_attack() {
		$_POST   = array( 'q' => sanitize_text_field( '<script>alert(1)</script>' ) );
		$_GET    = array();
		$_SERVER = array();
		$this->assertNull( Firewall::evaluate() );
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

<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Inspection;
use TowerHound\Firewall\Rules;
use TowerHound\Rules\Package;

/**
 * How a request is compared with rules, whoever they come from.
 */
final class InspectionTest extends TestCase {

	const SQL = '1 union select 1,2';

	/**
	 * Compares a request with rules.
	 *
	 * @param array         $request     Parts of the request.
	 * @param array[]       $rules       Rules, null for the built-in ones.
	 * @param callable|null $is_excepted See Inspection.
	 * @return array[]
	 */
	private static function run_rules( array $request, $rules = null, $is_excepted = null ) {
		$request += array( 'agent' => '', 'path' => '/', 'query' => array(), 'body' => array(), 'json' => array() );
		return ( new Inspection( null === $rules ? Rules::built_in() : $rules, $is_excepted ) )->run( $request );
	}

	private static function form( $query ) {
		parse_str( $query, $fields );
		return array( 'body' => $fields );
	}

	/** One rule with the given conditions {targets, name, pattern}. */
	private static function rule( $id, $action, array ...$conditions ) {
		$list = array();
		foreach ( $conditions as $c ) {
			$list[] = array( 'targets' => $c[0], 'name' => $c[1], 'pattern' => $c[2] );
		}
		return array( 'id' => $id, 'category' => 'exploit', 'action' => $action, 'conditions' => $list );
	}

	private static function role() {
		return self::rule( 'x.role', 'block', array( array( 'body' ), 'role', '/^administrator$/i' ) );
	}

	/* ---- Protocol ---- */

	public function vectors() {
		$vector = json_decode( file_get_contents( dirname( __DIR__ ) . '/fixtures/site-protocol.json' ), true )['rules'];
		$rules  = Package::firewall( json_decode( $vector['package_json'], true ) )['rules'];
		$cases  = array();
		foreach ( $vector['requests'] as $case ) {
			$cases[ $case['note'] ] = array( $case['request'], $rules, $case['rule_ids'] );
		}
		return $cases;
	}

	/**
	 * @dataProvider vectors
	 */
	public function test_requests_of_the_protocol( $request, $rules, $ids ) {
		$this->assertSame( $ids, array_column( self::run_rules( $request, $rules ), 'id' ) );
		if ( isset( $request['body'] ) ) {
			$as_json = array( 'json' => $request['body'], 'body' => array() ) + $request;
			$this->assertSame( $ids, array_column( self::run_rules( $as_json, $rules ), 'id' ), 'the same as JSON' );
		}
	}

	/* ---- Texts ---- */

	public function hidden() {
		return array(
			array( '/*<script>alert(1)</script>*/', 'xss.script_tag' ),
			array( '/*<svg onload=alert(1)>*/', 'xss.event_handler' ),
			array( '/*<?php system($_GET[1]); ?>*/', 'rce.php_code' ),
			array( '1 UNION/**/SELECT 1', 'sqli.union_select' ),
			array( '1 /*!50000UNION SELECT*/ 1,2', 'sqli.union_select' ),
			array( '1 /*!50000UNION*/ /*!50000SELECT*/ 1', 'sqli.union_select' ),
			array( '1 /*M!100100UNION*/ SELECT 1', 'sqli.union_select' ),
			array( '1 UNION/*!999999x*/SELECT 1', 'sqli.union_select' ),
			array( '1 /*!50000UNION/*x*/SELECT*/ 1', 'sqli.union_select' ),
			array( "' or /*!1=1*/ -- -", 'sqli.tautology' ),
			array( '%2F*%3Cscript%3E*%2F', 'xss.script_tag' ),
		);
	}

	/**
	 * @dataProvider hidden
	 */
	public function test_comments_hide_nothing( $text, $id ) {
		$this->assertSame( array( $id ), array_column( self::run_rules( array( 'body' => array( 'q' => $text ) ) ), 'id' ) );
	}

	public function test_all_forms_of_a_text_count_as_inspected() {
		$text = str_repeat( '/*! two words ', 70000 ); // 980,000 bytes, but three forms of it are compared.
		$this->assertSame( array(), self::run_rules( array( 'body' => array( str_repeat( 'nn two words. ', 70000 ), 'z' => 'a b' ) ) ) );
		$hit = self::run_rules( array( 'body' => array( 'a' => $text, 'z' => self::SQL ) ) );
		$this->assertSame( array( 'request.limit', 'body:a' ), array( $hit[0]['id'], $hit[0]['location'] ) );
	}

	public function test_numbers_and_booleans_are_text() {
		$rules = array( self::rule( 'x', 'block', array( array( 'body' ), 'level', '/^10$/' ), array( array( 'body' ), 'on', '/^1$/' ) ) );
		$this->assertCount( 1, self::run_rules( array( 'json' => array( 'level' => 10, 'on' => true ) ), $rules ) );
		$this->assertCount( 0, self::run_rules( array( 'json' => array( 'level' => 10, 'on' => false ) ), $rules ) );
		$this->assertCount( 0, self::run_rules( array( 'json' => array( 'level' => 10, 'on' => null ) ), $rules ) );
	}

	/* ---- Fields with a name ---- */

	public function test_a_name_covers_everything_below_the_field() {
		foreach ( array( 'role=administrator', 'role[]=administrator', 'role[x]=Administrator', 'role[0][x]=administrator', 'user[role][x][y]=administrator', 'role[administrator]=1', 'role[token]=administrator', 'role[x]=%2561dministrator' ) as $query ) {
			$this->assertCount( 1, self::run_rules( self::form( $query ), array( self::role() ) ), $query );
		}
		foreach ( array( 'Role=administrator', 'roles=administrator', 'x[]=administrator', 'administrator=role', 'role=administrators', 'role=' ) as $query ) {
			$this->assertCount( 0, self::run_rules( self::form( $query ), array( self::role() ) ), $query );
		}
		$this->assertCount( 0, self::run_rules( array( 'query' => array( 'role' => 'administrator' ) ), array( self::role() ) ), 'other target' );
	}

	public function test_a_named_condition_sees_encoded_files_too() {
		$rules = array( self::rule( 'x', 'block', array( array( 'body' ), 'file', '/^data:image\/png;base64,QUJD/' ) ) );
		$this->assertCount( 1, self::run_rules( array( 'body' => array( 'file' => 'data:image/png;base64,QUJDREVG' ) ), $rules ) );
	}

	public function test_a_path_without_dots_is_not_an_encoded_file() {
		$rules = array( self::rule( 'x', 'block', array( array( 'body' ), null, '/^wp-content\/x$|^wp\/x$/' ) ) );
		$this->assertCount( 1, self::run_rules( array( 'body' => array( 'file' => 'wp/x' ) ), $rules ) );
	}

	/* ---- Several conditions ---- */

	public function test_every_condition_has_to_be_met() {
		$rules = array( self::rule( 'x', 'block', array( array( 'path' ), null, '/^\/a$/' ), array( array( 'query', 'body' ), 'action', '/^save$/' ), array( array( 'body' ), 'n', '/^\d+$/' ) ) );
		$good  = array( 'path' => '/a', 'query' => array( 'action' => 'save' ), 'body' => array( 'n' => '5' ) );
		$hit   = self::run_rules( $good, $rules );
		$this->assertSame( array( 'x', 'exploit', 'block', 'body:n', '5' ), array_values( $hit[0] ) );
		$this->assertCount( 1, self::run_rules( array( 'query' => array(), 'body' => array( 'n' => '5', 'action' => 'save' ) ) + $good, $rules ), 'in another order' );
		foreach ( array( array( 'path' => '/b' ), array( 'query' => array( 'action' => 'x' ) ), array( 'body' => array( 'n' => 'x' ) ), array( 'body' => array() ) ) as $change ) {
			$this->assertCount( 0, self::run_rules( $change + $good, $rules ) );
		}
	}

	/* ---- Rules that only record ---- */

	public function test_a_rule_that_records_does_not_hide_one_that_blocks() {
		$log   = self::rule( 'x.log', 'log', array( array( 'body' ), null, '/select/' ) );
		$rules = array_merge( array( $log ), Rules::built_in() );
		$hits  = self::run_rules( array( 'body' => array( 'a' => 'select me', 'b' => 'select me too', 'c' => self::SQL ) ), $rules );
		$this->assertSame( array( 'x.log', 'sqli.union_select' ), array_column( $hits, 'id' ) );
		$this->assertSame( array( 'log', 'block' ), array_column( $hits, 'action' ) );
		$this->assertSame( array( 'body:a', 'body:c' ), array_column( $hits, 'location' ), 'recorded once' );
		$this->assertSame( array( 'x.log' ), array_column( self::run_rules( array( 'body' => array( 'a' => 'select me' ) ), $rules ), 'id' ) );
	}

	/* ---- Exceptions ---- */

	public function test_an_exception_covers_the_place_of_the_last_condition() {
		$rules  = array( self::rule( 'x', 'block', array( array( 'body' ), 'action', '/^save$/' ), array( array( 'body' ), null, '/[<]b/' ) ) );
		$except = function ( $id, $location ) {
			return 'x' === $id && 'body:one' === $location;
		};
		$this->assertCount( 0, self::run_rules( self::form( 'action=save&one=<b' ), $rules, $except ) );
		$this->assertSame( 'body:two', self::run_rules( self::form( 'action=save&one=<b&two=<b' ), $rules, $except )[0]['location'] );
		$this->assertCount( 1, self::run_rules( self::form( 'one=<b&action=save&two=<b' ), $rules, $except ) );
	}

	/* ---- Secrets ---- */

	public function test_only_a_field_of_the_request_itself_is_left_out_as_a_secret() {
		foreach ( array( 'user_pass=', '_token[x]=', 'password[a][b]=' ) as $query ) {
			$this->assertCount( 0, self::run_rules( self::form( $query . self::SQL ) ), $query );
		}
		foreach ( array(
			'ids[token]='             => 'body:ids:token',
			'form[password]='         => 'body:form:password',
			'form[password][x][y]='   => 'body:form:password',
			'form[password][pass]='   => 'body:form:password',
			'a[b][user_pass][]='      => 'body:a:b:user_pass',
		) as $query => $location ) {
			$hit = self::run_rules( self::form( $query . self::SQL ) );
			$this->assertSame( array( $location, '' ), array( $hit[0]['location'], $hit[0]['excerpt'] ), $query );
		}
		$hit = self::run_rules( array( 'body' => array( 'form' => array( 'password' => array( self::SQL => 'x' ) ) ) ) );
		$this->assertSame( array( 'body:form:password', '' ), array( $hit[0]['location'], $hit[0]['excerpt'] ), 'a name below a secret' );
		$hit = self::run_rules( array( 'body' => array( 'form' => array( 'password' => 'data:image/png;base64,' . base64_encode( '<?php echo 1;' ) ) ) ) );
		$this->assertSame( array( 'body:form:password', '' ), array( $hit[0]['location'], $hit[0]['excerpt'] ), 'an encoded file' );
	}

	/* ---- Patterns that go wrong ---- */

	public function test_a_pattern_that_gives_up_does_not_stop_the_others() {
		foreach ( array( '/^(a+)+$/', '/(?<!x/' ) as $pattern ) {
			$rules = array_merge( array( self::rule( 'x.bad', 'block', array( array( 'body' ), null, $pattern ) ) ), Rules::built_in() );
			$text  = str_repeat( 'a', 5000 ) . ' !';
			$this->assertSame( array( 'sqli.union_select' ), array_column( self::run_rules( array( 'body' => array( $text, self::SQL ) ), $rules ), 'id' ) );
			$hits = self::run_rules( array( 'body' => array( 'q' => $text ) ), $rules );
			$this->assertSame( array( 'limit', 'x.bad', 'body:q' ), array( $hits[0]['category'], $hits[0]['excerpt'], $hits[0]['location'] ) );
		}
	}

	public function test_slow_patterns_end_the_inspection_after_a_few_seconds() {
		$rules = array();
		for ( $i = 0; $i < 60; $i++ ) {
			$rules[] = self::rule( 'x.' . $i, 'block', array( array( 'body' ), null, '/\s+\s+[xy]' . $i . '/' ) );
		}
		$body  = array( 'a' => str_repeat( ' ', 30000 ) . '!xy0123456789' );
		$began = microtime( true );
		self::run_rules( array( 'body' => $body ), array_slice( $rules, 0, 1 ) );
		$one = microtime( true ) - $began;
		$this->assertGreaterThan( 0.1, $one, 'The pattern is slow' );
		$began = microtime( true );
		$hits  = self::run_rules( array( 'body' => $body ), $rules );
		$this->assertLessThan( Inspection::MAX_SECONDS + 3 * $one + 1, microtime( true ) - $began );
		$this->assertSame( array( 'limit' ), array_column( $hits, 'category' ) );
	}

	public function test_a_million_plain_values_do_not_take_long() {
		$began = microtime( true );
		$this->assertSame( array(), self::run_rules( array( 'json' => array_fill( 0, 1000000, 1 ) ) ) );
		$this->assertLessThan( 1, microtime( true ) - $began );
		$began = microtime( true );
		self::run_rules( array( 'json' => array_fill( 0, 700000, 'a' ) ) );
		$this->assertLessThan( Inspection::MAX_SECONDS + 1, microtime( true ) - $began );
		// A condition with a name also looks at numbers.
		$rule = self::rule( 'x.n', 'block', array( array( 'body' ), 'n', '/^7$/' ) );
		$this->assertCount( 1, self::run_rules( array( 'json' => array( 'n' => array( 1, 7 ) ) ), array( $rule ) ) );
	}

	public function test_a_block_ends_the_inspection() {
		$hits = self::run_rules( array( 'agent' => 'sqlmap', 'path' => '/.env', 'query' => array( 'q' => self::SQL ) ) );
		$this->assertSame( array( 'scanner.attack_tool' ), array_column( $hits, 'id' ) );
		$hits = self::run_rules( array( 'path' => '/.env', 'query' => array( 'q' => self::SQL ), 'is_cut' => true ) );
		$this->assertSame( array( 'probe.sensitive_file' ), array_column( $hits, 'id' ) );
		$this->assertSame( array( 'json' ), array_column( self::run_rules( array( 'is_cut' => true ) ), 'location' ) );
	}
}

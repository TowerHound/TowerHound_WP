<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Support\Settings;
use TowerHound\Tweaks\Tweaks;

/**
 * The security tweaks that work inside WordPress.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class TweaksTest extends TestCase {

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		require_once dirname( __DIR__ ) . '/tweaks-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
	}

	public function test_everything_is_off_until_somebody_switches_it_on() {
		foreach ( Settings::TWEAKS as $name ) {
			$this->assertFalse( Settings::defaults()[ 'tweak_' . $name ], $name );
		}
		$this->assertSame( array(), Settings::boot()['tweaks'] );
		// The options of a site that comes from an older version know nothing about tweaks.
		update_option( Settings::BOOT_OPTION, array( 'firewall' => true ), true );
		update_option( Settings::OPTION, array( 'firewall_enabled' => true ), false );
		$this->assertSame( array(), Settings::boot()['tweaks'] );
		$this->assertSame( array(), Settings::tweaks() );
		Tweaks::register( array() );
		$this->assertSame( array(), $GLOBALS['th_hooks'] );
	}

	public function test_each_one_is_switched_alone() {
		foreach ( Settings::TWEAKS as $name ) {
			Settings::update( array( 'tweak_' . $name => '1' ) );
			$this->assertSame( array( $name ), Settings::boot()['tweaks'] );
			$GLOBALS['th_hooks'] = array();
			Tweaks::register( array( $name ) );
			$this->assertNotSame( array(), $GLOBALS['th_hooks'], $name );
			Settings::update( array( 'tweak_' . $name => '' ) );
			$this->assertSame( array(), Settings::boot()['tweaks'] );
		}
	}

	public function test_only_the_editor_is_locked() {
		foreach ( array( 'edit_files', 'edit_plugins', 'edit_themes' ) as $cap ) {
			$this->assertContains( 'do_not_allow', Tweaks::without_editor( array( $cap ), $cap ) );
		}
		foreach ( array( 'update_plugins', 'install_themes', 'edit_theme_options', 'edit_posts' ) as $cap ) {
			$this->assertSame( array( $cap ), Tweaks::without_editor( array( $cap ), $cap ) );
		}
	}

	public function test_the_editor_can_be_locked_in_wp_config() {
		$this->assertSame( '', Tweaks::fixed( 'file_editor' ) );
		$this->assertFalse( Tweaks::is_on( 'file_editor' ) );
		define( 'DISALLOW_FILE_EDIT', true );
		$this->assertSame( 'on', Tweaks::fixed( 'file_editor' ) );
		$this->assertTrue( Tweaks::is_on( 'file_editor' ) );
	}

	public function test_application_passwords_cannot_be_on_where_there_are_none() {
		Settings::update( array( 'tweak_app_passwords' => true ) );
		$this->assertSame( 'off', Tweaks::fixed( 'app_passwords' ) );
		$this->assertFalse( Tweaks::is_on( 'app_passwords' ) );
		eval( 'class WP_Application_Passwords {}' );
		$this->assertTrue( Tweaks::is_on( 'app_passwords' ) );
	}

	public function test_visitors_cannot_ask_for_authors_by_number() {
		foreach ( array( '1', '-1', array( '1' ) ) as $author ) {
			$wp = (object) array( 'query_vars' => array( 'author' => $author, 'feed' => 'rss2' ) );
			Tweaks::without_author_number( $wp );
			$this->assertSame( array( 'error' => '404' ), $wp->query_vars );
		}
		$wp = (object) array( 'query_vars' => array( 'author_name' => 'jane' ) );
		Tweaks::without_author_number( $wp );
		$this->assertSame( array( 'author_name' => 'jane' ), $wp->query_vars );

		$GLOBALS['th_logged_in'] = true;
		$wp                      = (object) array( 'query_vars' => array( 'author' => '1' ) );
		Tweaks::without_author_number( $wp );
		$this->assertSame( array( 'author' => '1' ), $wp->query_vars );
	}

	public function routes() {
		return array(
			array( '/wp/v2/users', true ),
			array( '/wp/v2/users/1', true ),
			array( '/wp/v2/users/me', true ),
			array( '/WP/v2/Users', true ),
			array( "/wp/v2/users\n", true ),
			array( '/wp/v2/users-list', false ),
			array( '/wp/v2/posts', false ),
			array( '/shop/v1/users', false ),
		);
	}

	/**
	 * @dataProvider routes
	 */
	public function test_visitors_do_not_get_the_list_of_users( $route, $is_refused ) {
		$request = new class( $route ) {
			private $route;
			public function __construct( $route ) {
				$this->route = $route;
			}
			public function get_route() {
				return $this->route;
			}
		};
		$answer  = Tweaks::without_user_list( null, array(), $request );
		$this->assertSame( $is_refused, is_wp_error( $answer ) );
		if ( $is_refused ) {
			$this->assertSame( array( 'status' => 401 ), $answer->get_error_data() );
		}
		$GLOBALS['th_logged_in'] = true;
		$this->assertNull( Tweaks::without_user_list( null, array(), $request ) );
	}

	public function test_sitemap_and_embeds_have_no_users() {
		$this->assertFalse( Tweaks::without_user_sitemap( 'provider', 'users' ) );
		$this->assertSame( 'provider', Tweaks::without_user_sitemap( 'provider', 'posts' ) );
		$data = Tweaks::without_embed_author( array( 'title' => 'Post', 'author_name' => 'Jane', 'author_url' => 'http://site.test/author/jane/' ) );
		$this->assertSame( array( 'title' => 'Post', 'author_name' => 'Site', 'author_url' => 'http://site.test/' ), $data );
	}

	public function test_comments_do_not_name_the_user() {
		$classes = array( 'comment', 'byuser', 'comment-author-jane', 'bypostauthor' );
		$this->assertSame( array( 'comment', 'byuser', 'bypostauthor' ), Tweaks::without_comment_author( $classes ) );
		$GLOBALS['th_logged_in'] = true;
		$this->assertSame( $classes, Tweaks::without_comment_author( $classes ) );
	}

	public function test_a_failed_login_gives_no_hint() {
		$answers = array();
		foreach ( Tweaks::TELLING_ERRORS as $code ) {
			$answers[] = Tweaks::without_hint( new \WP_Error( $code, 'About ' . $code, array( 'status' => 401 ) ) );
		}
		$this->assertCount( 3, $answers );
		$this->assertEquals( $answers[0], $answers[1] );
		$this->assertEquals( $answers[0], $answers[2] );
		$this->assertStringNotContainsString( 'About', $answers[0]->get_error_message() );
		$this->assertSame( array( 'status' => 401 ), $answers[0]->get_error_data() );
	}

	public function test_other_results_of_a_login_stay() {
		foreach ( array( null, true, (object) array( 'ID' => 1 ), new \WP_Error( 'towerhound_locked_out', 'Wait.' ), new \WP_Error( 'empty_password', 'Empty.' ) ) as $result ) {
			$this->assertSame( $result, Tweaks::without_hint( $result ) );
		}
	}
}

<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Activity\Journal;
use TowerHound\Activity\Logins;
use TowerHound\Activity\Recorder;
use TowerHound\Activity\Sessions;
use TowerHound\Admin\Events;
use TowerHound\Login\TwoFactorGate;
use TowerHound\Support\Settings;

/**
 * What ends up in the activity log, what must not, and how large it can get.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class ActivityTest extends TestCase {

	private $admin;
	private $sue;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/activity-stubs.php';
		$GLOBALS['th_options']      = array();
		$GLOBALS['wpdb']            = new \TowerHound_Activity_Database();
		$GLOBALS['wp_version']      = '7.1';
		$this->admin                = new \WP_User( 1, array( 'administrator' ) );
		$this->admin->user_login    = 'root';
		$this->admin->user_email    = 'root@example.test';
		$this->admin->user_pass     = 'hash 1';
		$this->sue                  = new \WP_User( 2, array( 'subscriber' ) );
		$this->sue->user_login      = 'sue';
		$this->sue->user_email      = 'sue@example.test';
		$this->sue->user_pass       = 'hash 2';
		$GLOBALS['th_users']        = array( 1 => $this->admin, 2 => $this->sue );
		$GLOBALS['th_meta']         = array( 1 => array( 'wp_capabilities' => array( array( 'administrator' => true ) ) ), 2 => array( 'wp_capabilities' => array( array( 'subscriber' => true ) ) ) );
		$_SERVER['REMOTE_ADDR']     = '192.0.2.1';
		$_SERVER['HTTP_USER_AGENT'] = 'Browser';
	}

	/** Entries so far: event, user, subject. */
	private static function seen() {
		return array_map( function ( $row ) { return array( $row['event'], $row['user_name'], $row['subject'] ); }, array_values( $GLOBALS['wpdb']->rows ) );
	}

	private static function last() {
		return end( $GLOBALS['wpdb']->rows );
	}

	private static function password( $user, $password = 'right' ) {
		Logins::remember_password( $user, $user->user_login, $password );
	}

	/** Stores the rights of a user as WordPress does, with the hooks around it. */
	private static function give( $id, array $rights, $key = 'wp_capabilities' ) {
		Recorder::before_rights( 7, $id, $key );
		$GLOBALS['th_meta'][ $id ]['wp_capabilities'] = array( $rights );
		Recorder::after_rights( 7, $id, $key );
	}

	/** A login with the right password that waits for the code: gets a session with this token. */
	private function wait( $token, $user = null ) {
		$user = $user ? $user : $this->admin;
		self::password( $user );
		\WP_Session_Tokens::$sessions[ $user->ID ][ $token ] = Logins::remember_session( array( 'login' => time() ), $user->ID );
		Logins::remember_token( 'cookie ' . $token, 0, 0, $user->ID );
		Logins::logged_in( $user->user_login, $user );
	}

	private static function session( $token ) {
		return \WP_Session_Tokens::$sessions[1][ $token ];
	}

	/* ---- Logins ---- */

	public function test_a_login_is_recorded_with_address_and_browser() {
		self::password( $this->admin );
		Logins::remember_session( array(), 1 );
		Logins::logged_in( 'root', $this->admin );
		Logins::finish();
		$this->assertSame( array( array( 'login', 'root', '' ) ), self::seen() );
		$row = self::last();
		$this->assertSame( array( '192.0.2.1', 'Browser', 'web', 'login', Journal::IMPORTANT ), array( $row['ip'], $row['user_agent'], $row['via'], $row['kind'], $row['pool'] ) );
	}

	public function test_opening_the_login_page_or_a_new_session_for_the_same_user_is_no_login() {
		Logins::remember_cookie( array(), $this->admin );
		Logins::logged_in( 'root', $this->admin );
		Logins::remember_session( array(), 1 );
		self::password( $this->admin ); // Confirmed something with the password.
		Logins::finish();
		$this->assertSame( array(), self::seen() );
	}

	public function test_a_session_that_appears_without_a_login_is_recorded() {
		Logins::remember_session( array(), 1 );
		Logins::finish();
		$this->assertSame( array( array( 'login_other', 'root', '' ) ), self::seen() );
	}

	public function test_switching_to_another_user_names_the_first_one() {
		Logins::remember_cookie( array(), $this->admin );
		Logins::remember_session( array(), 2 );
		Logins::finish();
		$this->assertSame( array( array( 'login_other', 'sue', 'root' ) ), self::seen() );
	}

	public function test_a_password_alone_is_no_login_when_a_code_is_needed() {
		$this->needs_code();
		$this->wait( 'one' );
		$this->assertSame( array( array( 'login_waiting', 'root', '' ) ), self::seen() );
		$this->assertSame( 'failed', self::last()['kind'] );
		Logins::completed( $this->admin, self::session( 'one' ) );
		$this->assertSame( array( array( 'login', 'root', '' ) ), self::seen() );
		$this->assertSame( 'login', self::last()['kind'] );
	}

	public function test_the_code_completes_only_the_login_of_its_own_session() {
		$this->needs_code();
		$_SERVER['HTTP_USER_AGENT'] = 'Browser of somebody else'; // At the same address.
		$this->wait( 'theirs' );
		$_SERVER['HTTP_USER_AGENT'] = 'Browser';
		$this->wait( 'mine' );
		Logins::completed( $this->admin, self::session( 'mine' ) );
		$this->assertSame( array( array( 'login_waiting', 'Browser of somebody else', 1 ), array( 'login', 'Browser', 1 ) ), array_map( function ( $row ) { return array( $row['event'], $row['user_agent'], $row['hits'] ); }, array_values( $GLOBALS['wpdb']->rows ) ) );
		Logins::completed( $this->admin, self::session( 'mine' ) ); // Its entry is no waiting one any more.
		Logins::completed( $this->admin, array() );
		$this->assertSame( array( 'login_waiting', 'login', 'login', 'login' ), array_column( self::seen(), 0 ) );
	}

	private function needs_code() {
		Settings::update( array( 'two_factor_roles' => array( 'administrator' ) ) );
		$GLOBALS['wpdb']->rows = array();
	}

	public function test_what_was_typed_is_not_stored() {
		$error = new \WP_Error( 'invalid_username' );
		Logins::failed( 'my-password-by-mistake', $error );
		Logins::failed( 'somebody@private.test', $error );
		self::password( $this->admin, 'my-real-password' );
		Logins::logged_in( 'root', $this->admin );
		$stored = json_encode( $GLOBALS['wpdb']->rows );
		foreach ( array( 'my-password', 'private.test', 'my-real-password' ) as $text ) {
			$this->assertStringNotContainsString( $text, $stored );
		}
		$this->assertSame( array( 'login_failed', '', '' ), self::seen()[0] );
	}

	public function test_a_failed_login_names_an_account_that_exists() {
		Logins::failed( 'sue@example.test', new \WP_Error( 'incorrect_password' ) );
		Logins::failed( 'sue', new \WP_Error( 'towerhound_code' ) );
		$this->assertSame( array( array( 'login_failed', 'sue', '' ), array( 'code_failed', 'sue', '' ) ), self::seen() );
	}

	public function test_repeated_failures_share_a_row() {
		for ( $i = 0; $i < 30; $i++ ) {
			Logins::failed( 'root' );
		}
		$this->assertCount( 1, self::seen() );
		$this->assertSame( 30, self::last()['hits'] );
		$_SERVER['REMOTE_ADDR'] = '192.0.2.2';
		Logins::failed( 'root' );
		$this->assertCount( 2, self::seen() );
	}

	public function test_a_wave_from_many_addresses_is_only_counted() {
		for ( $i = 0; $i < Journal::MAX_FAILED_PER_HOUR + 40; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '10.0.' . (int) ( $i / 250 ) . '.' . ( $i % 250 );
			Logins::failed( 'root' );
		}
		$this->assertCount( Journal::MAX_FAILED_PER_HOUR + 1, self::seen() );
		$this->assertSame( array( 'failed_more', '', 40 ), array( self::last()['event'], self::last()['ip'], self::last()['hits'] ) );
	}

	public function test_a_program_has_one_entry_per_hour() {
		for ( $i = 0; $i < 3; $i++ ) {
			self::password( $this->admin );
			Logins::finish();
			Logins::remember_app( $this->sue, array( 'name' => 'Phone', 'password' => 'secret-hash' ) );
			Logins::finish();
		}
		$this->assertSame( array( array( 'login_program', 'root', '' ), array( 'login_app', 'sue', 'Phone' ) ), self::seen() );
		$this->assertStringNotContainsString( 'secret-hash', json_encode( $GLOBALS['wpdb']->rows ) );
	}

	/* ---- Users ---- */

	public function test_changing_a_role_in_several_steps_is_one_entry() {
		self::give( 2, array() );
		self::give( 2, array( 'author' => true ) );
		$this->assertSame( array( array( 'role_changed', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'from' => 'subscriber', 'to' => 'author' ), Journal::detail( self::last() ) );
		$this->assertSame( Journal::STAFF, self::last()['pool'] );
		$this->assertSame( '', Events::warning( self::last() ) );
	}

	public function test_the_same_role_in_the_end_is_no_change() {
		self::give( 2, array() );
		self::give( 2, array( 'subscriber' => true ) );
		$this->assertSame( array(), self::seen() );
	}

	/** @dataProvider ways_to_all_rights */
	public function test_whoever_gets_all_rights_is_marked( array $rights, $event, $key = 'wp_capabilities' ) {
		self::give( 2, $rights, $key );
		$this->assertSame( array( array( $event, 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'New administrator', Journal::IMPORTANT ), array( Events::warning( self::last() ), self::last()['pool'] ) );
	}

	public static function ways_to_all_rights() {
		return array(
			'role'                           => array( array( 'administrator' => true ), 'role_changed' ),
			'role next to another'           => array( array( 'subscriber' => true, 'administrator' => true ), 'role_changed' ),
			'role that is there but refused' => array( array( 'administrator' => false ), 'role_changed' ), // WordPress grants it.
			'role of a plugin'               => array( array( 'helper' => true ), 'role_changed' ),
			'single right'                   => array( array( 'subscriber' => true, 'manage_options' => true ), 'rights_changed' ),
			'right to change users'          => array( array( 'subscriber' => true, 'edit_users' => true ), 'rights_changed' ),
			'key in upper case'              => array( array( 'administrator' => true ), 'role_changed', 'WP_Capabilities' ),
			'key with an accent'             => array( array( 'administrator' => true ), 'role_changed', 'wp_càpabilities' ),
			'key with a space at the end'    => array( array( 'administrator' => true ), 'role_changed', 'wp_capabilities ' ),
			'key with an invisible sign'     => array( array( 'administrator' => true ), 'role_changed', "wp_cap\x01abilities" ),
		);
	}

	public function test_other_rights_are_recorded_but_not_marked() {
		self::give( 2, array( 'subscriber' => true, 'publish_pages' => true, 'read' => false ) );
		$this->assertSame( array( 'rights' => '+publish_pages, -read' ), Journal::detail( self::last() ) );
		$this->assertSame( array( 'rights_changed', '', Journal::VISITORS ), array( self::last()['event'], Events::warning( self::last() ), self::last()['pool'] ) );
		self::give( 1, array( 'administrator' => true, 'manage_options' => true ) ); // Could do that before.
		$this->assertSame( '', Events::warning( self::last() ) );
		self::give( 2, array( 'shop_manager' => true ) );
		$this->assertSame( '', Events::warning( self::last() ) );
	}

	public function test_a_short_time_as_administrator_stays_in_the_log() {
		self::give( 2, array( 'administrator' => true ) );
		self::give( 2, array( 'subscriber' => true ) );
		$this->assertSame( array( 'role_changed', 'role_changed' ), array_column( self::seen(), 0 ) );
		$this->assertSame( array( 'New administrator', '' ), array_map( array( Events::class, 'warning' ), array_values( $GLOBALS['wpdb']->rows ) ) );
		$this->assertSame( array( 'from' => 'administrator', 'to' => 'subscriber' ), Journal::detail( self::last() ) );
	}

	public function test_other_user_meta_is_left_alone() {
		foreach ( array( 'session_tokens', 'my_capabilities', 'wp_user_level' ) as $key ) {
			self::give( 2, array( 'administrator' => true ), $key );
		}
		$this->assertSame( array(), self::seen() );
	}

	public function test_losing_rights_is_kept_as_long_as_what_administrators_do() {
		$GLOBALS['th_meta'][2]['wp_capabilities'] = array( array( 'administrator' => true ) );
		self::give( 2, array( 'subscriber' => true ) );
		$this->assertSame( array( Journal::IMPORTANT, '' ), array( self::last()['pool'], Events::warning( self::last() ) ) );
		Recorder::user_deleted( 2 );
		$this->assertSame( Journal::VISITORS, self::last()['pool'] );
	}

	public function test_rights_that_are_deleted_with_another_spelling_are_noticed() {
		$GLOBALS['th_meta'][2]['wp_capabilities'] = array( array( 'author' => true ) );
		Recorder::before_rights( 7, 2, 'wp_càpabilities' );
		$GLOBALS['th_meta'][2] = array();
		Recorder::after_deleting( 7, 2, 'wp_càpabilities' );
		$this->assertSame( array( 'from' => 'author', 'to' => '' ), Journal::detail( self::last() ) );
	}

	public function test_deleting_a_user_is_one_entry() {
		Recorder::user_deleted( 2 );
		Recorder::before_rights( 7, 2, 'wp_capabilities' );
		$GLOBALS['th_meta'][2] = array();
		Recorder::after_deleting( 7, 2, 'wp_capabilities' );
		$this->assertSame( array( array( 'user_deleted', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'from' => 'subscriber' ), Journal::detail( self::last() ) );
	}

	public function test_a_new_user_is_one_entry() {
		$GLOBALS['th_meta'][2] = array();
		Recorder::before_adding( 2, 'wp_capabilities' );
		$GLOBALS['th_meta'][2]['wp_capabilities'] = array( array( 'subscriber' => true ) );
		Recorder::after_rights( 7, 2, 'wp_capabilities' );
		Recorder::user_created( 2 );
		$this->assertSame( array( array( 'user_created', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'to' => 'subscriber' ), Journal::detail( self::last() ) );
		self::give( 2, array( 'administrator' => true ) );
		$this->assertSame( array( array( 'user_created', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'New administrator', Journal::IMPORTANT ), array( Events::warning( self::last() ), self::last()['pool'] ) );
	}

	public function test_a_profile_says_what_changed_without_the_values() {
		$old             = clone $this->sue;
		$old->user_pass  = 'older hash';
		$old->user_email = 'old@private.test';
		Recorder::profile_updated( 2, $old );
		Recorder::profile_updated( 2, $this->sue );
		$this->assertSame( array( array( 'password_changed', 'root', 'sue' ), array( 'email_changed', 'root', 'sue' ) ), self::seen() );
		$this->assertDoesNotMatchRegularExpression( '/hash|test"/', json_encode( $GLOBALS['wpdb']->rows ) );
	}

	public function test_an_application_password_is_recorded_by_name() {
		Recorder::app_password_added( 2, array( 'name' => 'Phone', 'password' => 'secret-hash', 'uuid' => 'u' ) );
		$this->assertSame( array( 'name' => 'Phone' ), Journal::detail( self::last() ) );
	}

	/* ---- Settings ---- */

	public function test_only_important_options_are_recorded() {
		Recorder::option_updated( 'blogname', 'A', 'B' );
		Recorder::option_updated( 'some_api_key', 'A', 'B' );
		Recorder::option_updated( 'Default_Role', 'subscriber', 'administrator' ); // The database takes this for the same.
		Recorder::option_updated( 'admin_email', 'a@private.test', 'b@private.test' );
		$this->assertSame( array( array( 'setting_changed', 'root', 'default_role' ), array( 'setting_changed', 'root', 'admin_email' ) ), self::seen() );
		$this->assertStringNotContainsString( 'private.test', json_encode( $GLOBALS['wpdb']->rows ) );
	}

	public function test_changed_rights_are_compared_once_at_the_end() {
		$role   = function ( array $rights ) { return array( 'editor' => array( 'name' => 'Editor', 'capabilities' => array_fill_keys( $rights, true ) ) ); };
		$before = $role( array( 'read', 'edit_posts' ) );
		Recorder::option_updated( 'wp_user_roles', $before, $role( array( 'read' ) ) );
		Recorder::option_updated( 'wp_user_roles', $role( array( 'read' ) ), $role( array( 'read', 'edit_users' ) ) );
		$this->assertSame( array(), self::seen() );
		Recorder::finish();
		$this->assertSame( array( 'editor' => '+edit_users, -edit_posts' ), Journal::detail( self::last() ) );
		Recorder::option_updated( 'wp_user_roles', $before, $before );
		Recorder::finish();
		$this->assertCount( 1, self::seen() );
	}

	public function test_rights_for_a_whole_role_are_marked() {
		$role = function ( array $rights ) { return array( 'editor' => array( 'name' => 'Editor', 'capabilities' => array_fill_keys( $rights, true ) ) ); };
		foreach ( array( '' => array( 'x' ), 'Gives the rights of an administrator' => array_merge( range( 'a', 'z' ), array( 'install_plugins' ) ) ) as $warning => $rights ) {
			Recorder::option_updated( 'wp_user_roles', $role( array( 'read' ) ), $role( $rights ) );
			Recorder::finish();
			$this->assertSame( $warning, Events::warning( self::last() ) );
		}
		Recorder::option_updated( 'default_role', 'subscriber', 'author' );
		$this->assertSame( '', Events::warning( self::last() ) );
		Recorder::option_updated( 'default_role', 'subscriber', 'administrator' );
		$this->assertSame( 'Gives the rights of an administrator', Events::warning( self::last() ) );
	}

	public function test_active_plugins_are_compared_and_not_what_wordpress_reports() {
		Recorder::option_updated( 'active_plugins', array( 'a/a.php', 'b/b.php' ), array( 'b/b.php', 'c/c.php' ) );
		Recorder::option_updated( 'active_plugins', array( 'b/b.php' ), array( 'b/b.php' ) );
		Recorder::option_updated( 'active_plugins', array( 'b/b.php' ), 'broken' );
		$this->assertSame( array( array( 'plugin_activated', 'root', 'c/c.php' ), array( 'plugin_deactivated', 'root', 'a/a.php' ), array( 'plugin_deactivated', 'root', 'b/b.php' ) ), self::seen() );
	}

	public function test_the_database_says_which_option_an_odd_name_means() {
		Recorder::option_updated( 'default_rôle', 'subscriber', 'administrator' );
		$this->assertSame( array( array( 'setting_changed', 'root', 'default_role' ), 'Gives the rights of an administrator' ), array( self::seen()[0], Events::warning( self::last() ) ) );
		Recorder::option_updated( 'active_plügins', array(), array( 'a/a.php' ) );
		Recorder::option_updated( 'wp_user_rôles', array(), array( 'x' => array( 'capabilities' => array( 'read' => true ) ) ) );
		Recorder::finish();
		$this->assertSame( array( 'setting_changed', 'plugin_activated', 'roles_edited' ), array_column( self::seen(), 0 ) );
		Recorder::option_updated( 'größe', 'a', 'b' );
		$this->assertCount( 3, self::seen() );
	}

	public function test_many_roles_do_not_hide_the_one_that_matters() {
		$roles = array();
		foreach ( range( 1, 300 ) as $i ) {
			$roles[ str_repeat( "\u{1F600}", 200 ) . $i ] = array( 'capabilities' => array_fill_keys( array( str_repeat( "\u{1F600}", 300 ), 'x' ), true ) );
		}
		$roles['subscriber'] = array( 'capabilities' => array( 'manage_options' => true ) );
		Recorder::option_updated( 'wp_user_roles', array( 'subscriber' => array( 'capabilities' => array() ) ), $roles );
		Recorder::finish();
		$row = self::last();
		$this->assertLessThan( 65535, strlen( $row['detail'] ) );
		$this->assertSame( array( 'subscriber', '+manage_options' ), array( key( Journal::detail( $row ) ), current( Journal::detail( $row ) ) ) );
		$this->assertSame( array( '291', 'Gives the rights of an administrator', 0 ), array( Journal::detail( $row )[''], Events::warning( $row ), strpos( $row['subject'], 'subscriber, ' ) ) );
	}

	public function test_nobody_is_looked_up_while_wordpress_finds_out_who_the_user_is() {
		$GLOBALS['th_filters'] = array( 'determine_current_user' );
		Logins::failed( 'root' ); // A plugin checks a password there.
		$this->assertSame( array( 'login_failed', 'root', '' ), self::seen()[0] );
		self::give( 2, array( 'author' => true ) ); // Or changes what it knows about somebody.
		$this->assertSame( array( 'role_changed', '', 'sue' ), self::seen()[1] );
		$GLOBALS['current_user'] = $this->admin;
		self::give( 2, array( 'subscriber' => true, 'publish_pages' => true ) );
		Recorder::user_deleted( 2 );
		$this->assertSame( array( 'user_deleted', 'root', 'sue' ), self::seen()[2] );
	}

	public function test_a_known_user_is_not_looked_up_again() {
		$GLOBALS['th_filters'] = array( 'another one' ); // So that asking fails.
		Logins::failed( 'sue' );
		self::password( $this->admin );
		Logins::logged_in( 'root', $this->admin );
		$this->assertSame( array( array( 'login_failed', 'sue', '' ), array( 'login', 'root', '' ) ), self::seen() );
	}

	public function test_a_theme_is_one_entry() {
		Recorder::option_updated( 'template', 'old', 'parent' );
		Recorder::option_updated( 'stylesheet', 'old', 'child' );
		Recorder::finish();
		$this->assertSame( array( array( 'theme_switched', 'root', 'child' ) ), self::seen() );
		Recorder::option_updated( 'template', 'parent', 'evil' );
		Recorder::finish();
		$this->assertSame( array( 'theme_switched', 'root', 'evil' ), self::seen()[1] );
	}

	public function test_settings_of_towerhound_are_recorded_when_they_change() {
		Settings::update( array( 'firewall_enabled' => true ) );
		$this->assertSame( array(), self::seen() );
		Settings::update( array( 'firewall_enabled' => false, 'allowlist_ips' => array( '192.0.2.7' ) ) );
		$this->assertSame( array( 'firewall_enabled', 'allowlist_ips' ), array_column( self::seen(), 2 ) );
		$this->assertSame( array( 'from' => '(0)', 'to' => '(1)' ), Journal::detail( self::last() ) );
	}

	public function test_what_the_panel_does_names_the_panel_and_nobody_else() {
		Journal::for_panel( function () { Recorder::own_setting( 'allowlist_ips' ); } );
		$this->assertSame( array( 'panel', '', 0, '' ), array( self::last()['via'], self::last()['user_name'], self::last()['user_id'], self::last()['ip'] ) );
		Recorder::own_setting( 'allowlist_ips' );
		$this->assertSame( array( 'web', 'root' ), array( self::last()['via'], self::last()['user_name'] ) );
	}

	/* ---- Limits ---- */

	public function test_each_pool_has_a_limit_of_its_own() {
		$row = array( 'created_at' => time(), 'last_at' => time(), 'hits' => 1, 'event' => 'login', 'ip' => '', 'user_id' => 0, 'subject' => '' );
		foreach ( array( Journal::IMPORTANT => 20, Journal::VISITORS => Journal::MAX_ROWS[ Journal::VISITORS ] + 60 ) as $pool => $count ) {
			for ( $i = 0; $i < $count; $i++ ) {
				$GLOBALS['wpdb']->insert( 'wp_th_activity', array( 'pool' => $pool ) + $row );
			}
		}
		Journal::prune( time() - DAY_IN_SECONDS );
		$this->assertSame( array( Journal::IMPORTANT => 20, Journal::VISITORS => Journal::MAX_ROWS[ Journal::VISITORS ] ), array_count_values( array_column( $GLOBALS['wpdb']->rows, 'pool' ) ) );
	}

	public function test_only_administrators_write_to_the_important_pool() {
		$author = new \WP_User( 3, array( 'author' ) );

		$author->user_login                       = 'al';
		$GLOBALS['th_users'][3]                   = $author;
		$GLOBALS['th_meta'][3]['wp_capabilities'] = array( array( 'author' => true ) );
		foreach ( array( $this->admin, $author, $this->sue ) as $user ) {
			self::password( $user );
			Logins::logged_in( $user->user_login, $user );
		}
		$this->assertSame( array( Journal::IMPORTANT, Journal::STAFF, Journal::VISITORS ), array_column( $GLOBALS['wpdb']->rows, 'pool' ) );
	}

	public function test_what_somebody_does_to_their_own_account_is_only_counted_after_a_while() {
		for ( $i = 0; $i < 100; $i++ ) { // Root is logged in.
			Recorder::app_password_added( 1, array( 'name' => "No. $i" ) );
			Recorder::app_password_deleted( 1, array( 'name' => "No. $i" ) );
			Logins::logged_in( 'root', $this->admin );
		}
		$count = array_count_values( array_column( self::seen(), 0 ) );
		$this->assertSame( array( Journal::MAX_OWN_PER_HOUR, 3 ), array( array_sum( $count ) - $count['more'], $count['more'] ) );
		$more = array_filter( $GLOBALS['wpdb']->rows, function ( $row ) { return 'more' === $row['event']; } );
		$this->assertSame( array( 'user', 'user', 'login' ), array_values( array_column( $more, 'kind' ) ) );
		$this->assertSame( 300 - Journal::MAX_OWN_PER_HOUR, array_sum( array_column( $more, 'hits' ) ) );
		$this->assertSame( array( 'Only counted, because it happened so often: Added an application password for root', 'root', '' ), array( Events::title( reset( $more ) ), reset( $more )['user_name'], reset( $more )['ip'] ) );
		$this->assertSame( array( array( '', '', '' ), array( '', '', '' ) ), array( array_values( array_column( $more, 'detail' ) ), array_values( array_column( $more, 'user_agent' ) ) ) );
		Recorder::app_password_added( 2, array( 'name' => 'Phone' ) ); // Somebody else has their own limit.
		Recorder::own_setting( 'allowlist_ips' );
		self::give( 1, array() );
		$this->assertSame( array( 'app_password_added', 'towerhound_changed', 'role_changed' ), array_slice( array_column( self::seen(), 0 ), -3 ) );
	}

	public function test_what_an_administrator_does_to_others_is_not_limited() {
		for ( $i = 0; $i < 100; $i++ ) {
			Recorder::app_password_added( 2, array( 'name' => "No. $i" ) );
		}
		$this->assertCount( 100, self::seen() );
		Logins::logged_in( 'root', $this->admin );
		$this->assertSame( 'login_other', self::last()['event'] );
	}

	public function test_waiting_for_the_code_from_many_addresses_is_only_counted() {
		$this->needs_code();
		for ( $i = 0; $i < 50; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '10.0.0.' . $i;
			$this->wait( "token $i" );
		}
		$this->assertSame( array( 'login_waiting' => Journal::MAX_KNOWN_PER_HOUR, 'more' => 1 ), array_count_values( array_column( self::seen(), 0 ) ) );
		$this->assertSame( array( 50 - Journal::MAX_KNOWN_PER_HOUR, 'failed', 'Somebody knows the password' ), array( self::last()['hits'], self::last()['kind'], Events::warning( self::last() ) ) );
		Logins::completed( $this->admin, self::session( 'token 49' ) ); // Has no entry, so it gets one now.
		$this->assertSame( array( 'login', '10.0.0.49' ), array( self::last()['event'], self::last()['ip'] ) );
		for ( $i = 0; $i < 50; $i++ ) { // Completing each one is no way around the limit for logins.
			$this->wait( 'next' );
			Logins::completed( $this->admin, self::session( 'next' ) );
		}
		$this->assertLessThanOrEqual( Journal::MAX_OWN_PER_HOUR + Journal::MAX_KNOWN_PER_HOUR + 2, count( self::seen() ) );
	}

	public function test_a_wave_of_wrong_passwords_does_not_hide_a_right_one() {
		for ( $i = 0; $i < Journal::MAX_FAILED_PER_HOUR + 1; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '10.0.' . (int) ( $i / 250 ) . '.' . ( $i % 250 );
			Logins::failed( 'root' );
		}
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		Logins::failed( 'root', new \WP_Error( 'towerhound_code' ) );
		Logins::failed( 'root', new \WP_Error( 'towerhound_code' ) );
		$this->assertSame( array( 'code_failed', '203.0.113.9', 2, Journal::IMPORTANT ), array( self::last()['event'], self::last()['ip'], self::last()['hits'], self::last()['pool'] ) );
	}

	/** @dataProvider steps_of_ids */
	public function test_a_pool_is_trimmed_during_the_day_however_the_database_counts( $step, $first ) {
		$GLOBALS['wpdb']->step      = $step;
		$GLOBALS['wpdb']->insert_id = $first - $step;
		$row                        = array( 'created_at' => 1, 'last_at' => time(), 'hits' => 1, 'event' => 'x', 'kind' => 'login', 'ip' => '', 'user_id' => 0, 'subject' => '', 'pool' => Journal::STAFF );
		for ( $i = 0; $i < Journal::MAX_ROWS[ Journal::STAFF ]; $i++ ) {
			$GLOBALS['wpdb']->insert( 'wp_th_activity', $row );
		}
		$most = 0;
		for ( $i = 0; $i < 1000; $i++ ) {
			Journal::add( 'login', array( 'pool' => Journal::STAFF ) );
			$most = max( $most, count( $GLOBALS['wpdb']->rows ) );
		}
		$this->assertLessThan( Journal::MAX_ROWS[ Journal::STAFF ] + 10 * Journal::CHECK_EVERY, $most );
	}

	public static function steps_of_ids() {
		return array( array( 1, 1 ), array( 2, 1 ), array( 3, 2 ), array( 10, 2 ), array( 50, 7 ), array( 100, 1 ) );
	}

	public function test_characters_that_the_table_cannot_hold_keep_nobody_out() {
		$_SERVER['HTTP_USER_AGENT'] = "Br\u{00F6}wser \u{1F600}";

		$GLOBALS['wpdb']->refuses = '/[\x{10000}-\x{10FFFF}]/u';
		Logins::failed( 'root' );
		$this->assertSame( array( 1, "Br\u{00F6}wser ?" ), array( count( self::seen() ), self::last()['user_agent'] ) );
		$GLOBALS['wpdb']->refuses = '/[^\x00-\x7F]/';
		Logins::failed( 'sue' );
		$this->assertSame( array( 2, 'Br??wser ?' ), array( count( self::seen() ), str_replace( '????', '?', self::last()['user_agent'] ) ) );
		$GLOBALS['wpdb']->refuses = '/./'; // Not there at all.
		$this->assertSame( 0, Journal::add( 'login' ) );
	}

	public function test_a_scheduled_task_has_the_address_of_who_started_it() {
		define( 'DOING_CRON', true );
		Recorder::own_setting( 'allowlist_ips' );
		$this->assertSame( array( 'cron', '192.0.2.1' ), array( self::last()['via'], self::last()['ip'] ) );
	}

	public function test_old_entries_are_deleted() {
		Logins::failed( 'root' );
		Recorder::own_setting( 'allowlist_ips' );
		$GLOBALS['wpdb']->rows[1]['last_at'] = time() - 31 * DAY_IN_SECONDS;
		Journal::prune( time() - 30 * DAY_IN_SECONDS );
		$this->assertSame( array( 'towerhound_changed' ), array_column( self::seen(), 0 ) );
	}

	public function test_every_event_has_a_kind_that_can_be_listed() {
		$this->assertSame( array(), array_diff( Journal::EVENTS, Journal::KINDS ) );
	}

	/* ---- It stays on the site ---- */

	public function test_nothing_that_talks_to_the_panel_reads_the_log() {
		foreach ( glob( dirname( __DIR__, 2 ) . '/src/Connect/*.php' ) as $file ) {
			$code = str_replace( array( 'use TowerHound\\Activity\\Journal;', 'Journal::for_panel(' ), '', file_get_contents( $file ) ); // Only names the actor.
			$this->assertDoesNotMatchRegularExpression( '/Activity\\\\|Journal|Sessions::|[\'"]activity[\'"]|th_activity/', $code, basename( $file ) );
		}
	}

	/* ---- Sessions ---- */

	public function test_only_sessions_that_let_somebody_in_are_listed() {
		$session = array( 'expiration' => time() + 60, 'login' => 5, 'ip' => '127.0.0.1', 'ua' => 'Browser' );
		$stored  = array(
			$session,
			array( 'expiration' => time() - 1 ) + $session,
			array( Logins::ADDRESS => '192.0.2.9' ) + $session,
			'broken',
		);
		$this->assertSame( array( '127.0.0.1', '192.0.2.9' ), array_column( Sessions::of_user( $this->admin, $stored ), 'ip' ) );
		$this->assertSame( array( '192.0.2.9' ), array_column( Sessions::of_user( $this->admin, $stored, '192.0.2' ), 'ip' ) );
		$this->assertSame( array(), Sessions::of_user( $this->admin, false ) );
		$this->needs_code();
		$this->assertSame( array(), Sessions::of_user( $this->admin, array( array( TwoFactorGate::LOGIN => time() ) + $session ) ) );
		$this->assertCount( 1, Sessions::of_user( $this->sue, array( $session ) ) );
	}
}

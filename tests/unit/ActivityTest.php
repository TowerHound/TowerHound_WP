<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Activity\Journal;
use TowerHound\Activity\Logins;
use TowerHound\Activity\Recorder;
use TowerHound\Activity\Sessions;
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
		self::password( $this->admin );
		Logins::logged_in( 'root', $this->admin );
		$this->assertSame( array( array( 'login_waiting', 'root', '' ) ), self::seen() );
		$this->assertSame( 'failed', self::last()['kind'] );
		Logins::completed( $this->admin );
		$this->assertSame( array( array( 'login', 'root', '' ) ), self::seen() );
		$this->assertSame( 'login', self::last()['kind'] );
	}

	public function test_the_code_does_not_hide_that_somebody_else_has_the_password() {
		$this->needs_code();
		self::password( $this->admin );
		$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
		Logins::logged_in( 'root', $this->admin );
		$_SERVER['REMOTE_ADDR'] = '192.0.2.1';
		Logins::completed( $this->admin );
		$this->assertSame( array( array( 'login_waiting', 'root', '' ), array( 'login', 'root', '' ) ), self::seen() );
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

	public function test_changing_a_role_is_one_entry_however_wordpress_reports_it() {
		$this->sue->roles = array( 'administrator' ); // WordPress has changed it when it reports.
		Recorder::role_removed( 2, 'subscriber' );
		Recorder::role_added( 2, 'administrator' );
		Recorder::role_set( 2, 'administrator', array( 'subscriber' ) );
		$this->assertSame( array( array( 'role_changed', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'from' => 'subscriber', 'to' => 'administrator' ), Journal::detail( self::last() ) );
	}

	public function test_saving_the_same_role_is_no_change() {
		Recorder::role_removed( 2, 'subscriber' );
		$this->sue->roles = array();
		Recorder::role_removed( 2, 'subscriber' );
		$this->sue->roles = array( 'subscriber' );
		Recorder::role_set( 2, 'subscriber', array( 'subscriber' ) );
		$this->assertSame( array(), self::seen() );
	}

	public function test_losing_rights_is_kept_as_long_as_what_people_with_rights_do() {
		Recorder::role_set( 2, 'subscriber', array( 'administrator' ) );
		$this->assertSame( Journal::IMPORTANT, self::last()['pool'] );
		Recorder::user_deleted( 2 );
		$this->assertSame( Journal::VISITORS, self::last()['pool'] );
	}

	public function test_a_new_user_is_one_entry() {
		Recorder::role_set( 2, 'subscriber', array() );
		Recorder::user_created( 2 );
		$this->assertSame( array( array( 'user_created', 'root', 'sue' ) ), self::seen() );
		$this->assertSame( array( 'to' => 'subscriber' ), Journal::detail( self::last() ) );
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

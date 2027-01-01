<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Login\Totp;
use TowerHound\Login\TwoFactor;
use TowerHound\Login\TwoFactorAccount;
use TowerHound\Login\TwoFactorGate;
use TowerHound\Support\Settings;

/**
 * Who needs a second step, which codes are right, and what a session is worth without one.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class TwoFactorTest extends TestCase {

	const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

	private $admin;
	private $author;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/two-factor-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Store_Database();
		$this->admin           = new \WP_User( 1, array( 'administrator' ) );
		$this->author          = new \WP_User( 2, array( 'author' ) );
		$GLOBALS['th_users']   = array( 1 => $this->admin, 2 => $this->author );
	}

	private static function code( $steps = 0 ) {
		return Totp::code( self::SECRET, Totp::step( time() ) + $steps );
	}

	/** Opens a page with a session and returns who is logged in there. */
	private static function visit( $id, $token ) {
		TwoFactorGate::remember_cookie( array( 'token' => $token ), $GLOBALS['th_users'][ $id ] );
		return TwoFactorGate::current_user( $id );
	}

	private static function session( $id, array $more = array() ) {
		\WP_Session_Tokens::$sessions[ $id ]['t'] = $more + array( 'login' => time() - 60, TwoFactorGate::LOGIN => time() - 60, 'expiration' => time() + 2 * DAY_IN_SECONDS );
	}

	/* ---- Codes ---- */

	public function test_nobody_is_concerned_until_somebody_sets_it_up() {
		$this->assertSame( array(), Settings::boot()['two_factor'] );
		$this->assertFalse( TwoFactor::concerns( $this->admin ) );
		TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertTrue( TwoFactor::concerns( $this->admin ) );
		$this->assertFalse( TwoFactor::concerns( $this->author ) );
	}

	public function test_a_code_of_the_app_works_once_and_older_ones_not_after_it() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, '' ) );
		$code = self::code();
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, substr( $code, 0, 3 ) . ' ' . substr( $code, 3 ) ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, $code ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, self::code( -1 ) ) );
	}

	public function test_the_code_of_the_set_up_is_used_up() {
		TwoFactor::enable( 1, self::SECRET, Totp::step( time() ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, self::code() ) );
	}

	public function test_a_clock_that_was_wrong_does_not_lock_out_for_good() {
		TwoFactor::enable( 1, self::SECRET, Totp::step( time() ) + 100000 );
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, self::code() ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, self::code() ) );
	}

	public function test_a_backup_code_works_once() {
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertCount( 10, array_unique( $codes ) );
		$this->assertStringNotContainsString( str_replace( '-', '', $codes[0] ), json_encode( $GLOBALS['th_meta'] ) );
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, ' ' . strtolower( str_replace( '-', ' ', $codes[3] ) ) ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, $codes[3] ) );
		$this->assertSame( 9, TwoFactor::backup_codes_left( 1 ) );
		TwoFactor::new_backup_codes( 1 );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, $codes[4] ) );
		$this->assertSame( 10, TwoFactor::backup_codes_left( 1 ) );
	}

	public function test_codes_of_somebody_else_do_not_work() {
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		TwoFactor::enable( 2, Totp::new_secret(), 1 );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 2, $codes[0] ) );
		$this->assertSame( 10, TwoFactor::backup_codes_left( 1 ) );
	}

	public function test_guessing_ends_after_twenty_codes_but_a_backup_code_still_works() {
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		$right = array( self::code( -1 ), self::code(), self::code( 1 ), self::code( 2 ) );
		$wrong = array_values( array_diff( array( '000000', '000001', '000002', '000003', '000004' ), $right ) )[0];
		for ( $i = 0; $i < TwoFactor::MAX_TRIES; $i++ ) {
			$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, $wrong ) );
		}
		$this->assertSame( TwoFactor::WAIT, TwoFactor::check( 1, self::code() ) );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, 'AAAA-AAAA-AAAA' ) );
		$this->assertSame( TwoFactor::WAIT, TwoFactor::check( 1, self::code() ) );
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, $codes[0] ) );
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, self::code() ) );
	}

	public function test_a_reset_leaves_nothing() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		TwoFactor::check( 1, '000000' );
		TwoFactor::reset( 1 );
		$this->assertSame( array(), array_filter( $GLOBALS['th_meta'][1] ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->store );
		$this->assertSame( TwoFactor::WRONG, TwoFactor::check( 1, self::code() ) );
	}

	/* ---- Roles ---- */

	public function test_a_role_can_need_it() {
		Settings::update( array( 'two_factor_roles' => array( 'administrator', array( 'x' ), 'administrator' ) ) );
		$this->assertSame( array( 'administrator' ), Settings::boot()['two_factor'] );
		$this->assertTrue( TwoFactor::concerns( $this->admin ) );
		$this->assertFalse( TwoFactor::concerns( $this->author ) );
		// There is no network here, so nobody is its administrator.
		$this->assertFalse( TwoFactor::is_required( $this->admin, array( TwoFactor::NETWORK_ADMIN ) ) );
	}

	public function test_wp_config_suspends_it_for_everybody() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		Settings::update( array( 'two_factor_roles' => array( 'author' ) ) );
		define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true );
		$this->assertFalse( TwoFactor::concerns( $this->admin ) );
		$this->assertFalse( TwoFactor::concerns( $this->author ) );
		TwoFactorGate::register();
		$this->assertSame( array(), $GLOBALS['th_hooks'] );
	}

	/* ---- Sessions ---- */

	public function test_a_session_counts_only_with_the_mark_of_this_second_factor() {
		self::session( 1 );
		$this->assertSame( 1, self::visit( 1, 't' ) );
		TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertFalse( self::visit( 1, 't' ) );
		$this->assertSame( 't', TwoFactorGate::waiting()['token'] );
		foreach ( array( true, 0, TwoFactor::since( 1 ) - 1 ) as $mark ) { // Not the one of an earlier second factor either.
			self::session( 1, array( TwoFactorGate::MARK => $mark ) );
			$this->assertFalse( self::visit( 1, 't' ) );
		}
		self::session( 1, array( TwoFactorGate::MARK => TwoFactor::since( 1 ) ) );
		$this->assertSame( 1, self::visit( 1, 't' ) );
		$this->assertNull( TwoFactorGate::waiting() );
	}

	public function test_a_mark_without_a_second_factor_is_worth_nothing() {
		Settings::update( array( 'two_factor_roles' => array( 'administrator' ) ) );
		self::session( 1, array( TwoFactorGate::MARK => 0 ) );
		$this->assertFalse( self::visit( 1, 't' ) );
	}

	public function test_a_login_waits_for_half_an_hour() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		self::session( 1, array( TwoFactorGate::LOGIN => time() - TwoFactorGate::PATIENCE - 1 ) ); // However new the session is.
		$this->assertFalse( self::visit( 1, 't' ) );
		$this->assertNull( TwoFactorGate::waiting() );
		$this->assertSame( array(), \WP_Session_Tokens::$sessions[1] );
	}

	public function test_a_session_from_before_it_was_needed_does_not_wait() {
		$this->assertSame( array(), TwoFactorGate::mark_session( array(), 1 ) );
		\WP_Session_Tokens::$sessions[1]['t'] = array( 'login' => time() );
		Settings::update( array( 'two_factor_roles' => array( 'administrator' ) ) );
		$this->assertFalse( self::visit( 1, 't' ) );
		$this->assertNull( TwoFactorGate::waiting() );
		$this->assertSame( array(), \WP_Session_Tokens::$sessions[1] );
		// Whoever logs in by something else than a cookie in the same request gets a new start.
		$this->assertEqualsWithDelta( time(), TwoFactorGate::mark_session( array(), 1 )[ TwoFactorGate::LOGIN ], 2 );
	}

	public function test_a_cookie_does_not_renew_the_time_of_the_login() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		$login = time() - 1000;
		self::session( 1, array( TwoFactorGate::LOGIN => $login ) );
		TwoFactorGate::remember_cookie( array( 'token' => 't' ), $this->admin );
		foreach ( array( '', '0' ) as $empty ) { // WordPress takes both for empty and looks for a cookie.
			TwoFactorGate::remember_signon( false );
			TwoFactorGate::authenticate( $this->admin, $empty, $empty );
			$this->assertSame( array( TwoFactorGate::LOGIN => $login ), TwoFactorGate::mark_session( array(), 1 ) );
		}
		unset( \WP_Session_Tokens::$sessions[1]['t'][ TwoFactorGate::LOGIN ] );
		$this->assertSame( array(), TwoFactorGate::mark_session( array(), 1 ) );
		// The password does.
		TwoFactorGate::remember_signon( false );
		TwoFactorGate::authenticate( $this->admin, 'root', 'x' );
		$this->assertEqualsWithDelta( time(), TwoFactorGate::mark_session( array(), 1 )[ TwoFactorGate::LOGIN ], 2 );
	}

	public function test_other_plugins_do_not_show_the_meta() {
		foreach ( array( TwoFactor::META, TwoFactor::META_STEP, TwoFactor::META_BACKUP ) as $key ) {
			$this->assertSame( '_', $key[0] ); // See is_protected_meta().
		}
	}

	public function test_who_is_logged_in_by_something_else_than_a_cookie_is_left_alone() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertSame( 1, TwoFactorGate::current_user( 1 ) ); // An application password.
		$this->assertFalse( TwoFactorGate::current_user( false ) );
		// The cookie of one account says nothing about another.
		TwoFactorGate::remember_cookie( array( 'token' => 't' ), $this->admin );
		$this->assertSame( 2, TwoFactorGate::current_user( 2 ) );
	}

	public function test_the_second_step_replaces_the_session() {
		TwoFactor::enable( 1, self::SECRET, 1 );
		self::session( 1, array( 'expiration' => time() + 14 * DAY_IN_SECONDS ) );
		\WP_Session_Tokens::$sessions[1]['other'] = array( 'login' => 1 );
		self::visit( 1, 't' );
		$this->assertArrayNotHasKey( TwoFactorGate::MARK, TwoFactorGate::mark_session( array(), 1 ) );
		TwoFactorGate::complete( $this->admin );
		$this->assertSame( array( 1, true ), $GLOBALS['th_cookie'] ); // Still remembered.
		$this->assertSame( 'cookie of the new session', $_COOKIE[ LOGGED_IN_COOKIE ] ); // The nonces of the page that follows belong to it.
		$this->assertSame( array( 'other', 'new' ), array_keys( \WP_Session_Tokens::$sessions[1] ) );
		$this->assertSame( 1, self::visit( 1, 'new' ) );
		// What WordPress makes later in the same request, such as after a new password, is marked as well. That of others is not.
		$this->assertArrayHasKey( TwoFactorGate::MARK, TwoFactorGate::mark_session( array(), 1 ) );
		$this->assertSame( array(), TwoFactorGate::mark_session( array(), 2 ) );

		TwoFactorGate::complete( $this->admin, true );
		$this->assertSame( array( 'new' ), array_keys( \WP_Session_Tokens::$sessions[1] ) );
	}

	/* ---- The own account ---- */

	/** Sends a form of the page on which users set up and change their second factor. */
	private function send( array $post, $is_waiting = false ) {
		$GLOBALS['th_token'] = 't';
		$_POST = $post + array( '_wpnonce' => 'nonce-' . TwoFactorAccount::NONCE );
		return TwoFactorAccount::handle( $this->admin, $is_waiting );
	}

	/** Opens that page. */
	private function open( $is_waiting = false ) {
		$_POST               = array();
		$GLOBALS['th_token'] = 't';
		return TwoFactorAccount::handle( $this->admin, $is_waiting );
	}

	private static function password_was_confirmed() {
		$GLOBALS['wpdb']->store[ 'confirm_' . md5( '1|t' ) ] = '1';
	}

	public function test_setting_it_up_takes_a_nonce_the_password_and_a_code() {
		self::session( 1 );
		$page = $this->open();
		$this->assertSame( array( 'set_up', true, null ), array( $page['page'], $page['asks_password'], $page['error'] ) );
		$code = array( 'task' => 'set_up', 'code' => Totp::code( $page['secret'], Totp::step( time() ) ) );

		$this->assertSame( 'towerhound_expired', $this->send( array( '_wpnonce' => 'other' ) + $code )['error']->get_error_code() );
		$this->assertSame( 'towerhound_password', $this->send( $code )['error']->get_error_code() );
		self::password_was_confirmed();
		$this->assertSame( 'towerhound_code', $this->send( array( 'code' => '000000' ) + $code )['error']->get_error_code() );
		$this->assertSame( 0, TwoFactor::since( 1 ) );

		$page = $this->send( $code );
		$this->assertSame( array( 'codes', 10 ), array( $page['page'], count( $page['codes'] ) ) );
		$this->assertGreaterThan( 0, TwoFactor::since( 1 ) );
		$this->assertSame( array( 'new' ), array_keys( \WP_Session_Tokens::$sessions[1] ) ); // All logins from before have ended.
	}

	public function test_a_login_that_waits_sets_it_up_without_the_password() {
		self::session( 1 );
		$page = $this->open( true );
		$this->assertFalse( $page['asks_password'] );
		$this->assertSame( 'codes', $this->send( array( 'task' => 'set_up', 'code' => Totp::code( $page['secret'], Totp::step( time() ) ) ), true )['page'] );
	}

	public function test_it_is_not_set_up_without_a_session() {
		$page = $this->open();
		$this->assertSame( array( 'unknown', '' ), array( $page['page'], $page['secret'] ) );
	}

	public function test_every_change_takes_a_code() {
		self::session( 1 );
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		$since = TwoFactor::since( 1 );
		self::password_was_confirmed(); // Is not enough.
		$this->assertSame( 'change', $this->open()['page'] );
		foreach ( array( 'codes', 'move', 'off' ) as $task ) {
			$page = $this->send( array( 'task' => $task, 'code' => '000000' ) );
			$this->assertSame( array( 'change', 'towerhound_code' ), array( $page['page'], $page['error']->get_error_code() ), $task );
		}
		$this->assertSame( 'change', $this->send( array( 'task' => 'set_up', 'code' => self::code() ) )['page'] ); // Nothing to set up.
		$this->assertSame( array( $since, 10 ), array( TwoFactor::since( 1 ), TwoFactor::backup_codes_left( 1 ) ) );

		$page = $this->send( array( 'task' => 'codes', 'code' => $codes[0] ) );
		$this->assertSame( array( 'codes', 10 ), array( $page['page'], count( $page['codes'] ) ) );
		$this->assertSame( 'towerhound_code', $this->send( array( 'task' => 'off', 'code' => $codes[1] ) )['error']->get_error_code() ); // An old one.
		$this->assertSame( 'off', $this->send( array( 'task' => 'off', 'code' => $page['codes'][0] ) )['page'] );
		$this->assertSame( 0, TwoFactor::since( 1 ) );
	}

	public function test_another_phone_replaces_the_old_one_only_with_a_code_of_its_own() {
		self::session( 1 );
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertSame( 'moving', $this->send( array( 'task' => 'move', 'code' => $codes[0] ) )['page'] );
		$page = $this->open();
		$this->assertSame( array( 'set_up', true, false ), array( $page['page'], $page['is_moving'], $page['asks_password'] ) );
		$this->assertSame( 'towerhound_code', $this->send( array( 'task' => 'set_up', 'code' => self::code() ) )['error']->get_error_code() ); // Of the old phone.
		$this->assertSame( 'kept', $this->send( array( 'task' => 'keep' ) )['page'] );
		$this->assertSame( 'change', $this->open()['page'] );
		$this->assertSame( TwoFactor::RIGHT, TwoFactor::check( 1, self::code() ) );
	}

	public function test_who_needs_it_cannot_switch_it_off() {
		Settings::update( array( 'two_factor_roles' => array( 'administrator' ) ) );
		self::session( 1 );
		$codes = TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertSame( array( 'change', 10 ), array( $this->send( array( 'task' => 'off', 'code' => $codes[0] ) )['page'], TwoFactor::backup_codes_left( 1 ) ) ); // The code is not even used.
	}

	/* ---- Passwords ---- */

	public function test_a_password_counts_only_where_a_session_follows() {
		$this->assertSame( $this->admin, TwoFactorGate::authenticate( $this->admin ) );
		TwoFactor::enable( 1, self::SECRET, 1 );
		$this->assertSame( $this->author, TwoFactorGate::authenticate( $this->author ) );
		$this->assertNull( TwoFactorGate::authenticate( null ) );

		$this->assertSame( 'towerhound_two_factor', TwoFactorGate::authenticate( $this->admin )->get_error_code() );
		$this->assertTrue( TwoFactorGate::was_refused() ); // So it does not count as a wrong password,
		$this->assertFalse( TwoFactorGate::was_refused() ); // but the next one does.
		TwoFactorGate::authenticate( $this->admin );
		TwoFactorGate::authenticate( null );
		$this->assertFalse( TwoFactorGate::was_refused() );

		$this->assertTrue( TwoFactorGate::remember_signon( true ) );
		$this->assertSame( $this->admin, TwoFactorGate::authenticate( $this->admin ) );
		$this->assertInstanceOf( \WP_Error::class, TwoFactorGate::authenticate( $this->admin ) ); // Only the one that wp_signon() checks.
	}

	public function interfaces() {
		return array( array( 'XMLRPC_REQUEST' ), array( 'REST_REQUEST' ) );
	}

	/**
	 * @dataProvider interfaces
	 */
	public function test_over_an_interface_only_an_application_password_counts( $name ) {
		TwoFactor::enable( 1, self::SECRET, 1 );
		TwoFactor::enable( 2, self::SECRET, 1 );
		define( $name, true );
		TwoFactorGate::remember_signon( false );
		$this->assertInstanceOf( \WP_Error::class, TwoFactorGate::authenticate( $this->admin ) );
		TwoFactorGate::remember_application( $this->admin );
		$this->assertSame( $this->admin, TwoFactorGate::authenticate( $this->admin ) );
		$this->assertInstanceOf( \WP_Error::class, TwoFactorGate::authenticate( $this->author ) );
	}
}

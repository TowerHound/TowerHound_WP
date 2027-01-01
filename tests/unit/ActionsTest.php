<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Actions;

/**
 * Every action that changes something is refused without the capability and without a valid nonce, and nothing runs
 * before that: the tests have no database, so an action that got further would fail with an error.
 */
final class ActionsTest extends TestCase {

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		$GLOBALS['th_test'] = array(
			'hooks' => array(),
			'hook'  => '',
			'ajax'  => true,
			'can'   => true,
			'nonce' => false,
			'asked' => array(),
		);
		$_POST              = array(
			'id'  => '7',
			'ip'  => '192.0.2.7',
			'key' => 'a7',
		);
	}

	protected function tearDown(): void {
		$_POST = array();
	}

	public function actions() {
		return array(
			'save_settings'  => array( 'save_settings', 'towerhound_settings' ),
			'finding_status' => array( 'finding_status', 'towerhound_finding_7' ),
			'recheck'        => array( 'recheck', 'towerhound_finding_7' ),
			'scan_start'     => array( 'scan_start', 'towerhound_scan_start' ),
			'scan_cancel'    => array( 'scan_cancel', 'towerhound_scan_cancel' ),
			'allow_ip'       => array( 'allow_ip', 'towerhound_allow_192.0.2.7' ),
			'block_ip'       => array( 'block_ip', 'towerhound_block_ip' ),
			'unblock_ip'     => array( 'unblock_ip', 'towerhound_unblock_192.0.2.7' ),
			'add_exception'  => array( 'add_exception', 'towerhound_add_exception_7' ),
			'remove_exception' => array( 'remove_exception', 'towerhound_remove_exception_a7' ),
			'clear_log'      => array( 'clear_log', 'towerhound_clear_log' ),
			'unlock'         => array( 'unlock', 'towerhound_unlock_7' ),
			'early_on'       => array( 'early_on', 'towerhound_early' ),
			'early_off'      => array( 'early_off', 'towerhound_early' ),
			'fix_file'       => array( 'fix_file', 'towerhound_fix_7' ),
			'restore_file'   => array( 'restore_file', 'towerhound_restore_7' ),
			'connect_email'  => array( 'connect_email', 'towerhound_connect' ),
			'connect_key'    => array( 'connect_key', 'towerhound_connect' ),
			'connect_check'  => array( 'connect_check', 'towerhound_connect' ),
			'change_key'     => array( 'change_key', 'towerhound_connect' ),
			'disconnect'     => array( 'disconnect', 'towerhound_connect' ),
			'ignore_vulnerability' => array( 'ignore_vulnerability', 'towerhound_vulnerability' ),
			'uploads_on'     => array( 'uploads_on', 'towerhound_uploads' ),
			'uploads_off'    => array( 'uploads_off', 'towerhound_uploads' ),
			'uploads_check'  => array( 'uploads_check', 'towerhound_uploads' ),
			'attack_statistics' => array( 'attack_statistics', 'towerhound_connect' ),
			'two_factor_roles' => array( 'two_factor_roles', 'towerhound_two_factor' ),
			'two_factor_reset' => array( 'two_factor_reset', 'towerhound_two_factor_reset_7' ),
		);
	}

	public function test_the_list_of_actions_is_complete() {
		$this->assertSame( Actions::CHANGES, array_keys( $this->actions() ) );
	}

	/**
	 * @dataProvider actions
	 */
	public function test_works_with_and_without_javascript_for_logged_in_users_only( $action ) {
		Actions::register();
		$hooks = $GLOBALS['th_test']['hooks'];
		$this->assertContains( 'admin_post_towerhound_' . $action, $hooks );
		$this->assertContains( 'wp_ajax_towerhound_' . $action, $hooks );
		$this->assertSame( array(), preg_grep( '/nopriv/', $hooks ) );
	}

	/**
	 * @dataProvider actions
	 */
	public function test_ajax_is_refused_without_the_capability( $action ) {
		$GLOBALS['th_test']['can']   = false;
		$GLOBALS['th_test']['nonce'] = true;
		$this->assertSame( 'json 403', $this->run_action( 'wp_ajax_towerhound_' . $action ) );
	}

	/**
	 * @dataProvider actions
	 */
	public function test_ajax_is_refused_without_a_valid_nonce( $action, $nonce ) {
		$this->assertSame( 'json 403', $this->run_action( 'wp_ajax_towerhound_' . $action ) );
		$this->assertSame( array( $nonce ), $GLOBALS['th_test']['asked'] );
	}

	/**
	 * @dataProvider actions
	 */
	public function test_forms_are_refused_in_the_same_way( $action, $nonce ) {
		$GLOBALS['th_test']['ajax'] = false;
		$this->assertSame( 'referer', $this->run_action( 'admin_post_towerhound_' . $action ) );
		$this->assertSame( array( $nonce ), $GLOBALS['th_test']['asked'] );

		$GLOBALS['th_test']['can'] = false;
		$this->assertSame( 'die 403', $this->run_action( 'admin_post_towerhound_' . $action ) );
	}

	/**
	 * Runs an action up to the point where the request ends.
	 *
	 * @param string $hook Hook.
	 * @return string How the request ended.
	 */
	private function run_action( $hook ) {
		$GLOBALS['th_test']['hook'] = $hook;
		try {
			Actions::handle();
		} catch ( \TowerHound_Request_Ended $end ) {
			return $end->getMessage();
		}
		return 'not refused';
	}
}

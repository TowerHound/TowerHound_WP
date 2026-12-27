<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Verdict;

final class VerdictTest extends TestCase {

	/**
	 * @dataProvider cases
	 */
	public function test_verdict( $expected, $high, $other, $completed, $last_status, $running ) {
		$this->assertSame( $expected, Verdict::decide( $high, $other, $completed, $last_status, $running ) );
	}

	public function cases() {
		return array(
			'high findings come first'       => array( Verdict::HIGH, 1, 5, true, 'completed', false ),
			'high findings, failed scan'     => array( Verdict::HIGH, 1, 0, true, 'failed', false ),
			'other findings'                 => array( Verdict::CHECK, 0, 6, true, 'completed', false ),
			'nothing open'                   => array( Verdict::CLEAR, 0, 0, true, 'completed', false ),
			'nothing open, new scan running' => array( Verdict::CLEAR, 0, 0, true, 'completed', true ),
			'never scanned'                  => array( Verdict::NEVER, 0, 0, false, '', false ),
			'first scan running'             => array( Verdict::FIRST_RUN, 0, 0, false, '', true ),
			'first scan failed'              => array( Verdict::FAILED, 0, 0, false, 'failed', false ),
			'last scan failed'               => array( Verdict::FAILED, 0, 0, true, 'failed', false ),
			'last scan failed, findings'     => array( Verdict::FAILED, 0, 3, true, 'failed', false ),
			'last scan stopped'              => array( Verdict::STOPPED, 0, 0, true, 'cancelled', false ),
			'first scan stopped'             => array( Verdict::NEVER, 0, 0, false, 'cancelled', false ),
		);
	}

	public function test_a_vulnerable_version_comes_right_after_high_findings() {
		$this->assertSame( Verdict::HIGH, Verdict::decide( 1, 0, true, 'completed', false, 1 ) );
		$this->assertSame( Verdict::VULNERABLE, Verdict::decide( 0, 0, true, 'completed', false, 1 ) );
		$this->assertSame( Verdict::VULNERABLE, Verdict::decide( 0, 3, false, 'failed', true, 2 ) );
	}

	public function test_all_clear_needs_a_completed_last_scan() {
		foreach ( array( '', 'failed', 'cancelled' ) as $status ) {
			foreach ( array( true, false ) as $completed ) {
				foreach ( array( true, false ) as $running ) {
					$this->assertNotSame( Verdict::CLEAR, Verdict::decide( 0, 0, $completed, $status, $running ) );
				}
			}
		}
	}
}

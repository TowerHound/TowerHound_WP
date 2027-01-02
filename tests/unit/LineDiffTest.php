<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\LineDiff;

final class LineDiffTest extends TestCase {

	/**
	 * @dataProvider texts
	 */
	public function test_blocks( $original, $current, $expected ) {
		$this->assertSame( $expected, LineDiff::blocks( $original, $current ) );
	}

	public function texts() {
		return array(
			'equal'            => array( array( 'a', 'b' ), array( 'a', 'b' ), array() ),
			'empty'            => array( array(), array(), array() ),
			'added'            => array( array( 'a', 'b' ), array( 'a', 'x', 'b' ), array( array( 1, 0, 1, 1 ) ) ),
			'removed'          => array( array( 'a', 'x', 'b' ), array( 'a', 'b' ), array( array( 1, 1, 1, 0 ) ) ),
			'changed'          => array( array( 'a', 'b', 'c' ), array( 'a', 'x', 'c' ), array( array( 1, 1, 1, 1 ) ) ),
			'start and end'    => array( array( 'a', 'b' ), array( 'x', 'a', 'b', 'y' ), array( array( 0, 0, 0, 1 ), array( 2, 0, 3, 1 ) ) ),
			'same line twice'  => array( array( '}', '}', '}' ), array( '}', 'x', '}', 'y', '}' ), array( array( 1, 0, 1, 1 ), array( 2, 0, 3, 1 ) ) ),
			'numbers are text' => array( array( '1', '01' ), array( '01', '1' ), array( array( 0, 1, 0, 0 ), array( 2, 0, 1, 1 ) ) ),
		);
	}

	/**
	 * Whatever the texts are, the blocks turn one into the other, and what is between them is equal.
	 */
	public function test_blocks_are_right_for_random_texts() {
		mt_srand( 7 );
		for ( $run = 0; $run < 400; $run++ ) {
			$size     = $run % 4 ? mt_rand( 0, 30 ) : mt_rand( 200, 500 ); // The long ones are divided first.
			$words    = $run % 3 ? 2000 : 6;
			$original = array();
			for ( $i = 0; $i < $size; $i++ ) {
				$original[] = 'w' . mt_rand( 1, $words );
			}
			$current = $original;
			for ( $i = mt_rand( 0, 12 ); $i > 0; $i-- ) {
				array_splice( $current, mt_rand( 0, count( $current ) ), mt_rand( 0, 3 ), array_fill( 0, mt_rand( 1, 5 ), 'w' . mt_rand( 1, $words ) ) );
			}
			if ( 0 === $run % 7 ) {
				shuffle( $current );
			}
			$this->assert_right( $original, $current );
		}
	}

	private function assert_right( array $original, array $current ) {
		$result = array();
		$a      = 0;
		$b      = 0;
		foreach ( LineDiff::blocks( $original, $current ) as $block ) {
			$this->assertSame( $block[0] - $a, $block[2] - $b );
			$this->assertGreaterThan( 0, $block[1] + $block[3] );
			$result = array_merge( $result, array_slice( $original, $a, $block[0] - $a ), array_slice( $current, $block[2], $block[3] ) );
			$a      = $block[0] + $block[1];
			$b      = $block[2] + $block[3];
		}
		$this->assertSame( $current, array_merge( $result, array_slice( $original, $a ) ) );
	}

	public function test_changes_far_apart_in_a_long_text_stay_small() {
		$original = array();
		for ( $i = 0; $i < 20000; $i++ ) {
			$original[] = $i % 3 ? "line $i" : '}';
		}
		$current = $original;
		array_splice( $current, 15000, 0, array_fill( 0, 3000, 'eval( $x );' ) );
		array_splice( $current, 10, 1, array( 'changed' ) );
		$this->assertSame( array( array( 10, 1, 10, 1 ), array( 15000, 0, 15000, 3000 ) ), LineDiff::blocks( $original, $current ) );
	}

	public function test_texts_made_to_be_slow_are_not() {
		$start = microtime( true );
		// No line is unique, and nothing can be left out at the start or the end.
		$this->assert_right( array_merge( array( 'a' ), array_fill( 0, 50000, 'x' ), array( 'b' ) ), array_merge( array( 'c' ), array_fill( 0, 50000, 'y' ), array_fill( 0, 50000, 'x' ), array( 'd' ) ) );
		// Every step finds one line and leaves almost everything.
		$original = array();
		$current  = array();
		for ( $i = 0; $i < 20000; $i++ ) {
			$original[] = 'n' . $i;
			$current[]  = 'n' . ( $i ^ 1 );
		}
		$this->assert_right( array_merge( $original, $original ), array_merge( $current, $current ) );
		$this->assertLessThan( 20, microtime( true ) - $start );
	}

	/**
	 * PHP gives all of these lines the same place in an array, which makes 40,000 of them take more than ten seconds as keys.
	 */
	public function test_lines_with_the_same_hash_in_php_are_not_slow() {
		$lines = array();
		for ( $i = 0; $i < 40000; $i++ ) {
			$line = '';
			for ( $bit = 0; $bit < 16; $bit++ ) {
				$line .= $i >> $bit & 1 ? 'Ez' : 'FY';
			}
			$lines[] = $line;
		}
		$original = array_map( 'strval', range( 1, 300 ) );
		$start    = microtime( true );
		$this->assertSame( array( array( 0, 300, 0, 40000 ) ), LineDiff::blocks( $original, $lines ) );
		$this->assertLessThan( 2, microtime( true ) - $start );
	}
}

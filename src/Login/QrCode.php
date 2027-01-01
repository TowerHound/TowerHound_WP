<?php
/**
 * QR codes.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

defined( 'ABSPATH' ) || exit;

/**
 * Draws a text as a QR code (ISO/IEC 18004), so that the secret of an account never goes to a service that draws it.
 *
 * Only what this takes: bytes, error correction level M, and versions 1 to 20, which hold up to 666 bytes.
 */
final class QrCode {

	/** Error correction codewords per block for the versions from 1 on. */
	const CHECKS = array( 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26 );

	/** Number of blocks for the versions from 1 on. */
	const BLOCKS = array( 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16 );

	/** White modules around the code. */
	const MARGIN = 4;

	/**
	 * Modules: rows of true for dark, false for light, null for not drawn yet.
	 *
	 * @var array[]
	 */
	private $rows;

	/**
	 * The same size, true for modules that hold no data.
	 *
	 * @var array[]
	 */
	private $fixed;

	/**
	 * Modules per side.
	 *
	 * @var int
	 */
	private $size;

	/**
	 * Draws the code.
	 *
	 * @param int   $version Version.
	 * @param int[] $words   Codewords in the order in which they are drawn.
	 */
	private function __construct( $version, array $words ) {
		$this->size  = 17 + 4 * $version;
		$this->rows  = array_fill( 0, $this->size, array_fill( 0, $this->size, false ) );
		$this->fixed = $this->rows;
		$this->draw_patterns( $version );
		$this->draw_words( $words );

		$best  = null;
		$least = PHP_INT_MAX;
		$plain = $this->rows;
		for ( $mask = 0; $mask < 8; $mask++ ) {
			$this->rows = $plain;
			$this->mask( $mask );
			$this->draw_format( $mask );
			$penalty = $this->penalty();
			if ( $penalty < $least ) {
				$least = $penalty;
				$best  = $this->rows;
			}
		}
		$this->rows = $best;
	}

	/**
	 * Makes the code of a text.
	 *
	 * @param string $text Text.
	 * @return bool[][]|null Rows of modules, true for dark. Null when the text is too long.
	 */
	public static function modules( $text ) {
		$length = strlen( $text );
		foreach ( self::CHECKS as $i => $checks ) {
			$version = $i + 1;
			$room    = self::capacity( $version ) - $checks * self::BLOCKS[ $i ];
			$counter = $version < 10 ? 8 : 16;
			if ( 4 + $counter + 8 * $length > 8 * $room ) {
				continue;
			}
			$bits  = '0100' . str_pad( decbin( $length ), $counter, '0', STR_PAD_LEFT );
			$bits .= $length ? implode( '', array_map( array( __CLASS__, 'byte' ), str_split( $text ) ) ) : '';
			$bits .= str_repeat( '0', min( 4, 8 * $room - strlen( $bits ) ) );
			$bits .= str_repeat( '0', ( 8 - strlen( $bits ) % 8 ) % 8 );
			$data  = array_map( 'bindec', str_split( $bits, 8 ) );
			$free  = $room - count( $data );
			for ( $i = 0; $i < $free; $i++ ) {
				$data[] = 0 === $i % 2 ? 236 : 17;
			}
			$code = new self( $version, self::interleave( $data, self::BLOCKS[ $version - 1 ], $checks ) );
			return $code->rows;
		}
		return null;
	}

	/**
	 * Makes the code of a text as an image.
	 *
	 * @param string $text  Text.
	 * @param string $label What the image is, for people who do not see it.
	 * @return string SVG, empty when the text is too long.
	 */
	public static function svg( $text, $label ) {
		$rows = self::modules( $text );
		if ( null === $rows ) {
			return '';
		}
		$path = '';
		foreach ( $rows as $y => $row ) {
			foreach ( $row as $x => $dark ) {
				$path .= $dark ? 'M' . ( $x + self::MARGIN ) . ' ' . ( $y + self::MARGIN ) . 'h1v1h-1z' : '';
			}
		}
		$size = count( $rows ) + 2 * self::MARGIN;
		return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $size . ' ' . $size . '" role="img" aria-label="' . esc_attr( $label ) . '" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h' . $size . 'v' . $size . 'H0z"/><path fill="#000" d="' . $path . '"/></svg>';
	}

	/**
	 * Bits of a byte.
	 *
	 * @param string $letter Byte.
	 * @return string
	 */
	private static function byte( $letter ) {
		return str_pad( decbin( ord( $letter ) ), 8, '0', STR_PAD_LEFT );
	}

	/**
	 * Codewords that fit into a version.
	 *
	 * @param int $version Version.
	 * @return int
	 */
	private static function capacity( $version ) {
		$bits = ( 16 * $version + 128 ) * $version + 64;
		if ( $version >= 2 ) {
			$count = intdiv( $version, 7 ) + 2;
			$bits -= ( 25 * $count - 10 ) * $count - 55;
			$bits -= $version >= 7 ? 36 : 0;
		}
		return intdiv( $bits, 8 );
	}

	/**
	 * Splits the data into blocks, adds the error correction of each and mixes them.
	 *
	 * @param int[] $data   Data.
	 * @param int   $count  Number of blocks.
	 * @param int   $checks Error correction codewords per block.
	 * @return int[]
	 */
	private static function interleave( array $data, $count, $checks ) {
		$short   = intdiv( count( $data ), $count );
		$longer  = count( $data ) % $count; // So many blocks at the end have one more.
		$divisor = self::divisor( $checks );
		$blocks  = array();
		$rests   = array();
		$at      = 0;
		for ( $i = 0; $i < $count; $i++ ) {
			$length   = $short + ( $i >= $count - $longer ? 1 : 0 );
			$blocks[] = array_slice( $data, $at, $length );
			$rests[]  = self::remainder( $blocks[ $i ], $divisor );
			$at      += $length;
		}
		$words = array();
		for ( $i = 0; $i <= $short; $i++ ) {
			foreach ( $blocks as $block ) {
				if ( isset( $block[ $i ] ) ) {
					$words[] = $block[ $i ];
				}
			}
		}
		for ( $i = 0; $i < $checks; $i++ ) {
			foreach ( $rests as $rest ) {
				$words[] = $rest[ $i ];
			}
		}
		return $words;
	}

	/**
	 * Product in the field with 256 elements that QR codes use.
	 *
	 * @param int $a Factor.
	 * @param int $b Factor.
	 * @return int
	 */
	private static function multiply( $a, $b ) {
		$product = 0;
		for ( ; $b > 0; $b >>= 1 ) {
			$product ^= $b & 1 ? $a : 0;
			$a        = $a << 1 ^ ( $a & 128 ? 0x11d : 0 );
		}
		return $product;
	}

	/**
	 * Generator polynomial of the Reed-Solomon code, without its first coefficient, which is 1.
	 *
	 * @param int $degree Degree.
	 * @return int[]
	 */
	private static function divisor( $degree ) {
		$result                = array_fill( 0, $degree, 0 );
		$result[ $degree - 1 ] = 1;
		$root                  = 1;
		for ( $i = 0; $i < $degree; $i++ ) {
			for ( $j = 0; $j < $degree; $j++ ) {
				$result[ $j ] = self::multiply( $result[ $j ], $root ) ^ ( $j + 1 < $degree ? $result[ $j + 1 ] : 0 );
			}
			$root = self::multiply( $root, 2 );
		}
		return $result;
	}

	/**
	 * Error correction codewords of a block.
	 *
	 * @param int[] $data    Data.
	 * @param int[] $divisor See divisor().
	 * @return int[]
	 */
	private static function remainder( array $data, array $divisor ) {
		$result = array_fill( 0, count( $divisor ), 0 );
		foreach ( $data as $word ) {
			$factor   = $word ^ array_shift( $result );
			$result[] = 0;
			foreach ( $divisor as $i => $coefficient ) {
				$result[ $i ] ^= self::multiply( $coefficient, $factor );
			}
		}
		return $result;
	}

	/**
	 * Draws a module that holds no data.
	 *
	 * @param int  $x    Column.
	 * @param int  $y    Row.
	 * @param bool $dark Whether it is dark.
	 */
	private function fix( $x, $y, $dark ) {
		$this->rows[ $y ][ $x ]  = $dark;
		$this->fixed[ $y ][ $x ] = true;
	}

	/**
	 * Draws everything that depends on the version only, and keeps the place for the format.
	 *
	 * @param int $version Version.
	 */
	private function draw_patterns( $version ) {
		for ( $i = 0; $i < $this->size; $i++ ) {
			$this->fix( 6, $i, 0 === $i % 2 );
			$this->fix( $i, 6, 0 === $i % 2 );
		}

		// The squares in three corners with their light border.
		foreach ( array( array( 3, 3 ), array( $this->size - 4, 3 ), array( 3, $this->size - 4 ) ) as $center ) {
			for ( $y = -4; $y <= 4; $y++ ) {
				for ( $x = -4; $x <= 4; $x++ ) {
					$column = $center[0] + $x;
					$row    = $center[1] + $y;
					if ( $column >= 0 && $column < $this->size && $row >= 0 && $row < $this->size ) {
						$this->fix( $column, $row, ! in_array( max( abs( $x ), abs( $y ) ), array( 2, 4 ), true ) );
					}
				}
			}
		}

		$centers = self::alignment( $version );
		$last    = count( $centers ) - 1;
		foreach ( $centers as $i => $row ) {
			foreach ( $centers as $j => $column ) {
				if ( in_array( array( $i, $j ), array( array( 0, 0 ), array( 0, $last ), array( $last, 0 ) ), true ) ) {
					continue; // A corner.
				}
				for ( $y = -2; $y <= 2; $y++ ) {
					for ( $x = -2; $x <= 2; $x++ ) {
						$is_light = 1 === max( abs( $x ), abs( $y ) );
						$this->fix( $column + $x, $row + $y, ! $is_light );
					}
				}
			}
		}

		$this->draw_format( 0 );
		if ( $version >= 7 ) {
			$rest = $version;
			for ( $i = 0; $i < 12; $i++ ) {
				$rest = $rest << 1 ^ ( $rest >> 11 ) * 0x1f25;
			}
			$bits = $version << 12 | $rest;
			for ( $i = 0; $i < 18; $i++ ) {
				$near = $this->size - 11 + $i % 3;
				$far  = intdiv( $i, 3 );
				$dark = (bool) ( $bits >> $i & 1 );
				$this->fix( $near, $far, $dark );
				$this->fix( $far, $near, $dark );
			}
		}
	}

	/**
	 * Rows and columns of the small squares.
	 *
	 * @param int $version Version.
	 * @return int[]
	 */
	private static function alignment( $version ) {
		if ( 1 === $version ) {
			return array();
		}
		$count  = intdiv( $version, 7 ) + 2;
		$step   = 2 * intdiv( $version * 8 + $count * 3 + 5, $count * 4 - 4 );
		$result = array( 6 );
		for ( $i = $count - 2; $i >= 0; $i-- ) {
			$result[] = 10 + 4 * $version - $i * $step;
		}
		return $result;
	}

	/**
	 * Draws the level of error correction and the mask, twice.
	 *
	 * @param int $mask Mask.
	 */
	private function draw_format( $mask ) {
		$rest = $mask; // Level M is 0 in front of it.
		for ( $i = 0; $i < 10; $i++ ) {
			$rest = $rest << 1 ^ ( $rest >> 9 ) * 0x537;
		}
		$bits = ( $mask << 10 | $rest ) ^ 0x5412;
		for ( $i = 0; $i < 15; $i++ ) {
			$dark = (bool) ( $bits >> $i & 1 );
			if ( $i < 8 ) {
				$this->fix( 8, $i < 6 ? $i : $i + 1, $dark );
				$this->fix( $this->size - 1 - $i, 8, $dark );
			} else {
				$this->fix( 8 === $i ? 7 : 14 - $i, 8, $dark );
				$this->fix( 8, $this->size - 15 + $i, $dark );
			}
		}
		$this->fix( 8, $this->size - 8, true );
	}

	/**
	 * Draws the codewords: two columns at a time from the right, up and down in turns.
	 *
	 * @param int[] $words Codewords.
	 */
	private function draw_words( array $words ) {
		$at    = 0;
		$total = 8 * count( $words );
		for ( $right = $this->size - 1; $right >= 1; $right -= 2 ) {
			$right = 6 === $right ? 5 : $right;
			$is_up = 0 === ( $right + 1 & 2 );
			for ( $i = 0; $i < $this->size; $i++ ) {
				$y = $is_up ? $this->size - 1 - $i : $i;
				foreach ( array( $right, $right - 1 ) as $x ) {
					if ( ! $this->fixed[ $y ][ $x ] && $at < $total ) {
						$this->rows[ $y ][ $x ] = (bool) ( $words[ $at >> 3 ] >> ( 7 - ( $at & 7 ) ) & 1 );
						++$at;
					}
				}
			}
		}
	}

	/**
	 * Inverts the data modules that a mask names.
	 *
	 * @param int $mask Mask.
	 */
	private function mask( $mask ) {
		for ( $y = 0; $y < $this->size; $y++ ) {
			for ( $x = 0; $x < $this->size; $x++ ) {
				if ( ! $this->fixed[ $y ][ $x ] && self::is_masked( $mask, $x, $y ) ) {
					$this->rows[ $y ][ $x ] = ! $this->rows[ $y ][ $x ];
				}
			}
		}
	}

	/**
	 * Whether a mask inverts a module.
	 *
	 * @param int $mask Mask.
	 * @param int $x    Column.
	 * @param int $y    Row.
	 * @return bool
	 */
	private static function is_masked( $mask, $x, $y ) {
		switch ( $mask ) {
			case 0:
				return 0 === ( $x + $y ) % 2;
			case 1:
				return 0 === $y % 2;
			case 2:
				return 0 === $x % 3;
			case 3:
				return 0 === ( $x + $y ) % 3;
			case 4:
				return 0 === ( intdiv( $x, 3 ) + intdiv( $y, 2 ) ) % 2;
			case 5:
				return 0 === $x * $y % 2 + $x * $y % 3;
			case 6:
				return 0 === ( $x * $y % 2 + $x * $y % 3 ) % 2;
			default:
				return 0 === ( ( $x + $y ) % 2 + $x * $y % 3 ) % 2;
		}
	}

	/**
	 * How hard the code is to read, by the rules of the standard.
	 *
	 * @return int
	 */
	private function penalty() {
		$lines = array();
		$dark  = 0;
		for ( $i = 0; $i < $this->size; $i++ ) {
			$row    = '';
			$column = '';
			for ( $j = 0; $j < $this->size; $j++ ) {
				$row    .= $this->rows[ $i ][ $j ] ? '1' : '0';
				$column .= $this->rows[ $j ][ $i ] ? '1' : '0';
			}
			$lines[] = $row;
			$lines[] = $column;
			$dark   += substr_count( $row, '1' );
		}

		$penalty = 0;
		foreach ( $lines as $line ) {
			preg_match_all( '/0{5,}|1{5,}/', $line, $runs );
			foreach ( $runs[0] as $run ) {
				$penalty += strlen( $run ) - 2;
			}
			$penalty += 40 * preg_match_all( '/(?=10111010000|00001011101)/', $line );
		}
		for ( $y = 1; $y < $this->size; $y++ ) {
			for ( $x = 1; $x < $this->size; $x++ ) {
				$color = $this->rows[ $y ][ $x ];
				if ( $color === $this->rows[ $y ][ $x - 1 ] && $color === $this->rows[ $y - 1 ][ $x ] && $color === $this->rows[ $y - 1 ][ $x - 1 ] ) {
					$penalty += 3;
				}
			}
		}
		$total = $this->size * $this->size;
		return $penalty + 10 * (int) floor( abs( 20 * $dark - 10 * $total ) / $total );
	}
}

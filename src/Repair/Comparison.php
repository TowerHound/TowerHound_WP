<?php
/**
 * Comparison of a WordPress file with its original.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Scanner\CoreIntegrity;
use TowerHound\Scanner\LineDiff;
use TowerHound\Scanner\Preview;
use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Shows in which lines a changed file of WordPress differs from the official one. It only reads.
 *
 * What is not in the original may be secret, for example a password that someone wrote into the file. Such lines are
 * treated like those of the preview: the values are masked, and a file with the keys or the database login of a site is not
 * shown at all. Everything else on the screen comes from the original, which is public.
 */
final class Comparison {

	/** The files differ in the lines that are returned. */
	const DIFFERENT = 'different';

	/** The file is the original. Line endings and a byte order mark do not count, as in the scan. */
	const SAME = 'same';

	/** All lines are the same, only the characters between them are not. */
	const LINE_ENDINGS = 'line_endings';

	/** An image, a font or something else that has no lines. */
	const BINARY = 'binary';

	/** One of the files is larger than MAX_BYTES or has more lines than MAX_COUNT. */
	const LARGE = 'large';

	/** The file may hold credentials. */
	const SECRET = 'secret';

	/** The file is a symbolic link. Whoever made it chose where it leads. */
	const LINK = 'link';

	/** There is no file, or it cannot be read. */
	const UNAVAILABLE = 'unavailable';

	const MAX_BYTES = 6291456; // Covers all files of WordPress that people edit, and all but one of the others.
	const MAX_COUNT = 300000;  // Lines of one file that are compared. The longest file of WordPress has less than half of that.
	const MAX_LINES = 500;     // Added lines shown.
	const REMOVED   = 250;     // Removed lines shown. They have a limit of their own, so that they cannot use up the one of added lines.
	const IN_A_ROW  = 50;      // Removed lines shown in one place, so that what was added there is not far below.
	const CONTEXT   = 3;       // Lines shown before and after a change.
	const WIDTH     = 400;     // Bytes shown per line.
	const BEFORE    = 60;      // Bytes shown before the difference in a line that is longer than that.
	const COMPARED  = 20;      // Lines that a long line is compared with to find the difference.
	const GAP       = 40;      // So many spaces in a row are replaced by their number.

	/**
	 * Compares a file of WordPress with the original. Downloads the original from WordPress.org.
	 *
	 * @param string $path Stored path.
	 * @return array {status: one of the constants above, or NONE or FAILED of Originals, version: of WordPress, size: int,
	 *               original_size: int, added: int, removed: int, more_added: added lines that are not shown,
	 *               more_removed: the same for removed lines, masked: whether something in the added lines is masked,
	 *               has_versions: see CoreIntegrity, parts: list of lists of lines, see line()}. Everything but the
	 *               status is there only when it is known.
	 */
	public static function of( $path ) {
		$abs = Paths::abs( $path );
		if ( is_link( $abs ) ) {
			return array( 'status' => self::LINK );
		}
		if ( Preview::is_secret_path( $abs ) ) {
			return array( 'status' => self::SECRET );
		}
		if ( ! is_file( $abs ) || ! is_readable( $abs ) ) {
			return array( 'status' => self::UNAVAILABLE );
		}
		$result = array(
			'status' => self::LARGE,
			'size'   => (int) @filesize( $abs ), // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish.
		);
		if ( $result['size'] > self::MAX_BYTES ) {
			return $result;
		}

		$original = Originals::find( $path );
		if ( ! is_array( $original ) || ! $original['checks'] instanceof CoreIntegrity ) {
			return array( 'status' => is_array( $original ) ? Originals::NONE : $original );
		}
		$result['version']      = $original['version'];
		$result['has_versions'] = $original['checks']->has_versions( $path );
		if ( Originals::is_original( $original, $abs ) ) {
			return array( 'status' => self::SAME ) + $result;
		}
		$content = Originals::download( $original );
		if ( null === $content || ! $original['checks']->is_official( $path, $content ) ) {
			return array( 'status' => Originals::FAILED );
		}
		$result['original_size'] = strlen( $content );
		if ( false !== strpos( $content, "\0" ) ) { // Only the original counts. Otherwise one such byte would hide a change.
			return array( 'status' => self::BINARY ) + $result;
		}
		if ( strlen( $content ) > self::MAX_BYTES ) {
			return $result;
		}
		$current = @file_get_contents( $abs, false, null, 0, self::MAX_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, may vanish.
		if ( ! is_string( $current ) ) {
			return array( 'status' => self::UNAVAILABLE );
		}
		wp_raise_memory_limit( 'admin' );
		return self::texts( $content, $current ) + $result;
	}

	/**
	 * Compares two texts.
	 *
	 * @param string $original Original.
	 * @param string $current  Current content.
	 * @return array See of().
	 */
	public static function texts( $original, $current ) {
		if ( max( substr_count( $current, "\n" ), substr_count( $current, "\r" ) ) > self::MAX_COUNT ) {
			return array( 'status' => self::LARGE ); // Before the lines take up memory.
		}
		$old    = self::lines( $original );
		$new    = self::lines( $current );
		$blocks = LineDiff::blocks( $old, $new );
		if ( ! $blocks ) {
			return array( 'status' => self::LINE_ENDINGS );
		}
		$result = array(
			'status'  => self::DIFFERENT,
			'removed' => array_sum( array_column( $blocks, 1 ) ),
			'added'   => array_sum( array_column( $blocks, 3 ) ),
		);
		$added  = array();
		foreach ( $blocks as $block ) {
			$added[] = implode( "\n", array_slice( $new, $block[2], $block[3] ) );
		}
		if ( Preview::has_credentials( implode( "\n", $added ) ) ) {
			return array( 'status' => self::SECRET ) + $result;
		}

		$parts   = array();
		$added   = 0; // Lines in the list.
		$removed = 0;
		$masked  = false;
		$end     = -1; // Line of the current file after the last one in the list.
		foreach ( $blocks as $n => $block ) {
			if ( $added >= self::MAX_LINES ) {
				break;
			}
			list( $a, $a_count, $b, $b_count ) = $block;

			$lost = array_slice( $old, $a, min( $a_count, self::IN_A_ROW, self::REMOVED - $removed ) );
			if ( ! $lost && 0 === $b_count ) {
				continue;
			}
			$start = max( 0, $b - self::CONTEXT );
			if ( $end < 0 || $start > $end ) {
				$parts[] = array();
			} else {
				$start = $end;
			}
			$part = count( $parts ) - 1;
			for ( $i = $start; $i < $b; $i++ ) {
				$parts[ $part ][] = self::line( ' ', $i + 1, $new[ $i ] );
			}
			$raw    = array_slice( $new, $b, min( $b_count, self::MAX_LINES - $added ) );
			$gained = self::masked( $raw, $b > 0 ? $new[ $b - 1 ] : '' );
			$public = self::masked( $lost, $a > 0 ? $old[ $a - 1 ] : '' ); // To find the difference in a long line, both need the same masks.
			foreach ( $lost as $i => $text ) {
				$parts[ $part ][] = self::line( '-', 0, strlen( $text ) > self::WIDTH && null !== $public[ $i ] ? $public[ $i ] : $text, $gained );
			}
			if ( $a_count > count( $lost ) ) {
				$parts[ $part ][] = self::gap( $a_count - count( $lost ) );
			}
			foreach ( $gained as $i => $text ) {
				$masked           = $masked || $text !== $raw[ $i ];
				$parts[ $part ][] = self::line( '+', $b + $i + 1, null === $text ? Preview::unchecked() : $text, $public );
			}
			$added   += count( $gained );
			$removed += count( $lost );
			$end      = $b + $b_count;
			if ( $added < self::MAX_LINES ) {
				$until = min( count( $new ), $end + self::CONTEXT, isset( $blocks[ $n + 1 ] ) ? $blocks[ $n + 1 ][2] : PHP_INT_MAX );
				for ( ; $end < $until; $end++ ) {
					$parts[ $part ][] = self::line( ' ', $end + 1, $new[ $end ] );
				}
			}
		}
		$result['parts']        = $parts;
		$result['masked']       = $masked;
		$result['more_added']   = $result['added'] - $added;
		$result['more_removed'] = $result['removed'] - $removed;
		return $result;
	}

	/**
	 * Splits a text into lines. A single carriage return ends a line too, because it does so for PHP: code after it would
	 * otherwise look like a part of the comment before it.
	 *
	 * @param string $text Text.
	 * @return string[]
	 */
	private static function lines( $text ) {
		return preg_split( '/\r\n|\n|\r/', 0 === strpos( $text, "\xEF\xBB\xBF" ) ? substr( $text, 3 ) : $text );
	}

	/**
	 * Masks the values in lines that look like credentials.
	 *
	 * @param string[] $lines  Lines.
	 * @param string   $before The line before them. The name of a value can be there.
	 * @return array The lines. Null for one that could not be checked.
	 */
	private static function masked( array $lines, $before ) {
		$text = Preview::mask( $before . "\n" . implode( "\n", $lines ) ); // All at once, because a value can be on the line after its name.
		if ( null !== $text ) {
			return $lines ? array_slice( explode( "\n", $text ), 1 ) : array();
		}
		return array_map( array( Preview::class, 'mask' ), $lines );
	}

	/**
	 * Stands for removed lines that are not in the list.
	 *
	 * @param int $count Number of lines.
	 * @return array See line().
	 */
	private static function gap( $count ) {
		return array(
			'kind'   => '-',
			'number' => 0,
			/* translators: %s: number of lines. */
			'text'   => sprintf( _n( '[%s more line of the original]', '[%s more lines of the original]', $count, 'towerhound' ), $count ),
			'rest'   => 0,
		);
	}

	/**
	 * One line for the screen.
	 *
	 * @param string   $kind   "+" for a line that only the current file has, "-" for one of the original, " " for both.
	 * @param int      $number Line number in the current file, 0 for none.
	 * @param string   $text   Line.
	 * @param array    $others Lines that were there instead, null for an unknown one. Of a long line, the part that differs from them is shown.
	 * @return array {kind, number, text, rest: number of bytes after the text that are not shown}
	 */
	private static function line( $kind, $number, $text, array $others = array() ) {
		if ( '+' === $kind ) {
			// Code is often pushed out of sight with spaces.
			$short = preg_replace_callback(
				'/[ \t]{' . self::GAP . ',}+/',
				function ( $gap ) {
					/* translators: %s: number of space characters that stand here in a line of code. */
					return sprintf( __( '[%s spaces]', 'towerhound' ), strlen( $gap[0] ) );
				},
				$text
			);
			$text  = null === $short ? $text : $short;
		}
		$start = 0;
		if ( strlen( $text ) > self::WIDTH ) {
			$same = 0;
			foreach ( array_slice( $others, 0, self::COMPARED ) as $other ) {
				$same = max( $same, strspn( $text ^ (string) $other, "\0" ) );
			}
			$start = self::boundary( $text, max( 0, $same - self::BEFORE ) );
		}
		$end = self::boundary( $text, $start + self::WIDTH );
		return array(
			'kind'   => $kind,
			'number' => $number,
			'text'   => ( $start > 0 ? '...' : '' ) . Preview::printable( substr( $text, $start, $end - $start ), self::WIDTH * 4 ),
			'rest'   => strlen( $text ) - $end,
		);
	}

	/**
	 * The start of the character that a position is in.
	 *
	 * @param string $text     Text.
	 * @param int    $position Position in bytes.
	 * @return int
	 */
	private static function boundary( $text, $position ) {
		if ( $position >= strlen( $text ) ) {
			return strlen( $text );
		}
		for ( $i = $position; $i > 0 && $i > $position - 4; $i-- ) {
			if ( 0x80 !== ( ord( $text[ $i ] ) & 0xC0 ) ) {
				return $i;
			}
		}
		return $position;
	}
}

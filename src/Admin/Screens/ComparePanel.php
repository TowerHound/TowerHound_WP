<?php
/**
 * Panel that compares a file of WordPress with the original.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Repair\Comparison;
use TowerHound\Repair\Originals;

defined( 'ABSPATH' ) || exit;

/**
 * Shows the lines in which a file differs from the original, or says why it cannot.
 *
 * The lines come from a file that an attacker may have written. They are only ever printed as escaped text.
 */
final class ComparePanel {

	/**
	 * Prints the panel.
	 *
	 * @param string $path Stored path.
	 * @param string $back Address of the finding.
	 * @param string $fix  Address of the panel that replaces the file.
	 */
	public static function render( $path, $back, $fix ) {
		$result = Comparison::of( $path );
		echo '<div class="th-block"><h3 class="th-h4">' . esc_html__( 'Differences from the original', 'towerhound' ) . '</h3>';
		if ( Comparison::DIFFERENT === $result['status'] ) {
			/* translators: %s: WordPress version. */
			echo '<p>' . esc_html( sprintf( __( 'Compared with the file of WordPress %s from WordPress.org. Lines with a plus are only in the file on your site, lines with a minus only in the original. The numbers are those of the file on your site.', 'towerhound' ), $result['version'] ) ) . '</p>';
			echo '<p><strong>' . esc_html( self::counts( $result ) ) . '</strong></p></div>';
			self::versions( $result );
			self::hidden( $result );
			self::lines( $result );
		} else {
			echo '<p>' . esc_html( self::reason( $result ) ) . '</p>';
			if ( isset( $result['size'], $result['original_size'] ) ) {
				/* translators: 1: file size, 2: file size. */
				echo '<p class="th-muted">' . esc_html( sprintf( __( 'File on your site: %1$s. Original: %2$s.', 'towerhound' ), Format::size( $result['size'], 1 ), Format::size( $result['original_size'], 1 ) ) ) . '</p>';
			}
			if ( isset( $result['added'] ) ) {
				echo '<p class="th-muted">' . esc_html( self::counts( $result ) ) . '</p>';
			}
			echo '</div>';
		}
		echo '<div class="th-actions"><a class="th-btn" data-th-nav="detail" href="' . esc_url( $back ) . '">' . esc_html__( 'Back to the finding', 'towerhound' ) . '</a>';
		if ( ! in_array( $result['status'], array( Comparison::SAME, Comparison::UNAVAILABLE ), true ) ) {
			echo '<a class="th-btn" data-th-nav="detail" href="' . esc_url( $fix ) . '">' . esc_html__( 'Fix this file', 'towerhound' ) . '</a>';
		}
		echo '</div>';
	}

	/**
	 * Number of lines that differ.
	 *
	 * @param array $result See Comparison::of().
	 * @return string
	 */
	private static function counts( array $result ) {
		/* translators: %s: number of lines. */
		$added = sprintf( _n( '%s line added', '%s lines added', $result['added'], 'towerhound' ), Format::number( $result['added'] ) );
		/* translators: %s: number of lines. */
		$removed = sprintf( _n( '%s line removed', '%s lines removed', $result['removed'], 'towerhound' ), Format::number( $result['removed'] ) );
		return $added . ', ' . $removed;
	}

	/**
	 * Explains differences that a translated WordPress has by itself.
	 *
	 * @param array $result See Comparison::of().
	 */
	private static function versions( array $result ) {
		if ( $result['has_versions'] ) {
			Ui::note( 'info', __( 'The package of WordPress in your language has a slightly different version of this file. It is compared with the English one, so a line about the language can be harmless.', 'towerhound' ) );
		}
	}

	/**
	 * Says what the list does not show. It comes first, because whoever changed the file may have hidden code there.
	 *
	 * @param array $result See Comparison::of().
	 */
	private static function hidden( array $result ) {
		if ( $result['masked'] ) {
			Ui::note( 'medium', __( 'Something in the added lines looks like a password or a key and is masked. Code can be made to look like that too. Open the file over SFTP to see what is there.', 'towerhound' ) );
		}
		if ( $result['more_added'] > 0 ) {
			/* translators: %s: number of lines. */
			Ui::note( 'medium', sprintf( _n( '%s more added line is not shown. Open the file over SFTP to see all of it.', '%s more added lines are not shown. Open the file over SFTP to see all of it.', $result['more_added'], 'towerhound' ), Format::number( $result['more_added'] ) ) );
		}
		if ( $result['more_removed'] > 0 ) {
			/* translators: %s: number of lines. */
			Ui::note( 'info', sprintf( _n( '%s more removed line is not shown.', '%s more removed lines are not shown.', $result['more_removed'], 'towerhound' ), Format::number( $result['more_removed'] ) ) );
		}
	}

	/**
	 * Prints the lines.
	 *
	 * @param array $result See Comparison::of().
	 */
	private static function lines( array $result ) {
		$width = 1;
		foreach ( $result['parts'] as $part ) {
			foreach ( $part as $line ) {
				$width = max( $width, strlen( (string) $line['number'] ) );
			}
		}
		$tags = array(
			'+' => 'ins',
			'-' => 'del',
			' ' => 'span',
		);
		echo '<pre class="th-code th-diff" tabindex="0" aria-label="' . esc_attr__( 'Differences from the original', 'towerhound' ) . '">';
		foreach ( $result['parts'] as $n => $part ) {
			foreach ( $part as $i => $line ) {
				$tag = $tags[ $line['kind'] ];
				echo '<' . esc_attr( $tag ) . ( $n > 0 && 0 === $i ? ' class="th-diff-gap"' : '' ) . '><i>' . esc_html( str_pad( $line['number'] ? (string) $line['number'] : '', $width, ' ', STR_PAD_LEFT ) . ' ' . $line['kind'] . ' ' ) . '</i>' . esc_html( $line['text'] );
				if ( $line['rest'] > 0 ) {
					/* translators: %s: file size, e.g. 12 KB. */
					echo '<em> ' . esc_html( sprintf( __( '[%s more in this line]', 'towerhound' ), Format::size( $line['rest'], 1 ) ) ) . '</em>';
				}
				echo '</' . esc_attr( $tag ) . '>';
			}
		}
		echo '</pre>';
	}

	/**
	 * Why there are no lines to show.
	 *
	 * @param array $result See Comparison::of().
	 * @return string
	 */
	private static function reason( array $result ) {
		switch ( $result['status'] ) {
			case Comparison::SAME:
				return __( 'The file is the same as the original now. Go back and check it again to close this finding.', 'towerhound' );
			case Comparison::LINE_ENDINGS:
				return __( 'All lines are the same as in the original. Only the characters that end the lines differ, which happens when a program saves the file in another format.', 'towerhound' );
			case Comparison::BINARY:
				return __( 'This file is not text, for example an image or a font, so there are no lines to compare. Its content differs from the original.', 'towerhound' );
			case Comparison::LARGE:
				/* translators: 1: file size, 2: number of lines. */
				return sprintf( __( 'This file is too large to be compared here. The limit is %1$s and %2$s lines. Download it over SFTP and compare it with a fresh copy of WordPress, or replace it with the original.', 'towerhound' ), Format::size( Comparison::MAX_BYTES ), Format::number( Comparison::MAX_COUNT ) );
			case Comparison::SECRET:
				return __( 'Not shown, because this file may contain passwords or keys. Open it over SFTP to look at it.', 'towerhound' );
			case Comparison::LINK:
				return __( 'This is a link to another file, so its content is not shown. WordPress has no links among its files.', 'towerhound' );
			case Comparison::UNAVAILABLE:
				return __( 'The file is not there any more, or the web server is not allowed to read it.', 'towerhound' );
			case Originals::NONE:
				return __( 'This file is not part of the WordPress version that is installed now. Scan the site again to update the results.', 'towerhound' );
			default:
				return __( 'The original could not be downloaded from WordPress.org. Try again later.', 'towerhound' );
		}
	}
}

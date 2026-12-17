<?php
/**
 * Pattern signature matching.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Matches file contents against signature rules.
 *
 * Signatures are data, never code. Each one has literal anchors that are checked with stripos() first; the
 * (more expensive) regular expression only runs when an anchor is present. A broken pattern disables its own
 * signature instead of stopping the scan.
 */
final class SignatureEngine {

	const SEVERITIES = array( 'critical', 'high', 'medium', 'low', 'info' );

	/**
	 * Valid signatures.
	 *
	 * @var array[]
	 */
	private $signatures = array();

	/**
	 * Version of the signature set.
	 *
	 * @var string
	 */
	private $version;

	/**
	 * IDs of signatures that were dropped because they are invalid.
	 *
	 * @var string[]
	 */
	private $invalid = array();

	/**
	 * Loads the bundled signature file.
	 *
	 * @param string $file JSON file.
	 * @return self
	 */
	public static function from_file( $file ) {
		$data = is_readable( $file ) ? json_decode( (string) file_get_contents( $file ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local bundled file.
		if ( ! is_array( $data ) ) {
			$data = array();
		}
		return new self( $data );
	}

	/**
	 * Constructor.
	 *
	 * @param array $data Decoded signature set: {version, signatures: [{id, title, severity, targets, anchors, pattern}]}.
	 */
	public function __construct( array $data ) {
		$this->version = isset( $data['version'] ) ? (string) $data['version'] : '0';
		$list          = isset( $data['signatures'] ) && is_array( $data['signatures'] ) ? $data['signatures'] : array();

		foreach ( $list as $sig ) {
			if ( ! is_array( $sig ) || empty( $sig['id'] ) || empty( $sig['pattern'] ) || empty( $sig['anchors'] ) || empty( $sig['targets'] ) ) {
				continue;
			}
			// preg_match returns false for an invalid pattern; such a signature is skipped.
			if ( false === @preg_match( $sig['pattern'], '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- validating untrusted pattern data.
				$this->invalid[] = (string) $sig['id'];
				continue;
			}
			$this->signatures[] = array(
				'id'       => (string) $sig['id'],
				'title'    => isset( $sig['title'] ) ? (string) $sig['title'] : (string) $sig['id'],
				'severity' => in_array( isset( $sig['severity'] ) ? $sig['severity'] : '', self::SEVERITIES, true ) ? $sig['severity'] : 'medium',
				'targets'  => array_map( 'strval', (array) $sig['targets'] ),
				'anchors'  => array_map( 'strval', (array) $sig['anchors'] ),
				'pattern'  => (string) $sig['pattern'],
			);
		}
	}

	/**
	 * Version of the signature set.
	 *
	 * @return string
	 */
	public function version() {
		return $this->version;
	}

	/**
	 * Number of usable signatures.
	 *
	 * @return int
	 */
	public function count() {
		return count( $this->signatures );
	}

	/**
	 * IDs of invalid signatures.
	 *
	 * @return string[]
	 */
	public function invalid() {
		return $this->invalid;
	}

	/**
	 * Returns the signature with the given ID, or null.
	 *
	 * @param string $id Signature ID.
	 * @return array|null
	 */
	public function get( $id ) {
		foreach ( $this->signatures as $sig ) {
			if ( $sig['id'] === $id ) {
				return $sig;
			}
		}
		return null;
	}

	/**
	 * Scans content and returns one match per matching signature.
	 *
	 * @param string $content File content.
	 * @param string $target  File target (FileTypes constant).
	 * @return array[] List of {id, title, severity, line, excerpt}.
	 */
	public function scan( $content, $target ) {
		$matches = array();
		if ( '' === $content ) {
			return $matches;
		}

		foreach ( $this->signatures as $sig ) {
			if ( ! in_array( $target, $sig['targets'], true ) && ! in_array( 'any', $sig['targets'], true ) ) {
				continue;
			}
			if ( ! $this->has_anchor( $content, $sig['anchors'] ) ) {
				continue;
			}
			$found = @preg_match( $sig['pattern'], $content, $m, PREG_OFFSET_CAPTURE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a backtrack limit error only skips this signature.
			if ( 1 !== $found ) {
				continue;
			}
			$offset    = $m[0][1];
			$matches[] = array(
				'id'       => $sig['id'],
				'title'    => $sig['title'],
				'severity' => $sig['severity'],
				'line'     => substr_count( $content, "\n", 0, $offset ) + 1,
				'excerpt'  => self::excerpt( $m[0][0] ),
			);
		}
		return $matches;
	}

	/**
	 * Whether any anchor occurs in the content (case-insensitive).
	 *
	 * @param string   $content Content.
	 * @param string[] $anchors Literal anchors.
	 * @return bool
	 */
	private function has_anchor( $content, array $anchors ) {
		foreach ( $anchors as $anchor ) {
			if ( '' !== $anchor && false !== stripos( $content, $anchor ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Shortens matched text for display, keeping it single-line and valid UTF-8.
	 *
	 * @param string $text Matched text.
	 * @return string
	 */
	public static function excerpt( $text ) {
		$text = preg_replace( '/\s+/', ' ', $text );
		if ( strlen( $text ) > 160 ) {
			$text = substr( $text, 0, 160 ) . '...';
		}
		// Matched bytes can be binary; keep only valid UTF-8 so the database and the UI never choke on them.
		if ( function_exists( 'mb_convert_encoding' ) ) {
			$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		}
		return (string) $text;
	}
}

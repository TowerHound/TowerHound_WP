<?php
/**
 * The request that is checked.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * What the firewall compares with the rules and what it keeps of it for the log.
 *
 * The rules have to see the request as it was sent: sanitizing removes the very payloads they look for. What is kept is
 * sanitized in Log::sanitize() before it is stored. This class has no WordPress dependency.
 */
final class Request {

	/** Bytes of a JSON body that is decoded. */
	const MAX_JSON = 2097152;

	/** Stands in the log for what a field with the name of a secret holds. */
	const HIDDEN = '***';

	/** Bytes of the target of a request that are kept. */
	const MAX_TARGET = 255;

	/** Bytes of the address of a request that are kept. */
	const MAX_URI = 1000;

	/** Bytes of one parameter of a target when all of them together are too long, and how many of these name the rest. */
	const MAX_PART = 58;
	const MAX_MARK = 13;

	/**
	 * Parameters that choose the code that gets a request, whatever its path is: WordPress takes "rest_route" on every
	 * page, and admin-ajax.php has one path for the actions of all plugins.
	 */
	const TARGETS = array( 'rest_route', 'action', 'wc-ajax', 'wc-api' );

	/**
	 * Server variables.
	 *
	 * @var array
	 */
	private $server;

	/**
	 * Fields of the query.
	 *
	 * @var array
	 */
	private $query;

	/**
	 * Fields of the form.
	 *
	 * @var array
	 */
	private $body;

	/**
	 * Constructor.
	 *
	 * @param array $server Server variables as they were sent.
	 * @param array $query  Fields of the query as they were sent.
	 * @param array $body   Fields of the form as they were sent.
	 */
	public function __construct( array $server, array $query, array $body ) {
		$this->server = $server;
		$this->query  = $query;
		$this->body   = $body;
	}

	/**
	 * Server variable.
	 *
	 * @param string $key Key.
	 * @return string Empty when it was not sent.
	 */
	public function server( $key ) {
		return isset( $this->server[ $key ] ) && is_string( $this->server[ $key ] ) ? $this->server[ $key ] : '';
	}

	/**
	 * Path of the request in the form in which the log and the exceptions have it, see Log::uri(). This is for requests that do
	 * not load WordPress, whose esc_url_raw() is part of that form.
	 *
	 * @return string
	 */
	public function path() {
		$path = strtr( self::encode( explode( '?', $this->server( 'REQUEST_URI' ), 2 )[0] ), array( ';//' => '://' ) );
		// With "//" in the middle, esc_url_raw() does not find the part in which it encodes brackets.
		$part = str_replace( '//', '', $path );
		$path = str_replace( $part, str_replace( array( '[', ']' ), array( '%5B', '%5D' ), $part ), $path );
		return substr( $path, 0, self::MAX_URI );
	}

	/**
	 * Percent-encodes characters that do not belong in an address.
	 *
	 * @param string $uri Address.
	 * @return string
	 */
	public static function encode( $uri ) {
		return (string) preg_replace_callback(
			'/[^\x21-\x7E]|["<>\\\\^`{}]/',
			function ( $found ) {
				return rawurlencode( $found[0] );
			},
			$uri
		);
	}

	/**
	 * Removes encoded line breaks from an address, also those that appear when others are gone. esc_url_raw() does the same, but
	 * reads the address again after each round, which takes seconds for one that was made for it.
	 *
	 * @param string $uri Address.
	 * @return string
	 */
	public static function drop_breaks( $uri ) {
		if ( ! preg_match( '/%0[ad]/i', $uri ) ) {
			return $uri;
		}
		$kept = 0; // What stays moves to the start of the text.
		$end  = strlen( $uri );
		for ( $i = 0; $i < $end; $i++ ) {
			if ( $kept > 1 && '0' === $uri[ $kept - 1 ] && '%' === $uri[ $kept - 2 ] && false !== strpos( 'aAdD', $uri[ $i ] ) ) {
				$kept -= 2;
			} else {
				$uri[ $kept ] = $uri[ $i ];
				++$kept;
			}
		}
		return substr( $uri, 0, $kept );
	}

	/**
	 * What is compared with the rules.
	 *
	 * @return array See Inspection::run().
	 */
	public function parts() {
		$json = $this->json_body();
		return array(
			'agent'  => $this->server( 'HTTP_USER_AGENT' ),
			// Not parsed as a URL: for "//.env/x" that would give "/x".
			'path'   => explode( '?', $this->server( 'REQUEST_URI' ), 2 )[0],
			'query'  => $this->query,
			'body'   => $this->body,
			'json'   => null === $json ? array() : $json,
			'is_cut' => null === $json,
		);
	}

	/**
	 * Log entry for the request.
	 *
	 * @param string $ip       Client IP.
	 * @param string $rule     Rule ID.
	 * @param string $category Category.
	 * @param string $location Part of the request that matched.
	 * @param string $excerpt  Text that matched.
	 * @return array See Log::add().
	 */
	public function entry( $ip, $rule, $category, $location, $excerpt ) {
		return array(
			'ip'         => $ip,
			'rule_id'    => $rule,
			'category'   => $category,
			'method'     => $this->server( 'REQUEST_METHOD' ),
			'uri'        => $this->address(),
			'target'     => $this->target(),
			'location'   => $location,
			'excerpt'    => $excerpt,
			'user_agent' => $this->server( 'HTTP_USER_AGENT' ),
		);
	}

	/**
	 * What the parameters in TARGETS say about the request, URL-encoded. Query and form fields are kept apart, because
	 * plugins do not agree on which one counts when both are sent.
	 *
	 * When that is too long, each parameter is cut on its own, so that a long one in the query cannot push the one in the form
	 * out of the log. See cut() for how a cut target is told from a complete one.
	 *
	 * @return string Empty when there are none.
	 */
	public function target() {
		$parts = array();
		foreach ( array(
			'query' => $this->query,
			'body'  => $this->body,
		) as $name => $fields ) {
			foreach ( self::hide_secrets( array_intersect_key( $fields, array_flip( self::TARGETS ) ) ) as $key => $value ) {
				$parts[] = http_build_query( array( $name => array( $key => self::slash( $value ) ) ), '', '&' );
			}
		}
		$parts  = array_filter( $parts, 'strlen' );
		$target = implode( '&', $parts );
		if ( strlen( $target ) >= self::MAX_TARGET ) {
			$short  = implode( '&', array_map( array( __CLASS__, 'cut_part' ), $parts ) );
			$target = self::cut( strlen( $short ) < self::MAX_TARGET ? $short : $target, self::MAX_TARGET );
		}
		return $target;
	}

	/**
	 * Cuts a parameter of a target.
	 *
	 * @param string $part URL-encoded name and value.
	 * @return string
	 */
	private static function cut_part( $part ) {
		return self::cut( $part, self::MAX_PART );
	}

	/**
	 * Cuts an encoded text. A "~" and a checksum of the whole text take the place of what is missing, so that two texts with
	 * the same start still differ. The encoding never writes a "~" itself.
	 *
	 * @param string $text   Text.
	 * @param int    $length Maximum number of bytes.
	 * @return string The same text when it is not longer than that.
	 */
	public static function cut( $text, $length ) {
		if ( strlen( $text ) <= $length ) {
			return $text;
		}
		$start = (string) preg_replace( '/%.?$/D', '', substr( $text, 0, $length - self::MAX_MARK ) );
		return $start . '~' . substr( hash( 'sha256', $text ), 0, self::MAX_MARK - 1 );
	}

	/**
	 * Whether a target lacks something. The versions before 0.12.0 cut it without a mark.
	 *
	 * @param string $target Target.
	 * @return bool
	 */
	public static function is_cut( $target ) {
		return strlen( $target ) >= self::MAX_TARGET || false !== strpos( $target, '~' );
	}

	/**
	 * Adds the slashes that WordPress puts before quotes in every field. Targets have always been recorded with them, and
	 * exceptions are compared with what was recorded.
	 *
	 * @param mixed $value Value of a field.
	 * @return mixed
	 */
	private static function slash( $value ) {
		return is_array( $value ) ? array_map( array( __CLASS__, 'slash' ), $value ) : ( is_string( $value ) ? addslashes( $value ) : $value );
	}

	/**
	 * Replaces what is below the name of a secret.
	 *
	 * @param array $fields Fields.
	 * @return array
	 */
	private static function hide_secrets( array $fields ) {
		foreach ( $fields as $key => $value ) {
			if ( is_string( $key ) && Rules::is_secret( $key ) ) {
				$fields[ $key ] = self::HIDDEN;
			} elseif ( is_array( $value ) ) {
				$fields[ $key ] = self::hide_secrets( $value );
			}
		}
		return $fields;
	}

	/**
	 * Address of the request for the log, without the values of parameters that hold a secret.
	 *
	 * @return string
	 */
	private function address() {
		$parts = explode( '?', $this->server( 'REQUEST_URI' ), 2 );
		if ( ! isset( $parts[1] ) ) {
			return $parts[0];
		}
		$query = preg_replace_callback(
			'/([^&;=]++)=[^&;]*+/',
			function ( $found ) {
				foreach ( explode( '[', urldecode( $found[1] ) ) as $name ) {
					if ( Rules::is_secret( rtrim( $name, ']' ) ) ) {
						return $found[1] . '=' . self::HIDDEN;
					}
				}
				return $found[0];
			},
			$parts[1]
		);
		return $parts[0] . '?' . $query;
	}

	/**
	 * Decoded JSON request body. Like the form fields it is only compared with the rules.
	 *
	 * @return array|null Null when it is too large.
	 */
	private function json_body() {
		if ( false === stripos( $this->server( 'CONTENT_TYPE' ), 'json' ) ) {
			return array();
		}
		$body = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_JSON + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- request body.
		$data = strlen( $body ) > self::MAX_JSON ? null : json_decode( $body, true );
		if ( strlen( $body ) > self::MAX_JSON || JSON_ERROR_DEPTH === json_last_error() ) {
			return null;
		}
		return is_scalar( $data ) ? array( $data ) : (array) $data;
	}
}

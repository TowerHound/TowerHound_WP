<?php
/**
 * Signed requests to TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

defined( 'ABSPATH' ) || exit;

/**
 * Sends one request and says how it went. Knows nothing about what the requests mean.
 *
 * The body is signed together with the method, the path, the time and a random number, so nobody on the way can change
 * or repeat a request.
 */
final class Client {

	const SCHEME = 'TH-SITE-REQ-V1';

	/** Most answers are a few kilobytes; anything much larger is not one. */
	const MAX_ANSWER = 1048576;

	/** Error codes. The last one is stored with the state of the connection. */
	const CODE = '/^[a-z][a-z0-9_]{0,63}$/D';

	/**
	 * Key pair of the site.
	 *
	 * @var KeyPair
	 */
	private $keys;

	/**
	 * ID of the site, empty before the registration.
	 *
	 * @var string
	 */
	private $site_id;

	/**
	 * Seconds to wait for an answer.
	 *
	 * @var int
	 */
	private $timeout;

	/**
	 * Difference between the clock of TowerHound and the one of this server, once TowerHound complained about it.
	 *
	 * @var int
	 */
	private $offset = 0;

	/**
	 * Constructor.
	 *
	 * @param KeyPair $keys    Key pair of the site.
	 * @param string  $site_id ID of the site, empty before the registration.
	 * @param int     $timeout Seconds to wait for an answer.
	 */
	public function __construct( KeyPair $keys, $site_id = '', $timeout = 15 ) {
		$this->keys    = $keys;
		$this->site_id = $site_id;
		$this->timeout = $timeout;
	}

	/**
	 * Sends a request. When TowerHound refuses it because of the clock or a repeated number, it is sent once more.
	 *
	 * @param string $method GET or POST.
	 * @param string $path   Path below the API address, with a slash in front.
	 * @param array  $body   Fields, empty for a request without a body.
	 * @param int    $max    Bytes of the largest answer.
	 * @return array {ok: bool, status: int, code: error code, empty when it worked, data: answer, wait: seconds to wait
	 *               before the next request, 0 when nothing was said}. The code is "unreachable" when there was no
	 *               usable answer.
	 */
	public function send( $method, $path, array $body = array(), $max = self::MAX_ANSWER ) {
		$json = $body ? (string) wp_json_encode( $body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) : '';
		if ( $body && '' === $json ) {
			return self::result( 0, array( 'error' => array( 'code' => 'not_sent' ) ), 0 );
		}
		return $this->send_text( $method, $path, $json, $max );
	}

	/**
	 * Sends a request whose body is JSON already.
	 *
	 * @param string $method GET or POST.
	 * @param string $path   See send().
	 * @param string $json   Body, may be empty.
	 * @param int    $max    Bytes of the largest answer.
	 * @return array See send().
	 */
	public function send_text( $method, $path, $json, $max = self::MAX_ANSWER ) {
		$answer = $this->attempt( $method, $path, $json, $max );
		if ( 'clock_skew' === $answer['code'] && isset( $answer['data']['error']['server_time'] ) && is_int( $answer['data']['error']['server_time'] ) ) {
			$this->offset = $answer['data']['error']['server_time'] - time();
			return $this->attempt( $method, $path, $json, $max );
		}
		return 'replayed_request' === $answer['code'] ? $this->attempt( $method, $path, $json, $max ) : $answer;
	}

	/**
	 * Sends a request once.
	 *
	 * @param string $method GET or POST.
	 * @param string $path   Path.
	 * @param string $json   Body.
	 * @param int    $max    Bytes of the largest answer.
	 * @return array See send().
	 */
	private function attempt( $method, $path, $json, $max ) {
		$target  = wp_parse_url( Trust::API, PHP_URL_PATH ) . $path;
		$headers = $this->headers( $method, $target, $json, (string) ( time() + $this->offset ), bin2hex( random_bytes( 16 ) ) );
		if ( '' !== $json ) {
			$headers['Content-Type'] = 'application/json';
		}
		$response = wp_remote_request(
			Trust::API . $path,
			array(
				'method'              => $method,
				'headers'             => $headers + array( 'Accept' => 'application/json' ),
				'body'                => '' === $json ? null : $json,
				'timeout'             => $this->timeout,
				'redirection'         => 0,
				'limit_response_size' => $max,
				'user-agent'          => 'TowerHound-WP/' . ( defined( 'TOWERHOUND_VERSION' ) ? TOWERHOUND_VERSION : '0' ), // The default names the site.
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::result( 0, null, 0 );
		}
		return self::result(
			(int) wp_remote_retrieve_response_code( $response ),
			json_decode( (string) wp_remote_retrieve_body( $response ), true ),
			(int) wp_remote_retrieve_header( $response, 'retry-after' )
		);
	}

	/**
	 * Headers that sign a request.
	 *
	 * @param string $method    Method.
	 * @param string $target    Path and query as sent.
	 * @param string $json      Body.
	 * @param string $timestamp Unix time.
	 * @param string $nonce     32 hexadecimal digits that are used only once.
	 * @return string[]
	 */
	public function headers( $method, $target, $json, $timestamp, $nonce ) {
		$digest  = hash( 'sha256', $json );
		$headers = array(
			'X-TH-Timestamp'      => $timestamp,
			'X-TH-Nonce'          => $nonce,
			'X-TH-Content-SHA256' => $digest,
			'X-TH-Signature'      => $this->keys->sign( implode( "\n", array( self::SCHEME, $method, $target, $this->site_id, $timestamp, $nonce, $digest ) ) ),
		);
		return '' === $this->site_id ? $headers : array( 'X-TH-Site' => $this->site_id ) + $headers;
	}

	/**
	 * Result of a request.
	 *
	 * @param int   $status HTTP status, 0 without an answer.
	 * @param mixed $data   Decoded answer.
	 * @param int   $wait   Seconds to wait.
	 * @return array See send().
	 */
	private static function result( $status, $data, $wait ) {
		$ok   = $status >= 200 && $status < 300 && is_array( $data );
		$code = is_array( $data ) && isset( $data['error']['code'] ) ? $data['error']['code'] : '';
		$code = is_string( $code ) && preg_match( self::CODE, $code ) ? $code : 'unreachable';
		return array(
			'ok'     => $ok,
			'status' => $status,
			'code'   => $ok ? '' : $code,
			'data'   => is_array( $data ) ? $data : array(),
			'wait'   => max( 0, min( DAY_IN_SECONDS, $wait ) ),
		);
	}
}

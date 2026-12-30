<?php
/**
 * Comparison of one request with the firewall rules.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Goes through a request once and notes which conditions of the rules are met.
 *
 * How a request is compared is part of the protocol of the service, which tries each rule on ordinary requests in the same
 * way before it sends it. tests/fixtures/site-protocol.json has requests with the rules that have to match. This class
 * has no WordPress dependency.
 */
final class Inspection {

	/**
	 * How much of a request is looked at: bytes of text, in all forms in which it is compared but without files that are
	 * encoded in it, and values that are more than a plain word or number. The rest of a larger request is let through,
	 * because imports and other software send such requests as well, but it is reported: an attack could hide behind the
	 * first part. The same goes for the time in seconds.
	 */
	const MAX_BYTES   = 2097152;
	const MAX_VALUES  = 50000;
	const MAX_SECONDS = 3;

	/** Bytes of the location of a match that are kept. */
	const MAX_NAME = 191;

	/** Text of this many bytes takes long enough to look at the clock after each pattern. */
	const LONG_TEXT = 4096;

	/**
	 * Rules, see Rules::built_in().
	 *
	 * @var array[]
	 */
	private $rules;

	/**
	 * Tells whether an exception covers a rule at a location.
	 *
	 * @var callable|null
	 */
	private $is_excepted;

	/**
	 * Patterns of the conditions that are not met yet, by the ID they have here.
	 *
	 * @var string[]
	 */
	private $patterns = array();

	/**
	 * What belongs to a condition: ID => {index of the rule, whether it is the last one of the rule}.
	 *
	 * @var array[]
	 */
	private $owners = array();

	/**
	 * Conditions that look at everything in a target: target => IDs.
	 *
	 * @var array[]
	 */
	private $general = array(
		'agent' => array(),
		'path'  => array(),
		'query' => array(),
		'body'  => array(),
	);

	/**
	 * Conditions that look at one field: target => name => IDs.
	 *
	 * @var array[]
	 */
	private $named = array(
		'query' => array(),
		'body'  => array(),
	);

	/**
	 * Number of conditions of each rule that are not met yet.
	 *
	 * @var int[]
	 */
	private $missing = array();

	/**
	 * Where the last condition of a rule was met: index of the rule => {location, excerpt}.
	 *
	 * @var array[]
	 */
	private $places = array();

	/**
	 * Condition that also looks for code in encoded files, -1 for none.
	 *
	 * @var int
	 */
	private $code = -1;

	/**
	 * Results, see run().
	 *
	 * @var array[]
	 */
	private $matches = array();

	/**
	 * First part of the request that was not checked completely.
	 *
	 * @var array|null
	 */
	private $limit = null;

	/**
	 * Whether a rule that blocks matched or the limit is reached.
	 *
	 * @var bool
	 */
	private $is_over = false;

	/**
	 * Bytes and values that were looked at.
	 *
	 * @var int
	 */
	private $bytes = 0;

	/**
	 * See $bytes.
	 *
	 * @var int
	 */
	private $values = 0;

	/**
	 * Plain values that were looked at.
	 *
	 * @var int
	 */
	private $plain = 0;

	/**
	 * Time in nanoseconds at which the inspection ends.
	 *
	 * @var int|float
	 */
	private $ends_at = 0;

	/**
	 * Where the inspection is: a name of the part and the keys below it.
	 *
	 * @var string
	 */
	private $part = '';

	/**
	 * See $part.
	 *
	 * @var array
	 */
	private $keys = array();

	/**
	 * Constructor.
	 *
	 * @param array[]       $rules       Rules, see Rules::built_in().
	 * @param callable|null $is_excepted Gets the ID of a rule and a location.
	 */
	public function __construct( array $rules, $is_excepted = null ) {
		$this->rules       = array_values( $rules );
		$this->is_excepted = $is_excepted;
		foreach ( $this->rules as $index => $rule ) {
			$this->missing[ $index ] = count( $rule['conditions'] );
			foreach ( $rule['conditions'] as $number => $condition ) {
				$id                    = count( $this->patterns );
				$this->patterns[ $id ] = $condition['pattern'];
				$this->owners[ $id ]   = array( $index, count( $rule['conditions'] ) - 1 === $number );
				foreach ( $condition['targets'] as $target ) {
					if ( null === $condition['name'] ) {
						$this->general[ $target ][] = $id;
					} else {
						$this->named[ $target ][ $condition['name'] ][] = $id;
					}
				}
				if ( Rules::CODE_RULE === $rule['id'] && null === $condition['name'] ) {
					$this->code = $id;
				}
			}
		}
	}

	/**
	 * Compares a request with the rules.
	 *
	 * @param array $request {agent, path, query, body, json, is_cut}. The first two are text, the next three fields as PHP
	 *                       makes them. The last one is optional and says that the JSON body is too large to read.
	 * @return array[] List of {id, category, action, location, excerpt}: the rules that only record, then the first one
	 *                 that blocks. Without one that blocks, the last entry can be the first part that was not checked
	 *                 completely, see Rules::limit().
	 */
	public function run( array $request ) {
		$this->ends_at = hrtime( true ) + 1000000000 * self::MAX_SECONDS;
		$this->part    = 'header:user-agent';
		$this->compare( $request['agent'], $this->general['agent'], -1 );
		if ( ! $this->is_over ) {
			$this->part = 'path';
			$this->compare( $request['path'], $this->general['path'], -1 );
		}
		foreach ( array(
			'query' => 'query',
			'body'  => 'body',
			'json'  => 'body',
		) as $part => $target ) {
			if ( ! $this->is_over ) {
				$this->part = $part;
				$this->walk( $request[ $part ], $target, array(), 0, -1 );
			}
		}
		if ( ! empty( $request['is_cut'] ) ) {
			$this->give_up( 'More than the firewall looks at' );
		}
		if ( $this->limit && ( ! $this->matches || Rules::BLOCK !== end( $this->matches )['action'] ) ) {
			$this->matches[] = $this->limit;
		}
		return $this->matches;
	}

	/**
	 * Goes through fields and everything below them.
	 *
	 * A condition for the field "role" looks at everything below a key of that name, however deep it is, and at the names
	 * of the keys there. Whoever sends the request chooses these names.
	 *
	 * For the same reason only a field of the request itself is left out as a secret. A value below another field is
	 * compared whatever its name is, because "ids[token]" reaches a plugin that goes through "ids". What it holds is not
	 * recorded, because "form[password]" can be a real password.
	 *
	 * @param array  $data   Fields.
	 * @param string $target Target of the conditions.
	 * @param int[]  $within Conditions for the fields above.
	 * @param int    $depth  Number of keys above.
	 * @param int    $secret Depth of the first key above that is the name of a secret, -1 for none.
	 */
	private function walk( array $data, $target, array $within, $depth, $secret ) {
		foreach ( $data as $key => $value ) {
			$this->keys[ $depth ] = $key;

			$inside = $within;
			$hidden = $secret;
			if ( is_string( $key ) ) {
				$this->look( $key, $target, $within, $depth, $secret );
				if ( $this->is_over ) {
					return;
				}
				if ( Rules::is_secret( $key ) ) {
					if ( 0 === $depth ) {
						continue;
					}
					$hidden = $secret < 0 ? $depth : $secret;
				}
				if ( isset( $this->named[ $target ][ $key ] ) ) {
					$inside = array_merge( $within, $this->named[ $target ][ $key ] );
				}
			}
			if ( is_array( $value ) ) {
				$this->walk( $value, $target, $inside, $depth + 1, $hidden );
			} elseif ( is_string( $value ) || ( $inside && is_scalar( $value ) ) ) { // A number or a truth value is plain, see look().
				$this->look( (string) $value, $target, $inside, $depth, $hidden );
			}
			if ( $this->is_over ) {
				return;
			}
		}
	}

	/**
	 * Looks at a name or a value.
	 *
	 * @param string $value  Text.
	 * @param string $target Target of the conditions.
	 * @param int[]  $within Conditions for the fields above.
	 * @param int    $depth  Number of keys above.
	 * @param int    $secret See walk().
	 */
	private function look( $value, $target, array $within, $depth, $secret ) {
		$text = Rules::reduce( $value );
		if ( '' === $text ) {
			$this->bytes += strlen( $value ) >> 4; // The check of a plain value takes little time, but there can be a million of them.
			if ( 0 === ( ++$this->plain & 1023 ) && ! $this->count( 0, $depth, $secret ) ) {
				return;
			}
		} else {
			++$this->values;
			$this->compare( $text, $this->general[ $target ], $depth, $secret );
		}
		if ( ! $this->is_over && isset( $this->patterns[ $this->code ] ) && Rules::has_code( $value ) && in_array( $this->code, $this->general[ $target ], true ) ) {
			$this->meet( $this->code, $value, 0, $depth, $secret );
		}
		// These look for certain words, so they see plain values and encoded files as well.
		if ( $within && ! $this->is_over ) {
			$this->compare( $value, $within, $depth, $secret );
		}
		if ( ! $this->is_over && ( $this->bytes > self::MAX_BYTES || $this->values > self::MAX_VALUES ) ) {
			$this->give_up( 'More than the firewall looks at', $depth, $secret );
			$this->is_over = true;
		}
	}

	/**
	 * Compares a text with conditions, as long as there was not too much before it.
	 *
	 * @param string $text   Raw text.
	 * @param int[]  $ids    Conditions.
	 * @param int    $depth  Depth of the current key, -1 outside of fields.
	 * @param int    $secret See walk().
	 */
	private function compare( $text, array $ids, $depth, $secret = -1 ) {
		if ( ! $ids || ! $this->count( strlen( $text ), $depth, $secret ) ) {
			return;
		}
		foreach ( Rules::texts( $text ) as $number => $form ) {
			$size = strlen( $form );
			if ( $number > 0 && ! $this->count( $size, $depth, $secret ) ) {
				return;
			}
			foreach ( $ids as $id ) {
				if ( ! isset( $this->patterns[ $id ] ) ) {
					continue;
				}
				$at = Rules::find( $this->patterns[ $id ], $form );
				if ( false === $at ) {
					$this->give_up( $this->rules[ $this->owners[ $id ][0] ]['id'], $depth, $secret );
				} elseif ( null !== $at ) {
					$this->meet( $id, $form, $at, $depth, $secret );
				}
				if ( $this->is_over || ( $size > self::LONG_TEXT && ! $this->count( 0, $depth, $secret ) ) ) {
					return;
				}
			}
		}
	}

	/**
	 * Counts what is looked at next.
	 *
	 * @param int $size   Bytes.
	 * @param int $depth  Depth of the current key.
	 * @param int $secret See walk().
	 * @return bool False when that is more than the firewall looks at.
	 */
	private function count( $size, $depth, $secret ) {
		$this->bytes += $size;
		if ( $this->bytes <= self::MAX_BYTES && $this->values <= self::MAX_VALUES && hrtime( true ) < $this->ends_at ) {
			return true;
		}
		$this->give_up( 'More than the firewall looks at', $depth, $secret );
		$this->is_over = true;
		return false;
	}

	/**
	 * Notes that a condition is met. An exception covers a rule where its last condition is met: the ones before it say
	 * which requests the rule is about.
	 *
	 * @param int    $id     Condition.
	 * @param string $text   Text that matched.
	 * @param int    $at     Position of the match.
	 * @param int    $depth  Depth of the current key.
	 * @param int    $secret See walk().
	 */
	private function meet( $id, $text, $at, $depth, $secret ) {
		list( $index, $is_last ) = $this->owners[ $id ];
		if ( $is_last ) {
			$location = $this->location( $depth, $secret );
			if ( $this->is_excepted && call_user_func( $this->is_excepted, $this->rules[ $index ]['id'], $location ) ) {
				return;
			}
			$this->places[ $index ] = array( $location, $secret < 0 ? Rules::excerpt( $text, $at ) : '' );
		}
		unset( $this->patterns[ $id ] );
		--$this->missing[ $index ];
		if ( $this->missing[ $index ] > 0 ) {
			return;
		}
		$rule            = $this->rules[ $index ];
		$this->matches[] = array(
			'id'       => $rule['id'],
			'category' => $rule['category'],
			'action'   => $rule['action'],
			'location' => $this->places[ $index ][0],
			'excerpt'  => $this->places[ $index ][1],
		);
		$this->is_over   = Rules::BLOCK === $rule['action'];
	}

	/**
	 * Notes that something was not checked completely. An attack may still follow, so this does not end the inspection.
	 *
	 * @param string $reason What was left out.
	 * @param int    $depth  Depth of the current key.
	 * @param int    $secret See walk().
	 */
	private function give_up( $reason, $depth = -1, $secret = -1 ) {
		if ( ! $this->limit ) {
			$this->limit = Rules::limit( $reason ) + array( 'location' => $this->location( $depth, $secret ) );
		}
	}

	/**
	 * Part of the request for the log, for example "body:form:name". Below the name of a secret it ends with that name.
	 *
	 * @param int $depth  Depth of the current key, -1 outside of fields.
	 * @param int $secret See walk().
	 * @return string
	 */
	private function location( $depth, $secret ) {
		$location = $this->part;
		$last     = $secret < 0 ? $depth : $secret;
		for ( $i = 0; $i <= $last; $i++ ) {
			$location .= ':' . self::name( $this->keys[ $i ] );
			if ( strlen( $location ) >= self::MAX_NAME ) {
				break;
			}
		}
		return substr( $location, 0, self::MAX_NAME );
	}

	/**
	 * Name of a field for the log. No two fields may look the same there, because exceptions are made from it: what the
	 * log would remove or change, and the ":" between the parts, is written as a backslash and two hexadecimal digits.
	 *
	 * @param int|string $key Name.
	 * @return string
	 */
	private static function name( $key ) {
		$key  = substr( (string) $key, 0, self::MAX_NAME );
		$text = preg_match( '//u', $key ) ? '' : '\x80-\xFF';
		return (string) preg_replace_callback(
			'/[\x00-\x1F\x7F%:\\\\\[\]' . $text . ']|^ | $|(?<= ) /D',
			function ( $found ) {
				return sprintf( '\\%02X', ord( $found[0] ) );
			},
			$key
		);
	}
}

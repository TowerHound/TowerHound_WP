<?php
/**
 * The firewall rules that are in use.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Connect\Trust;
use TowerHound\Rules\Package;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps a copy of the firewall rules from the last signed package, see RuleStore.
 *
 * The rules are needed on every request, so the copy is an autoloaded option, like the list of Blocks. It is made when a
 * package arrives and by WP-Cron, never while a visitor waits. Whenever there is no copy that can be used, the rules that
 * come with the plugin are in force.
 */
final class RuleSet {

	/** Checksum, line break and JSON {format, source, version, rules, left_out}. Empty for the built-in rules. */
	const OPTION = 'towerhound_firewall_rules';

	/** Changes when this class writes the copy in another way. */
	const FORMAT = 1;

	/** Bytes of the largest copy. WordPress loads it with every request. */
	const MAX_BYTES = 524288;

	/** Seconds that trying out new rules may take. */
	const TRIAL_SECONDS = 10;

	/**
	 * Rules of this request, null before they are needed.
	 *
	 * @var array|null
	 */
	private static $active = null;

	/**
	 * Creates the option when it does not exist, see Blocks::install().
	 */
	public static function install() {
		Options::add( self::OPTION, '', true );
	}

	/**
	 * Rules that are in force.
	 *
	 * @return array {version: of the package, 0 for the built-in rules; rules: see Rules::built_in(), those of a package
	 *               have a title as well; left_out: rules of the package that cannot be used here, ID => title}
	 */
	public static function active() {
		if ( null === self::$active ) {
			$copy         = self::read();
			self::$active = $copy ? $copy : array(
				'version'  => 0,
				'rules'    => Rules::built_in(),
				'left_out' => array(),
			);
		}
		return self::$active;
	}

	/**
	 * Makes the copy of a package that was checked, unless it is there already. It is made again after an update of the
	 * plugin or of PHP, because these decide which rules can be used. Without a package the copy goes as well: the key that
	 * signed it may not be trusted any more.
	 *
	 * @param array|null $package Package, see RuleStore::current().
	 */
	public static function take( $package ) {
		if ( ! $package ) {
			if ( '' !== Options::get( self::OPTION, '' ) ) {
				Options::update( self::OPTION, '', true );
				self::forget();
			}
			return;
		}
		$source = implode( ' ', array( $package['version'], $package['channel'], TOWERHOUND_VERSION, PCRE_VERSION ) );
		$stored = self::decode( Options::get( self::OPTION, '' ) );
		if ( $stored && $stored['source'] === $source ) {
			return;
		}
		$set  = Package::firewall( $package );
		$set  = $set ? self::try_out( $set ) : null;
		$text = '';
		// Without any rule the firewall would be off, and that is not for a package to decide.
		if ( $set && $set['rules'] ) {
			foreach ( $set['rules'] as &$rule ) {
				foreach ( $rule['conditions'] as &$condition ) {
					$condition['pattern'] = base64_encode( $condition['pattern'] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- a pattern can hold any byte, and other scanners must not take the list for an attack.
				}
				unset( $condition );
			}
			unset( $rule );
			$text = (string) wp_json_encode(
				array(
					'format'  => self::FORMAT,
					'source'  => $source,
					'version' => $package['version'],
				) + $set
			);
			$text = '' === $text || strlen( $text ) > self::MAX_BYTES ? '' : md5( $text ) . "\n" . $text;
		}
		Options::update( self::OPTION, $text, true );
		self::forget();
	}

	/**
	 * Rules that protect the site less than the built-in ones do: those that the package turned off or lets only record,
	 * and those that cannot be used on this server.
	 *
	 * @return string[] Rule ID => off, log or unusable.
	 */
	public static function weakened() {
		$active = self::active();
		if ( 0 === $active['version'] ) {
			return array();
		}
		$actions = array_column( $active['rules'], 'action', 'id' );
		$list    = array();
		foreach ( Rules::built_in() as $rule ) {
			if ( ! isset( $actions[ $rule['id'] ] ) ) {
				$list[ $rule['id'] ] = 'off';
			} elseif ( Rules::BLOCK !== $actions[ $rule['id'] ] ) {
				$list[ $rule['id'] ] = 'log';
			}
		}
		return array_fill_keys( array_map( 'strval', array_keys( $active['left_out'] ) ), 'unusable' ) + $list;
	}

	/**
	 * Title of a rule from the package.
	 *
	 * @param string $id Rule ID.
	 * @return string Empty when the package does not have the rule.
	 */
	public static function title( $id ) {
		$active = self::active();
		$titles = $active['left_out'] + array_column( $active['rules'], 'title', 'id' );
		return isset( $titles[ $id ] ) ? $titles[ $id ] : '';
	}

	/**
	 * Forgets what this request has read.
	 */
	public static function forget() {
		self::$active = null;
	}

	/**
	 * Leaves out the rules with a pattern that PHP on this server cannot read or that is slow. When the plugin has a rule
	 * with the same ID, its conditions are used instead. They were tried before the release of the plugin.
	 *
	 * @param array $set Result of Package::firewall().
	 * @return array The same without these rules.
	 */
	private static function try_out( array $set ) {
		$ends_at = hrtime( true ) + 1000000000 * self::TRIAL_SECONDS;
		$known   = array();
		$own     = array();
		foreach ( Rules::built_in() as $rule ) {
			$known[ $rule['conditions'][0]['pattern'] ] = true;
			$own[ $rule['id'] ]                         = $rule['conditions'];
		}
		$rules = array();
		foreach ( $set['rules'] as $rule ) {
			foreach ( $rule['conditions'] as $condition ) {
				if ( ! Trial::passes( $condition['pattern'], isset( $known[ $condition['pattern'] ] ) ? 0 : $ends_at ) ) {
					if ( ! isset( $own[ $rule['id'] ] ) ) {
						$set['left_out'][ $rule['id'] ] = $rule['title'];
						continue 2;
					}
					$rule['conditions'] = $own[ $rule['id'] ];
					break;
				}
			}
			$rules[] = $rule;
		}
		$set['rules'] = $rules;
		return $set;
	}

	/**
	 * Reads the copy.
	 *
	 * @return array|null See active(). Null when the built-in rules are to be used.
	 */
	private static function read() {
		$copy = self::decode( Options::get( self::OPTION, '' ) );
		// After an update of the plugin its own rules can be newer than the copy, or it may no longer trust the key of the
		// package. Only take() can tell, so the copy that another version of the plugin made is not used.
		if ( ! $copy || $copy['version'] < Trust::RULES_LOWEST || TOWERHOUND_VERSION !== explode( ' ', $copy['source'] )[2] ) {
			return null;
		}
		foreach ( $copy['rules'] as &$rule ) {
			foreach ( $rule['conditions'] as &$condition ) {
				$condition['pattern'] = base64_decode( $condition['pattern'] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see take().
			}
			unset( $condition );
		}
		unset( $rule );
		return $copy;
	}

	/**
	 * Reads the option. The checksum tells a copy that was cut or changed by accident, for example when the address of the
	 * site was replaced in the whole database.
	 *
	 * @param mixed $text Value of the option.
	 * @return array|null Null when it is empty or damaged.
	 */
	private static function decode( $text ) {
		if ( ! is_string( $text ) || strlen( $text ) < 34 || md5( substr( $text, 33 ) ) !== substr( $text, 0, 32 ) ) {
			return null;
		}
		$copy = json_decode( substr( $text, 33 ), true );
		return is_array( $copy ) && isset( $copy['format'] ) && self::FORMAT === $copy['format'] ? $copy : null;
	}
}

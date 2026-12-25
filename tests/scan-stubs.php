<?php
/**
 * A site that can be scanned: the tables of the scanner, the firewall and the logins are real ones in SQLite, made from the statements of the Schema
 * class. The other tables are those of connect-stubs.php.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/connect-stubs.php';

class TowerHound_Scan_Database extends TowerHound_Command_Database {
	const TABLES = '/\bwp_th_(?:files|scans|changes|findings|firewall_log|login_failures|lockouts)\b/';

	/** The server ends the request at this statement: nothing is written after it, until the next request starts. */
	public $dies_at = '';
	public $is_dead = false;

	private $pdo;

	public function __construct() {
		$this->pdo = new PDO( 'sqlite::memory:' );
		$this->pdo->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION );
		preg_match_all( "/CREATE TABLE \{\\\$t\['(files|scans|changes|findings|firewall_log|login_failures|lockouts)'\]\} \((.*?)\n\) /s", file_get_contents( dirname( __DIR__ ) . '/src/Support/Schema.php' ), $tables, PREG_SET_ORDER );
		foreach ( $tables as $table ) {
			$columns = preg_replace( '/^\s*(?:PRIMARY |UNIQUE )?KEY .*$/m', '', $table[2] );
			$columns = str_replace( array( 'bigint(20) unsigned NOT NULL AUTO_INCREMENT', ' unsigned' ), array( 'INTEGER PRIMARY KEY', '' ), $columns );
			$this->pdo->exec( "CREATE TABLE wp_th_{$table[1]} (" . rtrim( $columns, ", \n" ) . ')' );
		}
	}

	// Values are strings, as in MySQL.
	private function rows( $sql ) {
		return array_map(
			function ( $row ) {
				return array_map(
					function ( $value ) {
						return null === $value ? null : (string) $value;
					},
					$row
				);
			},
			$this->pdo->query( $sql )->fetchAll( PDO::FETCH_ASSOC )
		);
	}
	private function run( $sql, array $values ) {
		if ( $this->is_dead || $sql === $this->dies_at ) {
			$this->is_dead = true;
			throw new Exception( 'Maximum execution time exceeded' );
		}
		$statement = $this->pdo->prepare( $sql );
		$statement->execute( array_values( $values ) );
		return $statement->rowCount();
	}
	public function esc_like( $text ) {
		return $text;
	}
	public function query( $sql ) {
		return preg_match( self::TABLES, $sql ) ? $this->run( $sql, array() ) : parent::query( $sql );
	}
	public function insert( $table, $row ) {
		if ( ! preg_match( self::TABLES, $table ) ) {
			return parent::insert( $table, $row );
		}
		$this->run( "INSERT INTO $table (" . implode( ', ', array_keys( $row ) ) . ') VALUES (' . implode( ', ', array_fill( 0, count( $row ), '?' ) ) . ')', $row );
		$this->insert_id = (int) $this->pdo->lastInsertId();
		return 1;
	}
	public function update( $table, $data, $where ) {
		return preg_match( self::TABLES, $table )
			? $this->run( "UPDATE $table SET " . implode( ' = ?, ', array_keys( $data ) ) . ' = ? WHERE ' . implode( ' = ? AND ', array_keys( $where ) ) . ' = ?', array_merge( array_values( $data ), array_values( $where ) ) )
			: parent::update( $table, $data, $where );
	}
	public function delete( $table, $where ) {
		return preg_match( self::TABLES, $table ) ? $this->run( "DELETE FROM $table WHERE " . implode( ' = ? AND ', array_keys( $where ) ) . ' = ?', $where ) : parent::delete( $table, $where );
	}
	public function get_results( $sql ) {
		return preg_match( self::TABLES, $sql ) ? $this->rows( $sql ) : parent::get_results( $sql );
	}
	public function get_row( $sql, $output = 'OBJECT' ) {
		if ( ! preg_match( self::TABLES, $sql ) ) {
			return parent::get_row( $sql, $output );
		}
		$rows = $this->rows( $sql );
		return $rows ? ( ARRAY_A === $output ? $rows[0] : (object) $rows[0] ) : null;
	}
	public function get_col( $sql ) {
		return array_map( 'current', $this->rows( $sql ) );
	}
	public function get_var( $sql ) {
		if ( ! preg_match( self::TABLES, $sql ) ) {
			return parent::get_var( $sql );
		}
		$column = $this->get_col( $sql );
		return $column ? $column[0] : null;
	}
}

function wp_remote_post( $url, $args ) {}
function wp_generate_password( $length, $special = true ) {
	return str_repeat( 'a', $length );
}

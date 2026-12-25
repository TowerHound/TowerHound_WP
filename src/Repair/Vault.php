<?php
/**
 * Storage of quarantined and replaced files.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Support\PrivateDir;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- streams keep the memory use low for large files; WP_Filesystem has none.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Keeps copies of files in the uploads directory in a form that no server can run.
 *
 * The content is stored as base64, which cannot contain a PHP tag, under a random name without a PHP extension. The
 * directory has a random name as well and refuses web requests where the server reads .htaccess files.
 */
final class Vault {

	/**
	 * Option with the name of the directory.
	 */
	const OPTION = 'towerhound_vault';

	/**
	 * Bytes read at once. Divisible by 3, so that the encoded parts can be joined.
	 */
	const CHUNK = 393216;

	/**
	 * Absolute path of the directory.
	 *
	 * @param bool $create Whether to create it.
	 * @return string Empty when there is none.
	 */
	public static function dir( $create = false ) {
		return self::place()->path( $create );
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( self::OPTION, 'quarantine' );
	}

	/**
	 * Stores a copy of a file and makes sure that the copy can be read back.
	 *
	 * @param string $abs Absolute path.
	 * @return array|null {vault_file, sha256, size, mode, mtime}, or null when it did not work.
	 */
	public static function store( $abs ) {
		$dir = self::dir( true );
		$in  = '' !== $dir ? @fopen( $abs, 'rb' ) : false;
		if ( ! $in ) {
			return null;
		}
		$name = bin2hex( random_bytes( 16 ) ) . '.quarantine';
		$out  = SafeFile::create( $dir . '/' . $name );
		$stat = fstat( $in );
		$hash = hash_init( 'sha256' );
		$size = 0;
		$done = (bool) $out;
		while ( $done && ! feof( $in ) ) {
			$part = stream_get_contents( $in, self::CHUNK );
			if ( ! is_string( $part ) ) {
				$done = false;
				break;
			}
			hash_update( $hash, $part );
			$size += strlen( $part );
			$text  = base64_encode( $part ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- makes the stored file harmless.
			$done  = strlen( $text ) === @fwrite( $out, $text );
		}
		fclose( $in );
		$done = $out && fclose( $out ) && $done;
		$sha  = hash_final( $hash );
		if ( ! $done || self::copy( $name, null ) !== $sha ) {
			self::delete( $name );
			return null;
		}
		return array(
			'vault_file' => $name,
			'sha256'     => $sha,
			'size'       => $size,
			'mode'       => $stat['mode'] & 07777,
			'mtime'      => $stat['mtime'],
		);
	}

	/**
	 * Creates a file with the original content of a stored one.
	 *
	 * @param string $name   Name in the vault.
	 * @param string $sha256 Expected hash of the content.
	 * @param string $abs    Absolute path of the new file.
	 * @return bool False when the stored copy is missing or damaged; there is no new file then.
	 */
	public static function extract( $name, $sha256, $abs ) {
		$out = SafeFile::create( $abs );
		if ( ! $out ) {
			return false;
		}
		$sha  = self::copy( $name, $out );
		$done = fclose( $out ) && $sha === $sha256;
		if ( ! $done ) {
			@unlink( $abs );
		}
		return $done;
	}

	/**
	 * Decodes a stored file.
	 *
	 * @param string        $name Name in the vault.
	 * @param resource|null $out  Where to write the content, null to only read it.
	 * @return string SHA-256 of the content, empty when something went wrong.
	 */
	private static function copy( $name, $out ) {
		$file = self::file( $name );
		$in   = '' !== $file && ! is_link( $file ) ? @fopen( $file, 'rb' ) : false;
		if ( ! $in ) {
			return '';
		}
		$hash = hash_init( 'sha256' );
		$done = true;
		while ( $done && ! feof( $in ) ) {
			$part = base64_decode( (string) stream_get_contents( $in, self::CHUNK / 3 * 4 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- reads what store() has written.
			$done = is_string( $part ) && ( ! $out || strlen( $part ) === @fwrite( $out, $part ) );
			if ( $done ) {
				hash_update( $hash, $part );
			}
		}
		fclose( $in );
		return $done ? hash_final( $hash ) : '';
	}

	/**
	 * Deletes a stored file.
	 *
	 * @param string $name Name in the vault.
	 */
	public static function delete( $name ) {
		$file = self::file( $name );
		if ( '' !== $file && ( is_file( $file ) || is_link( $file ) ) ) {
			@unlink( $file );
		}
	}

	/**
	 * Absolute path of a stored file.
	 *
	 * @param string $name Name in the vault.
	 * @return string Empty for names that store() does not give.
	 */
	private static function file( $name ) {
		$dir = self::dir();
		return '' !== $dir && preg_match( '/^[a-f0-9]{32}\.quarantine$/D', $name ) ? $dir . '/' . $name : '';
	}

	/**
	 * Deletes the directory with everything that TowerHound put there (uninstall only).
	 */
	public static function destroy() {
		self::place()->destroy( '[a-f0-9]{32}\.quarantine' );
	}
}

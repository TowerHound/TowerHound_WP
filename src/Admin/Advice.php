<?php
/**
 * Explanations of findings.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * For every rule: why the file was reported and what to do about it.
 */
final class Advice {

	/**
	 * Explanation of a rule.
	 *
	 * @param string $rule_id Rule or signature ID.
	 * @return array {why: string, steps: string[]}
	 */
	public static function get( $rule_id ) {
		$all = self::texts();
		if ( isset( $all[ $rule_id ] ) ) {
			return $all[ $rule_id ];
		}
		if ( Labels::is_known_malware( $rule_id ) ) {
			return array(
				'why'   => __( 'This file matches a sample of known malware. It is the same file, or it contains the same piece of code.', 'towerhound' ),
				'steps' => self::steps_malware(),
			);
		}
		return array(
			'why'   => __( 'The content of this file matches a pattern that is common in malicious code.', 'towerhound' ),
			'steps' => self::steps_code(),
		);
	}

	/**
	 * Steps for a file that most likely is malicious.
	 *
	 * @return string[]
	 */
	private static function steps_malware() {
		return array(
			__( 'Compare the file with a clean copy of the same plugin, theme or WordPress version. If it is not part of it, treat it as malicious.', 'towerhound' ),
			__( 'Choose “Fix this file” below. It replaces the file with the original from WordPress.org, or moves it to quarantine if there is none.', 'towerhound' ),
			__( 'When all of them are gone, open “After an attack” above the list of findings. There you log everybody out and reset passwords. Then change the password of the database and run the scan again.', 'towerhound' ),
		);
	}

	/**
	 * Steps for code that may be legitimate.
	 *
	 * @return string[]
	 */
	private static function steps_code() {
		return array(
			__( 'Compare the file with a clean copy of the plugin or theme it belongs to. If both are the same, ignore this finding.', 'towerhound' ),
			__( 'If they differ, or you don’t know the file, choose “Fix this file” below.', 'towerhound' ),
		);
	}

	/**
	 * Steps for server configuration files.
	 *
	 * @return string[]
	 */
	private static function steps_server() {
		return array(
			__( 'Ask your host or developer whether they added these lines.', 'towerhound' ),
			__( 'If nobody did, remove the lines, look for other new files on the site and run the scan again.', 'towerhound' ),
		);
	}

	/**
	 * Steps for WordPress core files that differ from the official release.
	 *
	 * @return string[]
	 */
	private static function steps_core() {
		return array(
			__( 'Open Dashboard > Updates and choose the option to re-install your WordPress version. This restores the core files and keeps your content.', 'towerhound' ),
			__( 'Come back here and check the file again.', 'towerhound' ),
		);
	}

	/**
	 * All explanations.
	 *
	 * @return array[]
	 */
	private static function texts() {
		return array(
			// Location and integrity rules.
			'location.php_in_uploads'      => array(
				'why'   => __( 'The uploads folder should only hold media. A PHP file here can run code if someone opens its address in a browser.', 'towerhound' ),
				'steps' => array(
					__( 'If you know the file, or the plugin that created it, ignore this finding.', 'towerhound' ),
					__( 'If you don’t, move it to quarantine with “Fix this file” below.', 'towerhound' ),
				),
			),
			'location.php_in_media'        => array(
				'why'   => __( 'This file looks like media but contains PHP code. Attackers hide code in images so that another file can load and run it.', 'towerhound' ),
				'steps' => array(
					__( 'If you have the original image or document, upload it again and delete this copy.', 'towerhound' ),
					__( 'If you don’t know the file, move it to quarantine with “Fix this file” below.', 'towerhound' ),
					__( 'Look for other findings that load this file, then run the scan again.', 'towerhound' ),
				),
			),
			'scan.too_large'               => array(
				'why'   => __( 'The file is bigger than the limit you set, so its content was not checked. This does not mean that something is wrong with it. If there are other findings about the file, take it seriously: code can be hidden from scanners by making a file larger, so they stay open.', 'towerhound' ),
				'steps' => array(
					__( 'To check it, raise “Largest file to check” under Settings and check the file again.', 'towerhound' ),
					__( 'If you know the file, ignore this finding.', 'towerhound' ),
				),
			),
			'scan.unreadable'              => array(
				'why'   => __( 'The web server is not allowed to read this file, so its content was not checked. Earlier findings about it stay open.', 'towerhound' ),
				'steps' => array(
					__( 'Set the file permissions to 644, or ask your host to do it.', 'towerhound' ),
					__( 'Come back here and check the file again.', 'towerhound' ),
				),
			),
			'scan.incomplete'              => array(
				'why'   => __( 'Part of the check gave up because the file is too complex for the limits of this server, or because it is a PHP configuration file that cannot be read completely. The other checks ran as usual, and earlier findings about this file stay open. Large scripts can cause this, but so can code that was written to get past scanners.', 'towerhound' ),
				'steps' => array(
					__( 'Compare the file with a clean copy of the plugin or theme it belongs to. If both are the same, ignore this finding.', 'towerhound' ),
					__( 'If you don’t know the file, move it to quarantine with “Fix this file” below.', 'towerhound' ),
				),
			),
			'core.modified'                => array(
				'why'   => __( 'This file is part of WordPress, but its content differs from the official release. Core files should never be edited, so a change often means that someone added code.', 'towerhound' ),
				'steps' => array_merge( array( __( 'Select “Compare with the original” below to see which lines were changed.', 'towerhound' ) ), self::steps_core() ),
			),
			'core.missing'                 => array(
				'why'   => __( 'This file is part of your WordPress version but is not on the server. It may have been deleted by hand, by a cleanup tool or by an update that did not finish.', 'towerhound' ),
				'steps' => array(
					__( 'If you removed it on purpose, for example readme.html, ignore this finding.', 'towerhound' ),
					__( 'If you didn’t, open Dashboard > Updates and choose the option to re-install your WordPress version.', 'towerhound' ),
				),
			),
			'core.unverified'              => array(
				'why'   => __( 'The web server is not allowed to read this WordPress file, so it could not be compared with the official release.', 'towerhound' ),
				'steps' => array(
					__( 'Set the file permissions to 644, or ask your host to do it.', 'towerhound' ),
					__( 'Come back here and check the file again.', 'towerhound' ),
				),
			),
			'core.unknown_file'            => array(
				'why'   => __( 'This file is in a folder that belongs to WordPress, but it is not part of your WordPress version. Attackers like these folders because few people look there.', 'towerhound' ),
				'steps' => array(
					__( 'If it is left over from an old WordPress version or was put there by your host, ignore this finding.', 'towerhound' ),
					__( 'If you don’t know it, move it to quarantine with “Fix this file” below.', 'towerhound' ),
				),
			),
			'core.unknown_root_php'        => array(
				'why'   => __( 'This PHP file is next to wp-config.php but is not part of WordPress. Anyone who knows its address can run it.', 'towerhound' ),
				'steps' => array(
					__( 'If you or your host put it there and still need it, ignore this finding.', 'towerhound' ),
					__( 'Delete old test files and backup copies. A copy of wp-config.php can expose your database password.', 'towerhound' ),
				),
			),

			// Test files.
			'test.signature'               => array(
				'why'   => __( 'This is the harmless TowerHound test file. The finding shows that the scanner works.', 'towerhound' ),
				'steps' => array( __( 'Delete the test file when you are done.', 'towerhound' ) ),
			),
			'test.eicar'                   => array(
				'why'   => __( 'This file contains the EICAR test text. It is harmless and exists only to test security tools.', 'towerhound' ),
				'steps' => array( __( 'Delete the test file when you are done.', 'towerhound' ) ),
			),

			// Code that runs request data.
			'php.eval_request'             => array(
				'why'   => __( 'The code takes text from a web request and runs it as PHP. Whoever sends the request controls the site. This is how most backdoors work.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.exec_request'             => array(
				'why'   => __( 'The code takes text from a web request and runs it as a command on the server. Normal plugins have no reason to do this.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.backtick_request'         => array(
				'why'   => __( 'The code puts text from a web request between backticks, which runs it as a command on the server.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.include_request'          => array(
				'why'   => __( 'The code loads whatever file a web request names. An attacker can use it to run a file they uploaded or to read private files.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.callable_request'         => array(
				'why'   => __( 'The code calls a function whose name comes from a web request, so the visitor decides what runs.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.create_function_request'  => array(
				'why'   => __( 'The code builds a new PHP function out of text from a web request, so the visitor decides what runs.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),

			// Obfuscation and hidden code.
			'php.preg_replace_eval'        => array(
				'why'   => __( 'The code uses an old option of regular expressions that runs the result as PHP. PHP 7 removed it. Very old plugins still contain it, and so do backdoors.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'php.eval_decoded'             => array(
				'why'   => __( 'The code unpacks hidden text and runs it as PHP. Malware does this to stay unreadable. A few commercial plugins do it to protect their license check.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'php.include_image'            => array(
				'why'   => __( 'The code loads an image, icon or text file as if it were PHP. Attackers keep their code in such files because nobody expects it there.', 'towerhound' ),
				'steps' => array(
					__( 'Look at the file named in the marked line. If it contains PHP code, delete both files.', 'towerhound' ),
					__( 'If this file belongs to a plugin or theme, replace it with a clean copy, then run the scan again.', 'towerhound' ),
				),
			),
			'php.webshell_marker'          => array(
				'why'   => __( 'The file contains the name of a known web shell, a tool that gives attackers a file manager and command line on your server.', 'towerhound' ),
				'steps' => self::steps_malware(),
			),
			'php.large_encoded_payload'    => array(
				'why'   => __( 'The code decodes a very long block of unreadable text. It can be harmless data such as an image or font, or hidden code.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'php.globals_obfuscation'      => array(
				'why'   => __( 'The code puts words together from single letters stored in a global variable. People don’t write code like this. Tools that hide code do.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'php.chr_obfuscation'          => array(
				'why'   => __( 'The code spells out text one character code at a time. Malware hides function names this way. Libraries for character sets and encodings do it for good reasons.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'php.hex_obfuscation'          => array(
				'why'   => __( 'The file contains a long text written as hexadecimal codes. This can hide code, but it is also common in libraries that handle binary data.', 'towerhound' ),
				'steps' => self::steps_code(),
			),

			// Weak upload and write code.
			'php.upload_by_name'           => array(
				'why'   => __( 'The code saves an uploaded file under the name the visitor chose. Without a check of the file type, someone can upload a PHP file and run it.', 'towerhound' ),
				'steps' => array(
					__( 'If the file belongs to a plugin or theme, update it and check the file again.', 'towerhound' ),
					__( 'If you don’t know the file, move it to quarantine with “Fix this file” below. Small upload scripts are often left behind by attackers.', 'towerhound' ),
				),
			),
			'php.write_request'            => array(
				'why'   => __( 'The code writes text from a web request into a file. An attacker can use it to put new code on your site.', 'towerhound' ),
				'steps' => array(
					__( 'If the file belongs to a plugin or theme, compare it with a clean copy. If both are the same, ignore this finding.', 'towerhound' ),
					__( 'If you don’t know the file, move it to quarantine with “Fix this file” below.', 'towerhound' ),
				),
			),

			// Scripts sent to visitors.
			'js.charcode_payload'          => array(
				'why'   => __( 'The script spells out a long text one character code at a time. Injected scripts do this to hide the address they send visitors to.', 'towerhound' ),
				'steps' => self::steps_code(),
			),
			'js.unescape_write'            => array(
				'why'   => __( 'The script decodes hidden text and writes it into the page. This is a common way to load ads, redirects or card skimmers for your visitors.', 'towerhound' ),
				'steps' => self::steps_code(),
			),

			// Server configuration.
			'server.prepend_from_uploads'  => array(
				'why'   => __( 'This setting makes the server run a file before or after every PHP page. The file is in a place where code should not be, such as uploads or a temporary folder.', 'towerhound' ),
				'steps' => self::steps_server(),
			),
			'server.search_redirect'       => array(
				'why'   => __( 'These rules send visitors who come from a search engine to another site. You would not notice it when you open the site directly.', 'towerhound' ),
				'steps' => self::steps_server(),
			),
			'server.php_handler_for_media' => array(
				'why'   => __( 'These rules make the server run images or text files as PHP, so a picture uploaded by an attacker can run code.', 'towerhound' ),
				'steps' => self::steps_server(),
			),
		);
	}
}

<?php
/**
 * Panel that quarantines or replaces the file of a finding.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Actions;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Ui;
use TowerHound\Repair\Originals;
use TowerHound\Repair\Repairs;
use TowerHound\Support\Network;
use TowerHound\Support\Paths;
use TowerHound\Vulnerabilities\Installed;

defined( 'ABSPATH' ) || exit;

/**
 * Shows what can be done with a file, what that means, and asks for the password.
 */
final class FixPanel {

	/**
	 * Prints the panel.
	 *
	 * @param array  $row    Finding.
	 * @param array  $fields Hidden fields of the list, see FindingsScreen.
	 * @param string $back   Address of the finding.
	 */
	public static function render( array $row, array $fields, $back ) {
		echo '<div class="th-block"><h3 class="th-h4">' . esc_html__( 'Fix this file', 'towerhound' ) . '</h3></div>';
		$refusal = Repairs::refusal( $row['path'] );
		if ( '' !== $refusal ) {
			Ui::note( 'medium', Actions::messages()[ $refusal ][1] );
			echo '<div class="th-actions"><a class="th-btn" data-th-nav="detail" href="' . esc_url( $back ) . '">' . esc_html__( 'Back', 'towerhound' ) . '</a></div>';
			return;
		}
		$warning = self::warning( $row['path'] );
		if ( '' !== $warning ) {
			Ui::note( 'medium', $warning );
		}

		$original = Originals::find( $row['path'] );
		Ui::form( 'fix_file', 'towerhound_fix_' . $row['id'], $fields, 'th-fix-form' );
		if ( is_array( $original ) ) {
			$name = $original['slug'] . ' ' . $original['version'];
			echo '<fieldset class="th-choices"><legend class="screen-reader-text">' . esc_html__( 'What to do with the file', 'towerhound' ) . '</legend>';
			$text = 'theme' === $original['type']
				/* translators: %s: name and version of a theme. */
				? __( 'Recommended. The file comes from the package of %s on WordPress.org. Changes that you or your developer made to this file are lost, but the current version is kept under Quarantine.', 'towerhound' )
				/* translators: %s: name and version of a plugin or of WordPress. */
				: __( 'Recommended. The file of %s is downloaded from WordPress.org and compared with the official checksum. Changes that you or your developer made to this file are lost, but the current version is kept under Quarantine.', 'towerhound' );
			self::choice( Repairs::REPLACE, __( 'Replace with the original', 'towerhound' ), sprintf( $text, $name ), true );
			self::choice( Repairs::QUARANTINE, __( 'Move to quarantine', 'towerhound' ), __( 'The file is taken away without a replacement. This can turn off parts of the plugin, theme or WordPress it belongs to.', 'towerhound' ), false );
			echo '</fieldset>';
		} else {
			echo '<input type="hidden" name="kind" value="' . esc_attr( Repairs::QUARANTINE ) . '">';
			echo '<p>' . esc_html(
				Originals::FAILED === $original
					? __( 'WordPress.org could not be reached, so TowerHound does not know whether there is an original of this file. You can try again later or move the file to quarantine.', 'towerhound' )
					: __( 'TowerHound found no original of this file on WordPress.org. That is normal for paid and custom plugins and themes, and for files that someone added. Quarantine is the right choice if the file is malicious.', 'towerhound' )
			) . '</p>';
			echo '<p>' . esc_html__( 'In quarantine the file is stored in a form that cannot run. You can put it back at any time.', 'towerhound' ) . '</p>';
		}
		echo '<p class="th-muted">' . esc_html__( 'TowerHound opens your site before and after the change. If it stops working, the file is put back by itself. This can take a minute.', 'towerhound' ) . '</p>';
		Confirm::field();
		echo '<div class="th-actions"><button type="submit" class="th-btn th-btn-primary">' . ( is_array( $original ) ? esc_html__( 'Fix file', 'towerhound' ) : esc_html__( 'Move to quarantine', 'towerhound' ) ) . '</button><a class="th-btn" data-th-nav="detail" href="' . esc_url( $back ) . '">' . esc_html__( 'Cancel', 'towerhound' ) . '</a></div></form>';
	}

	/**
	 * Prints one choice.
	 *
	 * @param string $value   Value.
	 * @param string $title   Title.
	 * @param string $help    Explanation.
	 * @param bool   $checked Whether it is selected.
	 */
	private static function choice( $value, $title, $help, $checked ) {
		echo '<div class="th-choice"><input type="radio" name="kind" id="' . esc_attr( 'th-kind-' . $value ) . '" value="' . esc_attr( $value ) . '" aria-describedby="' . esc_attr( 'th-kind-' . $value . '-help' ) . '"' . checked( $checked, true, false ) . '><div><label for="' . esc_attr( 'th-kind-' . $value ) . '">' . esc_html( $title ) . '</label><p class="th-muted" id="' . esc_attr( 'th-kind-' . $value . '-help' ) . '">' . esc_html( $help ) . '</p></div></div>';
	}

	/**
	 * Warning for files that the site depends on.
	 *
	 * @param string $path Stored path.
	 * @return string Empty for other files.
	 */
	private static function warning( $path ) {
		foreach ( array( get_stylesheet_directory(), get_template_directory() ) as $theme ) {
			if ( Paths::rel( $theme ) . '/functions.php' === $path ) {
				return __( 'Careful: this is the functions.php of your active theme. It runs on every page, and it often holds changes made for your site. Without them, parts of your site can disappear even if it still opens. If only a few lines are bad, remove them over SFTP instead.', 'towerhound' );
			}
		}
		if ( Network::is_on() && 'functions.php' === basename( $path ) && Paths::rel( get_theme_root() ) === dirname( $path, 2 ) ) {
			$installed = Installed::all();
			$theme     = Installed::THEME . "\t" . strtolower( basename( dirname( $path ) ) );
			if ( ! empty( $installed[ $theme ]['active'] ) ) {
				return __( 'Careful: this is the functions.php of a theme that other sites of your network use. It runs on every page of these sites, and TowerHound only checks whether the main site still opens. If only a few lines are bad, remove them over SFTP instead.', 'towerhound' );
			}
		}
		if ( 'wp-config.php' === basename( $path ) ) {
			return __( 'Careful: this is the configuration of another WordPress copy, such as a staging site. That copy stops working without the file, and TowerHound only checks the main site.', 'towerhound' );
		}
		if ( '.htaccess' === $path ) {
			if ( Network::is_on() ) {
				return __( 'Careful: this file also holds the rules that lead visitors to the sites of your network. After moving it, open Settings > Network Setup in the Network Admin and add the rules shown there again.', 'towerhound' );
			}
			return __( 'Careful: this file also holds the rules for your permalinks. After moving it, open Settings > Permalinks and save, so that WordPress writes them again.', 'towerhound' );
		}
		return '';
	}
}

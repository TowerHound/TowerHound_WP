<?php
/**
 * Checks the plugin in a network, see run.sh. Runs in WordPress as the main site and opens the sites from the outside as well.
 *
 * Users: "root" administrates the network, "anna" only the main site and site one.
 *
 * @package TowerHound
 */

use TowerHound\Admin\Actions;
use TowerHound\Connect\Commands;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Log;
use TowerHound\Login\LoginGuard;
use TowerHound\Login\Totp;
use TowerHound\Login\TwoFactor;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Options;
use TowerHound\Support\Settings;

require __DIR__ . '/helpers.php';
global $wpdb, $url, $browsers;
$url = array(
	'main' => getenv( 'MAIN' ),
	'one'  => getenv( 'ONE' ),
	'two'  => getenv( 'TWO' ),
);

function lab_options_of_curl( $ip ) {
	return array(
		CURLOPT_CONNECT_TO     => array( '::127.0.0.1:' . getenv( 'LAB_PORT' ) ),
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_TIMEOUT        => 60,
		CURLOPT_HTTPHEADER     => array( 'X-Test-Remote: ' . $ip ),
		CURLOPT_USERAGENT      => 'lab',
	);
}

/** Opens an address. Every user has a browser of their own. Returns {status, body}. */
function lab_open( $user, $address, $post = null, $ip = '198.51.100.1' ) {
	global $browsers;
	if ( ! isset( $browsers[ $user ] ) ) {
		$browsers[ $user ] = curl_init();
		curl_setopt( $browsers[ $user ], CURLOPT_COOKIEFILE, '' );
	}
	$curl = $browsers[ $user ];
	curl_setopt_array( $curl, lab_options_of_curl( $ip ) + array( CURLOPT_URL => $address, CURLOPT_HTTPGET => true ) );
	if ( null !== $post ) {
		curl_setopt( $curl, CURLOPT_POST, true );
		curl_setopt( $curl, CURLOPT_POSTFIELDS, http_build_query( $post ) );
	}
	$body = (string) curl_exec( $curl );
	wp_cache_flush(); // The other process may have changed something.
	Settings::flush_cache();
	Connection::fresh();
	$GLOBALS['lab_cookies'][ $user ] = curl_getinfo( $curl, CURLINFO_COOKIELIST );
	return array( (int) curl_getinfo( $curl, CURLINFO_RESPONSE_CODE ), $body );
}

/** Where the last answer sends the browser. */
function lab_redirect( $user ) {
	return (string) curl_getinfo( $GLOBALS['browsers'][ $user ], CURLINFO_REDIRECT_URL );
}

function lab_login( $user, $address, $password = null, $ip = '198.51.100.1' ) {
	return lab_open( $user, $address . '/wp-login.php', array( 'log' => $user, 'pwd' => null === $password ? $user . '-pass' : $password ), $ip );
}

/** A nonce as a page of WordPress would have it for this user, also for those who never get to see that page. */
function lab_nonce( $user, $action ) {
	foreach ( $GLOBALS['lab_cookies'][ $user ] as $line ) {
		$cookie = explode( "\t", $line );
		if ( LOGGED_IN_COOKIE === $cookie[5] ) {
			$_COOKIE[ LOGGED_IN_COOKIE ] = rawurldecode( $cookie[6] );
		}
	}
	wp_set_current_user( get_user_by( 'login', $user )->ID );
	$nonce = wp_create_nonce( $action );
	wp_set_current_user( 0 );
	unset( $_COOKIE[ LOGGED_IN_COOKIE ] );
	return $nonce;
}

/** Address and fields of an action of the TowerHound page with a valid nonce. */
function lab_request( $user, $site, $action, $nonce, array $fields = array(), $file = 'admin-ajax.php' ) {
	$name = in_array( $action, array( 'scan', 'find', 'traffic', 'connection' ), true ) ? 'nonce' : '_wpnonce';
	return array( $GLOBALS['url'][ $site ] . '/wp-admin/' . $file, array( 'action' => 'towerhound_' . $action, $name => lab_nonce( $user, $nonce ) ) + $fields );
}

/** Sends such an action. */
function lab_action( $user, $site, $action, $nonce, array $fields = array(), $file = 'admin-ajax.php' ) {
	list( $address, $post ) = lab_request( $user, $site, $action, $nonce, $fields, $file );
	return lab_open( $user, $address, $post );
}

/** Sends many actions of one user, four at a time. Same answers as lab_open(), with the same keys. */
function lab_all( $user, array $requests ) {
	$answers = array();
	$multi   = curl_multi_init();
	foreach ( array_chunk( $requests, 4, true ) as $some ) {
		$open = array();
		foreach ( $some as $key => $request ) {
			$open[ $key ] = curl_init( $request[0] );
			curl_setopt( $open[ $key ], CURLOPT_COOKIEFILE, '' );
			foreach ( $GLOBALS['lab_cookies'][ $user ] as $cookie ) {
				curl_setopt( $open[ $key ], CURLOPT_COOKIELIST, $cookie );
			}
			curl_setopt_array( $open[ $key ], lab_options_of_curl( '198.51.100.1' ) );
			curl_setopt( $open[ $key ], CURLOPT_POSTFIELDS, http_build_query( $request[1] ) );
			curl_multi_add_handle( $multi, $open[ $key ] );
		}
		do {
			curl_multi_exec( $multi, $running );
			curl_multi_select( $multi, 0.2 );
		} while ( $running );
		foreach ( $open as $key => $curl ) {
			$answers[ $key ] = array( (int) curl_getinfo( $curl, CURLINFO_RESPONSE_CODE ), (string) curl_multi_getcontent( $curl ) );
			curl_multi_remove_handle( $multi, $curl );
		}
	}
	return $answers;
}

/** Everything that somebody without the right must not be able to change. */
function lab_state() {
	return md5( wp_json_encode( array( Settings::all(), Blocks::active(), Connection::fresh(), Findings::by_severity(), (int) $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM wp_th_scans' ) ) ) );
}

/** Lets the panel give a command and wakes the site up. */
function lab_command( $site, $action, array $args = array() ) {
	static $number = 0;
	$id      = '01KD7R5W7Y9A1C3E5G7J9M1P' . sprintf( '%02d', ++$number );
	$payload = wp_json_encode( array( 'v' => 1, 'id' => $id, 'site_id' => LAB_SITE_ID, 'action' => $action, 'args' => (object) $args, 'issued_at' => time(), 'expires_at' => time() + 600 ) );
	$keys    = KeyPair::from_seed( 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=' );
	file_put_contents( LAB . '/commands.json', wp_json_encode( array( array( 'id' => $id, 'key_id' => 'test', 'payload' => base64_encode( $payload ), 'sig' => $keys->sign( Commands::PREFIX . $payload ) ) ) ) );
	$wpdb = $GLOBALS['wpdb'];
	$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name = 'towerhound_lock_wake'" ); // It lets one request through every ten seconds.
	lab_open( 'panel', $GLOBALS['url'][ $site ] . '/?towerhound-wake=1', array() );
	// The site answers first and works then.
	for ( $i = 0; $i < ( 'main' === $site ? 100 : 20 ) && ! array_filter( lab_sent( "/commands/$id/result" ) ); $i++ ) {
		usleep( 100000 );
	}
	wp_cache_flush();
	Settings::flush_cache();
	$left = is_file( LAB . '/commands.json' );
	@unlink( LAB . '/commands.json' );
	return ! $left;
}

/** Waits for the running scan. It goes on in the background, so this may have nothing to do. */
function lab_scan() {
	for ( $end = time() + 90; Scans::running() && time() < $end; ) {
		ScanRunner::tick( 5 );
		usleep( 100000 );
	}
}

function lab_sent( $path ) {
	$log = is_file( LAB . '/api.log' ) ? array_map( function ( $line ) { return json_decode( $line, true ); }, file( LAB . '/api.log' ) ) : array();
	return array_values( array_filter( $log, function ( $request ) use ( $path ) { return $path === $request['path']; } ) );
}

/** Runs WP-Cron of a site until nothing is due, as if all planned events were. */
function lab_cron( $site ) {
	$id   = lab_sites()[ $site ];
	$cron = get_blog_option( $id, 'cron' );
	$due  = array( 'version' => 2 );
	foreach ( is_array( $cron ) ? $cron : array() as $time => $hooks ) {
		foreach ( is_array( $hooks ) ? $hooks : array() as $hook => $events ) {
			$at = 0 === strpos( $hook, 'towerhound' ) ? time() - 5 : $time;
			$due[ $at ][ $hook ] = $events;
		}
	}
	update_blog_option( $id, 'cron', $due );
	lab_open( 'cron', $GLOBALS['url'][ $site ] . '/wp-cron.php?doing_wp_cron' );
}

/* ---- What the activation made ---- */

$options = lab_options();
lab_same( 'no site has options of its own', array( array(), array(), array() ), array( $options['main'], $options['one'], $options['two'] ) );
lab_check( 'the settings belong to the network', in_array( 'towerhound_settings', $options['network'], true ), $options['network'] );
lab_same( 'settings from the time before the network are taken over', 4, (int) Settings::get( 'login_max_attempts' ) );
$tables = $wpdb->get_col( "SHOW TABLES LIKE '%th\\_%'" );
lab_check( 'there is one set of tables', count( $tables ) > 10 && ! preg_grep( '/^wp_[0-9]/', $tables ), $tables );

foreach ( $url as $name => $address ) {
	$answer = lab_open( 'visitor', $address . '/' );
	lab_check( "$name opens", 200 === $answer[0] && false !== strpos( $answer[1], '</html>' ), $answer[0] );
}

/* ---- Who gets to see it ---- */

lab_login( 'root', $url['main'] );
lab_login( 'anna', $url['main'] );
$page   = $url['main'] . '/wp-admin/network/admin.php?page=towerhound';
$answer = lab_open( 'root', $page );
lab_check( 'the network administrator sees the page', 200 === $answer[0] && false !== strpos( $answer[1], 'id="th-main"' ), $answer[0] );
lab_check( 'with its style, and links that stay in the network admin', false !== strpos( $answer[1], '/assets/admin.css' ) && 1 === preg_match( '/href=.admin\.php\?page=towerhound&amp;tab=firewall/', $answer[1] ) && false !== strpos( $answer[1], '/wp-admin/network/admin.php?page=towerhound&#038;tab=firewall' ) && ! preg_match( '~<(?:a|form) [^>]*/wp-admin/admin\.php\?page=towerhound~', $answer[1] ), preg_match_all( '/<(?:a|link) [^>]*towerhound[^>]*>/', $answer[1], $links ) ? $links[0] : 0 );
foreach ( array( 'findings', 'changes', 'firewall', 'tweaks', 'settings' ) as $tab ) {
	$answer = lab_open( 'root', $page . '&tab=' . $tab );
	lab_check( "so is the tab $tab", 200 === $answer[0] && false !== strpos( $answer[1], 'id="th-main"' ) && false !== strpos( $answer[1], '</html>' ), $answer[0] );
}
lab_check( 'the list of plugins links to it', false !== strpos( lab_open( 'root', $url['main'] . '/wp-admin/network/plugins.php' )[1], 'network/admin.php?page=towerhound' ) );
curl_setopt( $browsers['root'], CURLOPT_FOLLOWLOCATION, true );
$answer = lab_open( 'root', $url['main'] . '/wp-admin/admin.php?page=towerhound&tab=firewall' );
lab_same( 'who looks for it on the main site is sent there', $page . '&tab=firewall', curl_getinfo( $browsers['root'], CURLINFO_EFFECTIVE_URL ) );
curl_setopt( $browsers['root'], CURLOPT_FOLLOWLOCATION, false );
foreach ( array( 'main', 'one' ) as $name ) {
	$answer = lab_open( 'anna', $url[ $name ] . '/wp-admin/index.php' );
	lab_check( "the administrator of $name gets a dashboard without TowerHound", 200 === $answer[0] && false === stripos( $answer[1], 'towerhound' ), $answer[0] );
	foreach ( array( 'admin.php?page=towerhound', 'admin.php?page=towerhound&tab=settings' ) as $path ) {
		$answer = lab_open( 'anna', $url[ $name ] . '/wp-admin/' . $path );
		lab_check( "and not the page $path", in_array( $answer[0], array( 403, 404 ), true ) && false === strpos( $answer[1], 'id="th-main"' ), $answer[0] );
	}
}
foreach ( array( '', '&tab=firewall', '&tab=settings' ) as $tab ) {
	$answer = lab_open( 'anna', $page . $tab );
	lab_check( "nor the page of the network admin$tab", 200 !== $answer[0] && false === strpos( $answer[1], 'id="th-main"' ), $answer[0] );
}

$fields = array(
	'section'       => 'login',
	'id'            => 1,
	'ip'            => '203.0.113.50',
	'duration'      => 'day',
	'status'        => 'ignored',
	'kind'          => 'quarantine',
	'key'           => 'th_lic_0123456789abcdefghijABCDEFGHIJ01',
	'password'      => 'anna-pass',
	'email'         => 'anna@network.test',
	'terms'         => 1,
	'q'             => 'a',
	'op'            => 'step',
	'after'         => 0,
);
$nonces = array( 'save_settings' => 'settings', 'finding_status' => 'finding_1', 'recheck' => 'finding_1', 'allow_ip' => 'allow_203.0.113.50', 'unblock_ip' => 'unblock_203.0.113.50', 'add_exception' => 'add_exception_1', 'remove_exception' => 'remove_exception_' . strtolower( $fields['key'] ), 'unlock' => 'unlock_1', 'early_on' => 'early', 'early_off' => 'early', 'fix_file' => 'fix_1', 'restore_file' => 'restore_1', 'ignore_vulnerability' => 'vulnerability', 'two_factor_roles' => 'two_factor', 'two_factor_reset' => 'two_factor_reset_1' );
$nonces = $nonces + array_fill_keys( array( 'uploads_on', 'uploads_off', 'uploads_check' ), 'uploads' ) + array_fill_keys( array( 'connect_email', 'connect_key', 'connect_check', 'change_key', 'disconnect', 'attack_statistics' ), 'connect' ) + array_fill_keys( array( 'scan', 'find', 'traffic', 'connection' ), 'ajax' );
$before = lab_state();
$names  = array_merge( Actions::CHANGES, array( 'scan', 'find', 'traffic', 'connection' ) );
$tries  = array();
foreach ( array( 'main', 'one' ) as $name ) {
	foreach ( $names as $action ) {
		foreach ( array( 'admin-ajax.php', 'admin-post.php' ) as $file ) {
			$tries[ "$name $file $action" ] = lab_request( 'anna', $name, $action, 'towerhound_' . ( isset( $nonces[ $action ] ) ? $nonces[ $action ] : $action ), $fields, $file );
		}
	}
}
$wrong = array();
foreach ( lab_all( 'anna', $tries ) as $key => $answer ) {
	// On the main site it is the missing right that ends the request, not the nonce. Elsewhere WordPress does not know the action.
	list( $name, $file, $action ) = explode( ' ', $key );
	$known = 'main' === $name && ( 'admin-ajax.php' === $file || in_array( $action, Actions::CHANGES, true ) );
	$good  = $known ? 403 === $answer[0] && false !== strpos( $answer[1], 'You do not have permission to do this.' ) : in_array( trim( $answer[1] ), array( '', '0' ), true ) || ( 400 === $answer[0] && 'admin-post.php' === $file );
	if ( ! $good ) {
		$wrong[ $key ] = array( $answer[0], substr( wp_strip_all_tags( $answer[1] ), 0, 200 ) );
	}
}
lab_same( sprintf( 'the administrator of a site cannot use any of the %d actions, on the main site or another one', count( $names ) ), array(), $wrong );
lab_same( 'and has changed nothing', $before, lab_state() );
lab_same( 'nor sent anything to TowerHound', array(), lab_sent( '/register' ) );
$answer = lab_action( 'root', 'one', 'save_settings', 'towerhound_settings', $fields );
lab_check( 'the actions do not exist on the other sites, not even for the network administrator', '0' === trim( $answer[1] ), $answer );
foreach ( $url as $name => $address ) {
	$answer = lab_open( 'anna', $address . '/?rest_route=/' );
	lab_check( "the REST API of $name has nothing of TowerHound", 200 === $answer[0] && is_array( json_decode( $answer[1], true ) ) && false === stripos( $answer[1], 'towerhound' ), $answer[0] );
}

/* ---- Connection ---- */

$answer = lab_action( 'root', 'main', 'connect_key', 'towerhound_connect', array( 'password' => 'root-pass' ) + $fields );
lab_check( 'the network administrator connects the network', Connection::is_active(), $answer );
$sent = lab_sent( '/register' );
lab_same( 'as one site, with the address of the main site', array( 1, $url['main'] ), array( count( $sent ), $sent[0]['body']['site']['url'] ) );
foreach ( $url as $address ) {
	lab_open( 'root', $address . '/wp-admin/index.php' );
	lab_open( 'visitor', $address . '/' );
}
foreach ( array_keys( $url ) as $name ) {
	lab_cron( $name );
}
for ( $i = 0; $i < 20 && ! lab_sent( '/sync' ); $i++ ) { // Another request can be at it, and then the report comes later.
	usleep( 500000 );
	lab_cron( 'main' );
}
$sent = array_unique( array_map( function ( $request ) { return $request['body']['site']['url'] . ' ' . $request['blog']; }, lab_sent( '/sync' ) ) );
lab_same( 'only the main site reports', array( $url['main'] . ' 1' ), array_values( $sent ) );

/* ---- The question about the attack statistics ---- */

wp_cache_flush(); // The report came from another process.
Settings::flush_cache();
$text = 'towerhound-question';
foreach ( array( 'index.php', 'plugins.php' ) as $path ) {
	lab_check( "the network administrator is asked on $path of the network admin", false !== strpos( lab_open( 'root', $url['main'] . '/wp-admin/network/' . $path )[1], $text ) );
}
foreach ( array( 'main', 'one' ) as $name ) {
	lab_check( "the administrator of $name is not", false === strpos( lab_open( 'anna', $url[ $name ] . '/wp-admin/index.php' )[1], $text ) );
}
lab_same( 'nobody has decided yet', '', Settings::get( 'attack_statistics' ) );
$answer = lab_action( 'root', 'main', 'attack_statistics', 'towerhound_connect', array( 'choice' => 'on' ) );
wp_cache_flush();
Settings::flush_cache();
lab_same( 'the answer holds for the network', 'on', Settings::get( 'attack_statistics' ) );
lab_check( 'and ends the question', false === strpos( lab_open( 'root', $url['main'] . '/wp-admin/network/index.php' )[1], $text ) );

/* ---- Commands of the panel ---- */

lab_scan(); // It started with the connection. A report follows its end and would take the first command.
sleep( 2 );
lab_check( 'the main site fetches a command when the panel wakes it up', lab_command( 'main', 'ip.block', array( 'ip' => '45.67.89.10', 'seconds' => 86400 ) ) );
lab_same( 'and carries it out', array( '45.67.89.10' ), array_keys( Blocks::active() ) );
lab_check( 'the other sites do not listen to that', ! lab_command( 'one', 'ip.block', array( 'ip' => '45.67.89.11', 'seconds' => 86400 ) ) );

/* ---- Firewall and logins ---- */

foreach ( $url as $name => $address ) {
	lab_same( "a blocked address does not get to $name", 403, lab_open( 'visitor', $address . '/', null, '45.67.89.10' )[0] );
	lab_same( "an attack on $name is refused", 403, lab_open( 'visitor', $address . '/?file=../../../../etc/passwd' )[0] );
}
lab_same( 'the administrator of a site is blocked like everybody else', 403, lab_open( 'anna', $url['one'] . '/wp-admin/index.php', null, '45.67.89.10' )[0] );
lab_same( 'the network administrator is not locked out', 200, lab_open( 'root', $page . '&tab=firewall', null, '45.67.89.10' )[0] );
lab_check( 'all of it is in one log', Log::count( time() - 600 ) >= 4, Log::count( time() - 600 ) );

foreach ( array( 'main', 'one', 'two', 'one' ) as $name ) {
	lab_login( 'guest', $url[ $name ], 'wrong', '203.0.113.77' );
}
lab_check( 'failed logins on different sites count together', LoginGuard::locked_until( '203.0.113.77' ) > time() );
lab_login( 'locked', $url['two'], 'x', '203.0.113.77' );
$answer = lab_open( 'locked', $url['two'] . '/wp-login.php', array( 'log' => 'anna', 'pwd' => 'anna-pass' ), '203.0.113.77' );
lab_check( 'and lock the address out of all of them, also with the right password', false !== strpos( $answer[1], 'Too many failed login attempts' ), $answer[0] );

Settings::update( array( 'tweak_user_names' => true, 'tweak_xmlrpc' => true ) );
foreach ( $url as $name => $address ) {
	$users  = lab_open( 'visitor', $address . '/?rest_route=/wp/v2/users' )[0];
	$xmlrpc = lab_open( 'visitor', $address . '/xmlrpc.php', array( 'a' => 1 ) )[0];
	lab_same( "the security tweaks hold on $name", array( 401, 403 ), array( $users, $xmlrpc ) );
}

/* ---- What the administrator of a site can do with the rights of WordPress ---- */

const LAB_PLUGIN = 'towerhound/towerhound.php';
update_site_option( 'menu_items', array( 'plugins' => '1' ) ); // The network lets them manage the plugins of their site.
$events = lab_events();
$tries  = array( 'a link' => array( $url['one'] . '/wp-admin/plugins.php?action=activate&plugin=' . rawurlencode( LAB_PLUGIN ) . '&_wpnonce=' . lab_nonce( 'anna', 'activate-plugin_' . LAB_PLUGIN ), null ) );
if ( version_compare( get_bloginfo( 'version' ), '6.5', '>=' ) ) {
	$tries['a request'] = array( $url['one'] . '/wp-admin/admin-ajax.php', array( 'action' => 'activate-plugin', '_ajax_nonce' => lab_nonce( 'anna', 'updates' ), 'name' => 'x', 'slug' => 'x', 'plugin' => LAB_PLUGIN ) );
}
foreach ( $tries as $what => $try ) {
	$answer = lab_open( 'anna', $try[0], $try[1] );
	lab_check( "activating the plugin for one site with $what is refused", false !== strpos( $answer[1], 'cannot be activated for a single site' ), $answer );
	lab_check( 'and it stays active for the network', array_key_exists( LAB_PLUGIN, (array) get_site_option( 'active_sitewide_plugins' ) ) );
	lab_same( 'with its events', array_map( 'array_keys', $events ), array_map( 'array_keys', lab_events() ) );
	foreach ( $url as $name => $address ) {
		lab_same( "and an attack on $name is still refused", 403, lab_open( 'visitor', $address . '/?file=../../../../etc/passwd' )[0] );
	}
}
delete_site_option( 'menu_items' );

$grant = WPMU_PLUGIN_DIR . '/grant.php';
file_put_contents( $grant, "<?php add_filter( 'map_meta_cap', function ( \$needed, \$right ) { return 'unfiltered_html' === \$right ? array( 'manage_options' ) : \$needed; }, 10, 2 );\nadd_action( 'wp_head', function () { echo current_user_can( 'unfiltered_html' ) ? '<!-- lab: unfiltered -->' : ''; } );\n" );
foreach ( array( 'main', 'one' ) as $name ) {
	lab_check( "somebody may post unfiltered HTML on $name", false !== strpos( lab_open( 'anna', $url[ $name ] . '/' )[1], '<!-- lab: unfiltered -->' ) );
	lab_same( 'but does not get past the firewall', 403, lab_open( 'anna', $url[ $name ] . '/?file=../../../../etc/passwd' )[0] );
}
lab_same( 'a network administrator does', 200, lab_open( 'root', $url['main'] . '/?file=../../../../etc/passwd' )[0] );
unlink( $grant );

$text = 'has the uploads of its other sites in wp-content/blogs.dir';
lab_check( 'the page does not mention a folder that is not there', false === strpos( lab_open( 'root', $page . '&tab=tweaks' )[1], $text ) );
mkdir( WP_CONTENT_DIR . '/blogs.dir' );
lab_check( 'and says that an old one is not covered', false !== strpos( lab_open( 'root', $page . '&tab=tweaks' )[1], $text ) );
rmdir( WP_CONTENT_DIR . '/blogs.dir' );

/* ---- Two-factor login ---- */

$anna   = get_user_by( 'login', 'anna' );
$own    = '/wp-login.php?action=towerhound_two_factor';
$field  = 'id="th-two-factor-code"';
$secret = Totp::new_secret();
$codes  = TwoFactor::enable( $anna->ID, $secret, 1 );

/** Logs in as Anna with another browser and types a code. */
$second_step = function ( $browser, $code ) use ( $url, $own ) {
	lab_open( $browser, $url['one'] . '/wp-login.php', array( 'log' => 'anna', 'pwd' => 'anna-pass' ) );
	preg_match( '/name="_wpnonce" value="([^"]+)"/', lab_open( $browser, $url['one'] . $own )[1], $nonce );
	return lab_open( $browser, $url['one'] . $own, array( 'task' => 'log_in', '_wpnonce' => $nonce ? $nonce[1] : '', 'code' => $code ) )[0];
};
lab_same( 'a wrong code does not open an account', 200, $second_step( 'wrong', 'AAAA-AAAA-AAAA' ) );
foreach ( array( 'main', 'one' ) as $name ) {
	lab_same( "nor $name without a code", 302, lab_open( 'wrong', $url[ $name ] . '/wp-admin/index.php' )[0] );
	lab_same( "nor its REST API", 401, lab_open( 'wrong', $url[ $name ] . '/?rest_route=/wp/v2/users/me' )[0] );
}
lab_same( 'a code of the app does', 302, $second_step( 'phone', Totp::code( $secret, Totp::step( time() ) ) ) );
foreach ( array( 'main', 'one' ) as $name ) {
	lab_same( "on every site, here $name", 200, lab_open( 'phone', $url[ $name ] . '/wp-admin/index.php' )[0] );
}
lab_same( 'a backup code as well', 302, $second_step( 'paper', $codes[0] ) );
lab_same( 'and it is used up on all sites', 9, TwoFactor::backup_codes_left( $anna->ID ) );
lab_check( 'the page of the network shows the account', false !== strpos( lab_open( 'root', $page . '&tab=firewall&view=two-factor' )[1], 'anna@network.test' ) );
lab_action( 'root', 'main', 'two_factor_reset', 'towerhound_two_factor_reset_' . $anna->ID, array( 'id' => $anna->ID, 'password' => 'root-pass' ) );
lab_same( 'a network administrator resets it', 0, TwoFactor::since( $anna->ID ) );

$own_page = $page . '&tab=firewall&view=two-factor&own=1';
$form     = lab_open( 'root', $own_page )[1];
lab_check( 'the page of the network has the set-up', false !== strpos( $form, $field ) && preg_match( '/id="th-own-key">([A-Z2-7 ]+)</', $form, $key ) && preg_match( '/name="task" value="set_up">.*?name="_wpnonce" value="([^"]+)"/s', $form, $nonce ) );
lab_open( 'root', $url['one'] . '/wp-login.php?action=towerhound_two_factor' );
lab_same( 'the page of the login leads there from every site', $own_page, lab_redirect( 'root' ) );
$answer = lab_open( 'root', $own_page, array( 'task' => 'set_up', '_wpnonce' => $nonce[1], 'password' => 'root-pass', 'code' => Totp::code( str_replace( ' ', '', $key[1] ), Totp::step( time() ) ) ) );
lab_same( 'which shows ten backup codes', 10, preg_match_all( '/<li><code>([A-Z2-7-]{14})</', $answer[1], $codes ) );
foreach ( array( 'main', 'one' ) as $name ) {
	lab_same( "and keeps the login on every site, here $name", 200, lab_open( 'root', $url[ $name ] . '/wp-admin/index.php' )[0] );
}
lab_open( 'root', $own_page, array( 'task' => 'off', '_wpnonce' => lab_nonce( 'root', 'towerhound_own_two_factor' ), 'code' => $codes[1][0] ) );
lab_same( 'a backup code switches it off', 0, TwoFactor::since( get_user_by( 'login', 'root' )->ID ) );
lab_same( 'who administrates a site does not get that page', 403, lab_open( 'phone', $own_page )[0] );

lab_action( 'root', 'main', 'two_factor_roles', 'towerhound_two_factor', array( 'roles' => array( 'administrator' ) ) );
lab_same( 'not before they have it themselves', array(), Settings::boot()['two_factor'] );
Settings::update( array( 'two_factor_roles' => array( 'administrator' ) ) );
foreach ( array( 'main', 'one' ) as $name ) {
	lab_login( 'anna', $url[ $name ] );
	lab_check( "an administrator of $name has to set it up", false !== strpos( lab_open( 'anna', $url[ $name ] . $own )[1], $field ) && 302 === lab_open( 'anna', $url[ $name ] . '/wp-admin/index.php' )[0] );
}
Settings::update( array( 'two_factor_roles' => array( TwoFactor::NETWORK_ADMIN ) ) );
lab_login( 'anna', $url['one'] );
lab_same( 'who administrates a site is no network administrator', 200, lab_open( 'anna', $url['one'] . '/wp-admin/index.php' )[0] );
lab_same( 'who is one has to set it up', 302, lab_open( 'root', $page )[0] );
Settings::update( array( 'two_factor_roles' => array() ) );
lab_login( 'root', $url['main'] ); // The session from before it was needed has ended.
lab_same( 'until nobody has to any more', 200, lab_open( 'root', $page )[0] );

/* ---- The activity log ---- */

/** Entries since the last call: event, who, what, number of the site. */
function lab_activity() {
	static $last = 0;
	$rows = $GLOBALS['wpdb']->get_results( "SELECT * FROM wp_th_activity WHERE id > $last ORDER BY id", ARRAY_A );
	$last = $rows ? (int) end( $rows )['id'] : $last;
	return array_map( function ( $row ) { return $row['event'] . '|' . ( $row['user_name'] ? $row['user_name'] : $row['via'] ) . '|' . $row['subject'] . '|' . $row['site']; }, $rows );
}
$events = lab_activity();
lab_check( 'the log of the network has the logins of every site', in_array( 'login|anna||1', $events, true ) && in_array( 'login|anna||2', $events, true ), $events );
lab_check( 'and says when a code was missing or wrong', preg_grep( '/^code_failed\|anna\|/', $events ) && in_array( 'two_factor_off|root|anna|1', $events, true ), $events );
lab_check( 'changes of settings name who made them', (bool) preg_grep( '/^towerhound_changed\|root\|/', $events ), $events );
$pools = $wpdb->get_results( "SELECT user_name, GROUP_CONCAT(DISTINCT pool) AS pools FROM wp_th_activity WHERE event = 'login' AND user_name IN ('root', 'anna') GROUP BY user_name", OBJECT_K );
lab_same( 'who administrates only a site cannot push out entries about the network', array( '0', '3' ), array( $pools['root']->pools, $pools['anna']->pools ) );
$lena = wp_insert_user( array( 'user_login' => 'lena', 'user_pass' => 'lena-pass', 'user_email' => 'lena@network.test', 'role' => 'editor' ) );
lab_same( 'a new user is one entry', array( 'user_created|cli|lena|1' ), lab_activity() );
add_user_to_blog( 2, $lena, 'author' );
switch_to_blog( 2 );
get_userdata( $lena )->set_role( 'administrator' );
restore_current_blog();
$rows = $wpdb->get_col( 'SELECT detail FROM wp_th_activity ORDER BY id DESC LIMIT 1' );
lab_same( 'roles belong to a site', array( 'role_changed|cli|lena|2' ), array_values( array_unique( lab_activity() ) ) );
lab_check( 'the last one is an administrator now', false !== strpos( $rows[0], '"to":"administrator"' ), $rows );
update_user_meta( $lena, 'wp_3_capabilities', array( 'administrator' => true ) );
get_userdata( $lena )->add_cap( 'manage_options' );
$rows = $wpdb->get_col( "SELECT detail FROM wp_th_activity WHERE subject = 'lena' AND (site = 3 OR event = 'user_created') ORDER BY id" );
lab_same( 'rights that are written directly are noticed for every site', array( 'role_changed|cli|lena|3' ), lab_activity() );
lab_same( 'and say that this makes an administrator', array( '{"to":"editor","rights":"+manage_options","is_full":"1"}', '{"from":"","to":"administrator","is_full":"1"}' ), $rows );
delete_user_meta( $lena, 'wp_3_capabilities' );
get_userdata( $lena )->remove_cap( 'manage_options' );
lab_activity();
grant_super_admin( $lena );
revoke_super_admin( $lena );
lab_same( 'so do the rights for the network', array( 'super_admin_added|cli|lena|1', 'super_admin_removed|cli|lena|1' ), lab_activity() );
remove_user_from_blog( $lena, 2 );
lab_same( 'removing a user from a site is noticed', array( 'user_removed|cli|lena|2' ), lab_activity() );
$all = get_site_option( 'site_admins' );
update_site_option( 'site_admins', array_merge( $all, array( 'lena' ) ) );
update_site_option( 'site_admins', $all );
lab_same( 'and a list of network administrators that is written directly', array( 'super_admin_added|cli|lena|1', 'super_admin_removed|cli|lena|1' ), lab_activity() );
update_site_option( 'site_admïns', array_merge( $all, array( 'lena' ) ) );
update_user_meta( $anna->ID, 'wp_2_càpabilities', array( 'administrator' => true, 'edit_files' => true ) );
lab_same( 'also when the name is written with an accent, which the database ignores', array( 'super_admin_added|cli|lena|1', 'rights_changed|cli|anna|2' ), lab_activity() );
wp_cache_flush(); // WordPress still has the list from before under its real name.
update_site_option( 'site_admins', $all );
update_user_meta( $anna->ID, 'wp_2_capabilities', array( 'administrator' => true ) );
lab_activity();
$all = get_site_option( 'active_sitewide_plugins' );
update_site_option( 'active_sitewide_plugins', array( 'hello.php' => 1 ) + $all );
update_site_option( 'active_sitewide_plugins', $all );
switch_to_blog( 2 );
$all = get_option( 'active_plugins' );
update_option( 'active_plugins', array_merge( $all, array( 'hello.php' ) ) );
update_option( 'active_plugins', $all );
restore_current_blog();
$events = preg_replace( '/\|cli\|[^|]*/', '', lab_activity() );
lab_same( 'plugins that are switched on without a word', array( 'plugin_activated|1', 'plugin_deactivated|1', 'plugin_activated|2', 'plugin_deactivated|2' ), $events );
require_once ABSPATH . 'wp-admin/includes/ms.php';
require_once ABSPATH . 'wp-admin/includes/user.php';
wpmu_delete_user( $lena );
lab_same( 'deleting one from the network is one entry', array( 'user_deleted|cli|lena|1' ), lab_activity() );
update_site_option( 'registration', 'all' );
update_site_option( 'registration', 'none' );
switch_to_blog( 2 );
update_option( 'default_role', 'editor' );
update_option( 'default_role', 'subscriber' );
restore_current_blog();
lab_same( 'settings of the network and of a site', array( 'setting_changed|cli|registration|1', 'setting_changed|cli|registration|1', 'setting_changed|cli|default_role|2', 'setting_changed|cli|default_role|2' ), lab_activity() );
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
$new = wpmu_create_blog( parse_url( $url['main'], PHP_URL_HOST ), '/brand-new/', 'New', $anna->ID );
lab_same( 'a new site is not taken for a change of its settings', array(), preg_grep( '/^(setting|roles)/', lab_activity() ) );
wpmu_delete_blog( $new, true );
lab_activity();
$answer = lab_open( 'root', $page . '&tab=activity' );
lab_check( 'the page of the network shows all of it', 200 === $answer[0] && false !== strpos( $answer[1], 'Added the user lena' ) && false === strpos( $answer[1], 'lena@network.test' ), $answer[0] );
$answer = lab_open( 'root', $page . '&tab=activity&view=sessions' );
lab_check( 'and who is logged in', 200 === $answer[0] && preg_match( '/user is logged in|users are logged in/', $answer[1] ) && false !== strpos( $answer[1], 'Network administrator' ), $answer[0] );
lab_same( 'who administrates a site does not see that', 403, lab_open( 'anna', $page . '&tab=activity' )[0] );

/* ---- Scan, quarantine ---- */

$bad = array();
foreach ( array( 'main' => '', 'one' => 'sites/2/', 'two' => 'sites/3/' ) as $name => $folder ) {
	$bad[ $name ] = 'wp-content/uploads/' . $folder . '2026/12/shell.php';
	wp_mkdir_p( dirname( ABSPATH . $bad[ $name ] ) );
	file_put_contents( ABSPATH . $bad[ $name ], "<?php\n// $name\necho 1;\n" );
}
lab_check( 'the panel starts a scan', lab_command( 'main', 'scan.start' ) && Scans::latest()['id'] > 1 );
lab_scan();
$found = array();
foreach ( Findings::query( 'open', 1000, 0 ) as $row ) {
	$found[ $row['path'] ] = $row;
}
lab_same( 'the scan finds what is in the uploads of every site', array(), array_values( array_diff( $bad, array_keys( $found ) ) ) );
lab_same( 'no scan runs twice', 1, (int) $wpdb->get_var( 'SELECT COUNT(DISTINCT id) FROM wp_th_scans WHERE id = (SELECT MAX(id) FROM wp_th_scans)' ) );

$row  = $found[ $bad['one'] ];
$text = file_get_contents( ABSPATH . $bad['one'] );
$try  = lab_action( 'anna', 'main', 'fix_file', 'towerhound_fix_' . $row['id'], array( 'id' => $row['id'], 'kind' => 'quarantine', 'password' => 'anna-pass' ) );
lab_same( 'the administrator of a site cannot move a file, not even one of their site', array( 403, true ), array( $try[0], is_file( ABSPATH . $bad['one'] ) ) );
$answer = lab_action( 'root', 'main', 'fix_file', 'towerhound_fix_' . $row['id'], array( 'id' => $row['id'], 'kind' => 'quarantine', 'password' => 'root-pass' ) );
clearstatcache();
lab_check( 'the network administrator moves a file of another site to quarantine', 200 === $answer[0] && ! is_file( ABSPATH . $bad['one'] ), $answer );
lab_same( 'the quarantine is with the main site', array( 1, 0 ), array( count( glob( WP_CONTENT_DIR . '/uploads/towerhound/quarantine-*' ) ), count( glob( WP_CONTENT_DIR . '/uploads/sites/*/towerhound' ) ) ) );
$item   = $wpdb->get_var( 'SELECT MAX(id) FROM wp_th_quarantine' );
$answer = lab_action( 'root', 'main', 'restore_file', 'towerhound_restore_' . $item, array( 'id' => $item, 'password' => 'root-pass' ) );
clearstatcache();
lab_check( 'and puts it back', is_file( ABSPATH . $bad['one'] ) && file_get_contents( ABSPATH . $bad['one'] ) === $text, $answer );
$row = $found[ $bad['two'] ];
lab_command( 'main', 'finding.quarantine', array( 'finding_id' => (string) $row['id'], 'path' => $row['path'], 'rule_id' => $row['rule_id'], 'sha256' => hash_file( 'sha256', ABSPATH . $bad['two'] ) ) );
clearstatcache();
lab_check( 'the panel does the same with a file of the third site', ! is_file( ABSPATH . $bad['two'] ) );

/* ---- Scheduled events ---- */

foreach ( array( 1, 2 ) as $round ) {
	foreach ( $url as $name => $address ) {
		lab_open( 'root', $address . '/wp-admin/plugins.php' );
		lab_cron( $name );
	}
}
$events = lab_events();
lab_same( 'the other sites have no events', array( array(), array() ), array( $events['one'], $events['two'] ) );
lab_same( 'the main site has each of them once', array(), array_filter( $events['main'], function ( $count ) { return 1 !== $count; } ) );
lab_check( 'the daily one and the reports are among them', isset( $events['main']['towerhound_daily'], $events['main']['towerhound_sync'] ), $events['main'] );
$options = lab_options();
lab_same( 'no site got options of its own in the meantime', array( array(), array() ), array( $options['one'], $options['two'] ) );
lab_same( 'except for locks on the main site', array(), array_values( preg_grep( '/^towerhound_(lock_|scan_lock$)/', $options['main'], PREG_GREP_INVERT ) ) );

/* ---- Somebody loses the rights ---- */

grant_super_admin( get_user_by( 'login', 'anna' )->ID );
lab_same( 'a new network administrator gets in', 200, lab_open( 'anna', $page )[0] );
revoke_super_admin( get_user_by( 'login', 'anna' )->ID );
lab_check( 'and is out again without the right', 200 !== lab_open( 'anna', $page )[0] );

/* ---- After an attack. Comes last, because this process goes on with the old security keys ---- */

lab_same( 'who administrates a site does not see the page for the time after an attack', 403, lab_open( 'anna', $page . '&tab=findings&view=recovery' )[0] );
lab_login( 'anna', $url['one'] );
lab_same( 'anna is in on her site', 200, lab_open( 'anna', $url['one'] . '/wp-admin/index.php' )[0] );
TwoFactor::enable( $anna->ID, $secret, 1 );
$config = ABSPATH . 'wp-config.php';
$before = file_get_contents( $config );
$hash   = get_userdata( $anna->ID )->user_pass;
$answer = lab_open( 'root', $page . '&tab=findings&view=recovery' );
lab_check( 'the network administrator does, with the administrators of all sites', 200 === $answer[0] && false !== strpos( $answer[1], 'anna@network.test' ) && false === strpos( $answer[1], 'root@network.test' ) && false !== strpos( $answer[1], 'name="keys"' ), $answer[0] );
preg_match( '/class="th-stack th-stack-20 th-recovery".*?name="_wpnonce" value="([^"]+)"/s', $answer[1], $nonce );
$fields = array( 'towerhound_recovery' => 1, '_wpnonce' => $nonce[1], 'sessions' => 1, 'apps' => 1, 'keys' => 1, 'two_factor' => 1, 'users' => array( $anna->ID ) );

// Somebody who could write to the database can store a name in a way in which only PHP reads it, or a right without a role.
$hidden = wp_insert_user( array( 'user_login' => 'hidden', 'user_pass' => 'hidden-pass', 'user_email' => 'hidden@network.test' ) );
foreach ( array(
	array( 'a:1:{S:13:"\\61dministrator";b:1;}', true, 'an administrator with a hidden name' ),
	array( 'a:1:{s:18:"edit_theme_options";b:1;}', true, 'somebody with a single right' ),
	array( 'a:1:{s:10:"subscriber";b:1;}', false, 'but no subscriber' ),
) as $case ) {
	$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->usermeta} SET meta_value = %s WHERE user_id = %d AND meta_key = %s", $case[0], $hidden, $wpdb->base_prefix . 'capabilities' ) );
	lab_same( 'the page lists ' . $case[2], $case[1], false !== strpos( lab_open( 'root', $page . '&tab=findings&view=recovery' )[1], 'hidden@network.test' ) );
}
$answer = lab_open( 'root', $page . '&tab=findings&view=recovery', $fields + array( 'password' => 'root-pass' ) );
lab_check( 'nothing happens until something is said about the own password', false !== strpos( $answer[1], 'Enter a new password for yourself' ) && get_userdata( $anna->ID )->user_pass === $hash, $answer[0] );
$fields += array( 'own' => 'root-pass-after', 'repeat' => 'root-pass-after' );
$answer = lab_open( 'root', $page . '&tab=findings&view=recovery', $fields + array( 'password' => 'wrong' ) );
lab_check( 'nothing happens without the password', false !== strpos( $answer[1], 'not the password of your account' ) && file_get_contents( $config ) === $before && get_userdata( $anna->ID )->user_pass === $hash, $answer[0] );
lab_activity();
$wpdb->update( $wpdb->users, array( 'user_activation_key' => '2100000000:planted' ), array( 'ID' => $hidden ) );
file_put_contents( LAB . '/late.txt', $anna->ID );
$answer = lab_open( 'root', $page . '&tab=findings&view=recovery', $fields + array( 'password' => 'root-pass' ) );
preg_match( '/<ul class="th-outcome">.*?<\/ul>/s', $answer[1], $outcome );
clearstatcache();
$after = file_get_contents( $config );
$plain = function ( $code ) { return preg_replace( "/(define\( *'(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)', *)'.*' *\);/", '$1);', $code ); };
lab_check( 'the security keys are new, and nothing else in the file', $after !== $before && $plain( $after ) === $plain( $before ) && 8 === preg_match_all( "/'[0-9a-f]{64}'/", $after ), $outcome );
lab_same( 'no copy is left', array(), glob( ABSPATH . '.towerhound-*' ) );
lab_same( 'the network administrator stays in', 200, lab_open( 'root', $page )[0] );
$stored = $wpdb->get_row( $wpdb->prepare( "SELECT (SELECT user_pass FROM {$wpdb->users} WHERE ID = %d) AS late, (SELECT user_pass FROM {$wpdb->users} WHERE user_login = 'root') AS own, (SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key = '_application_passwords') AS apps, (SELECT COUNT(*) FROM {$wpdb->users} WHERE user_activation_key LIKE '%%planted') AS links", $anna->ID ) );
lab_check( 'what a request wrote that was still running is undone', ! is_file( LAB . '/late.txt' ) && md5( 'late-pass' ) !== $stored->late && '0' === $stored->apps && false !== strpos( $answer[1], 'TowerHound undid that' ), array( $stored, $outcome ) );
lab_same( 'links from earlier emails are dead', '0', $stored->links );
lab_check( 'the own password is the new one', wp_check_password( 'root-pass-after', $stored->own ) );
lab_check( 'anna is out', 200 !== lab_open( 'anna', $url['one'] . '/wp-admin/index.php' )[0] );
lab_login( 'anna', $url['one'] );
lab_check( 'and her old password does not work', 200 !== lab_open( 'anna', $url['one'] . '/wp-admin/index.php' )[0] && get_userdata( $anna->ID )->user_pass !== $hash );
lab_same( 'her second factor is reset', 0, TwoFactor::since( $anna->ID ) );
$events = lab_activity();
lab_same( 'all of it is in the log', array( 'password_changed|root|root|1', 'password_changed|root|anna|1', 'two_factor_off|root|anna|1', 'all_apps_deleted|root||1', 'sessions_ended|root||1', 'keys_renewed|root||1' ), array_values( preg_grep( '/^(password|two|sess|keys|all)/', $events ) ) );
wp_set_password( 'anna-pass', $anna->ID );
wp_set_password( 'root-pass', get_user_by( 'login', 'root' )->ID );
wpmu_delete_user( $hidden );

echo "-- Recommendations\n";
lab_login( 'root', $url['main'] );
lab_login( 'anna', $url['one'] );
$seen = function () use ( $page ) {
	$answer = lab_open( 'root', $page . '&tab=tweaks&view=recommendations' );
	preg_match_all( '~id="th-advice-([a-z_]+)" .*?<dd>(.*?)</dd>~s', $answer[1], $found );
	return array( $answer[0], array_combine( $found[1], $found[2] ), $answer[1] );
};
list( $status, $found, $html ) = $seen();
lab_check( 'the page opens, with the sites that have no HTTPS', 200 === $status && isset( $found['https'] ) && false !== strpos( $found['https'], '3 sites of the network' ), $found );
lab_check( 'registration is left out, and there is no form on it', ! isset( $found['registration'] ) && false === strpos( $html, '>Registration<' ) && ! preg_match( '~<form[^>]*>(?!.*towerhound_scan_start).*th-advice-~s', $html ) );
lab_same( 'who administrates a site does not see it', 403, lab_open( 'anna', $page . '&tab=tweaks&view=recommendations' )[0] );
$old = array();
foreach ( array( 1, 3 ) as $id ) {
	foreach ( array( 'home', 'siteurl' ) as $name ) {
		$old[] = array( $id, $name, get_blog_option( $id, $name ) );
		$wpdb->update( $wpdb->get_blog_prefix( $id ) . 'options', array( 'option_value' => 'https://secure.test' ), array( 'option_name' => $name ) );
	}
}
$answer = TowerHound\Tweaks\Recommendations::all( true )['https']['now'];
lab_check( 'one that has HTTPS is not counted', 0 === strpos( $answer, '1 site of the network' ) && false !== strpos( $answer, (string) wp_parse_url( $url['one'], PHP_URL_HOST ) ), $answer );
$wpdb->query( 'ALTER TABLE ' . $wpdb->get_blog_prefix( 2 ) . 'options MODIFY option_value longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL' );
lab_same( 'tables with different collations are no problem', $answer, TowerHound\Tweaks\Recommendations::all( true )['https']['now'] );
$wpdb->query( 'RENAME TABLE ' . $wpdb->get_blog_prefix( 3 ) . 'options TO lab_gone' );
lab_same( 'and neither is a site without its table', $answer, TowerHound\Tweaks\Recommendations::all( true )['https']['now'] );
$wpdb->query( 'RENAME TABLE lab_gone TO ' . $wpdb->get_blog_prefix( 3 ) . 'options' );
foreach ( $old as $row ) {
	$wpdb->update( $wpdb->get_blog_prefix( $row[0] ) . 'options', array( 'option_value' => $row[2] ), array( 'option_name' => $row[1] ) );
}
lab_same( 'the dashboard takes an answer that is up to an hour old', $answer, TowerHound\Tweaks\Recommendations::all()['https']['now'] );
wp_cache_flush();
lab_check( 'nobody is called admin', ! isset( $seen()[1]['admin'] ) );
$admin = wpmu_create_user( 'admin', 'admin-pass', 'admin@network.test' );
add_user_to_blog( 3, $admin, 'subscriber' );
lab_check( 'somebody without rights does not matter', ! isset( $seen()[1]['admin'] ) );
add_user_to_blog( 3, $admin, 'administrator' );
lab_check( 'who administrates one of the sites does', isset( $seen()[1]['admin'] ) );
wpmu_delete_user( $admin );

echo "-- Comparison with the original\n";
$file     = ABSPATH . 'wp-links-opml.php';
$original = file_get_contents( $file );
file_put_contents( LAB . '/original.txt', $original );
file_put_contents( $file, $original . "\n\$smtp_password = 'hunter2';\nlab_added( '<b>' );\n" );
wp_installing( false ); // Creating a site left this on here. Until then, nothing that is cached reaches the other requests.
TowerHound\Support\Options::set_cached( TowerHound\Scanner\CoreChecksums::CACHE_PREFIX . md5( get_bloginfo( 'version' ) . '|en_US' ), array( 'wp-links-opml.php' => md5( $original ) ), 600 );
TowerHound\Scanner\Findings::record( 1, 'wp-links-opml.php', TowerHound\Scanner\Findings::CATEGORY_INTEGRITY, 'core.modified', 'high' );
$finding = TowerHound\Scanner\Findings::find( 'wp-links-opml.php', 'core.modified' );
$compare = $page . '&tab=findings&finding=' . $finding['id'] . '&do=compare';
$answer  = lab_open( 'root', $compare );
lab_check( 'the network administrator sees what was added', 200 === $answer[0] && false !== strpos( $answer[1], 'lab_added( &#039;&lt;b&gt;&#039; );</ins>' ) && false !== strpos( $answer[1], '3 lines added, 0 lines removed' ), $answer[0] );
lab_check( 'but no password', false !== strpos( $answer[1], '$smtp_password = &#039;******** [7 characters masked]&#039;;' ) && false === strpos( $answer[1], 'hunter2' ) );
lab_check( 'it says that something is masked', false !== strpos( $answer[1], 'Code can be made to look like that too.' ) );
lab_same( 'who administrates a site does not see it', 403, lab_open( 'anna', $compare )[0] );
file_put_contents( $file, $original );
unlink( LAB . '/original.txt' );
$wpdb->delete( TowerHound\Support\Schema::table( 'findings' ), array( 'id' => $finding['id'] ) );

TwoFactor::enable( $anna->ID, $secret, 1 ); // For gone.php.

lab_end();

<?php
/**
 * Manual blocking, suggestions, and the removal of automatic blocking.
 * Run with `wp eval-file` on a disposable test installation only (plugin active). Restores the
 * options it changes and empties only the traffic rows it added.
 */

class Secwp_Ipb_Redirect extends Exception {}

function secwp_ipb_check( $condition, $message ) {
	if ( ! $condition ) {
		throw new RuntimeException( $message );
	}
	echo "PASS: $message\n";
}
function secwp_ipb_html( callable $render ): string {
	ob_start();
	$render();
	return (string) ob_get_clean();
}
function secwp_ipb_call( string $class, string $method, ...$args ) {
	$m = new ReflectionMethod( $class, $method );
	PHP_VERSION_ID < 80100 && $m->setAccessible( true );
	return $m->invoke( null, ...$args );
}

global $wpdb;
( new SecurityWP_Traffic_Log() )->register(); // Creates the table if the monitor was never on.
$table   = SecurityWP_Traffic_Log::table_name();
$options = array( SecurityWP_IP_Block::OPTION, SecurityWP_Features::OPT_STATE, SecurityWP_Features::OPT_CONFIG, 'secwp_autoblock_state', 'secwp_autoblock_removed', 'secwp_platform_events' );
$saved   = array();
foreach ( $options as $o ) {
	$saved[ $o ] = get_option( $o );
}
$server = $_SERVER;
$admin  = (int) ( get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) )[0] ?? 0 );
wp_set_current_user( $admin );
$_SERVER['REMOTE_ADDR'] = '8.8.4.4';
unset( $_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['HTTP_CF_CONNECTING_IP'] );
remove_all_filters( 'wp_redirect' ); // WP-CLI's own handler prints a backtrace.
add_filter( 'wp_redirect', static function ( $url ) {
	throw new Secwp_Ipb_Redirect( $url );
} );
// No DNS in tests: 66.249.66.1 is the one verified crawler.
add_filter( 'pre_transient_secwp_vbot_' . md5( '66.249.66.1' ), static function () { return '1'; } );
foreach ( array( '9.9.9.9', '9.9.9.4', '8.8.4.4', '151.101.1.6' ) as $ip ) {
	add_filter( 'pre_transient_secwp_vbot_' . md5( $ip ), static function () { return '0'; } );
}

$send = static function ( object $screen, string $nonce, array $fields ): string {
	$_POST    = $fields;
	$_REQUEST = $_POST + array( '_wpnonce' => wp_create_nonce( $nonce ) );
	try {
		$screen->handle_action();
	} catch ( Secwp_Ipb_Redirect $r ) {
		return $r->getMessage();
	}
	return '';
};
$page = static function ( object $screen, array $query = array() ): string {
	$_GET = $query;
	$html = secwp_ipb_html( array( $screen, 'render' ) );
	$_GET = array();
	return $html;
};
$first_id = (int) $wpdb->get_var( "SELECT COALESCE( MAX(id), 0 ) FROM $table" ); // phpcs:ignore

try {
	SecurityWP_Features::set( 'traffic_log', true );
	update_option( SecurityWP_IP_Block::OPTION, array(), false );
	$block   = new SecurityWP_IP_Block_Admin();
	$traffic = new SecurityWP_Traffic_Admin();

	/* --- Every block is confirmed first --- */
	foreach ( array( 'block', 'apply' ) as $do ) {
		$url = $send( $block, 'secwp_ipblock_action', array( 'do' => $do, 'ip' => '9.9.9.9', 'reason' => 'x' ) );
		secwp_ipb_check( array() === SecurityWP_IP_Block::all() && false !== strpos( $url, 'block=9.9.9.9' ), "IP Block page, $do: leads to the confirmation, blocks nothing" );
	}
	$url = $send( $traffic, 'secwp_traffic_action', array( 'do' => 'block', 'ip' => '9.9.9.9', 'hours' => 24 ) );
	secwp_ipb_check( array() === SecurityWP_IP_Block::all() && false !== strpos( $url, 'block=9.9.9.9' ), 'Traffic page block button: leads to the confirmation, blocks nothing' );
	foreach ( array( '', 'forever', '-1', '9999999' ) as $bad ) {
		$send( $block, 'secwp_ipblock_action', array( 'do' => 'confirm_block', 'ip' => '9.9.9.9', 'duration' => $bad ) );
		secwp_ipb_check( array() === SecurityWP_IP_Block::all(), "unknown duration '$bad' blocks nothing" );
	}

	$html = $page( $block, array( 'block' => '9.9.9.9' ) );
	secwp_ipb_check( false !== strpos( $html, '9.9.9.9' ) && false !== strpos( $html, 'value="confirm_block"' ) && false !== strpos( $html, 'Many people can share one IP address' ), 'confirmation shows the address and explains sharing' );
	secwp_ipb_check( 5 === preg_match_all( '/<option value="(15m|1h|24h|7d|permanent)"/', $html ) && 1 === preg_match( '/<option value="24h"[^>]*selected/', $html ), 'five durations offered, 24 hours preselected' );
	secwp_ipb_check( false !== strpos( $html, 'Cancel' ), 'confirmation can be cancelled' );
	secwp_ipb_check( false === strpos( $html, 'secwp-block-strong' ), 'no extra warning for an ordinary address' );
	secwp_ipb_check( false !== strpos( $page( $block, array( 'block' => '10.0.0.5' ) ), 'secwp-block-strong' ), 'extra warning: private address' );
	secwp_ipb_check( false !== strpos( $page( $block, array( 'block' => '127.0.0.1' ) ), 'secwp-block-strong' ), 'extra warning: loopback address' );
	secwp_ipb_check( false !== strpos( $page( $block, array( 'block' => '66.249.66.1' ) ), 'search engine' ), 'extra warning: verified search engine' );
	SecurityWP_Visitor_IP::save( array( '151.101.0.0/16' ) );
	secwp_ipb_check( false !== strpos( $page( $block, array( 'block' => '151.101.1.6' ) ), 'trusted proxy list' ), 'extra warning: address on the trusted proxy list' );
	SecurityWP_Visitor_IP::save( array() );
	$html = $page( $block, array( 'block' => '8.8.4.4' ) );
	secwp_ipb_check( false === strpos( $html, 'value="confirm_block"' ), 'own address: no confirmation offered' );
	$html = $page( $block, array( 'block' => '<script>alert(1)</script>' ) );
	secwp_ipb_check( false === strpos( $html, 'value="confirm_block"' ) && false === strpos( $html, '<script>alert' ), 'invalid address refused and escaped' );

	/* --- Durations --- */
	foreach ( array( '15m' => 900, '1h' => 3600, '24h' => 86400, '7d' => 604800, 'permanent' => 0 ) as $duration => $seconds ) {
		update_option( SecurityWP_IP_Block::OPTION, array(), false );
		$send( $block, 'secwp_ipblock_action', array( 'do' => 'confirm_block', 'ip' => '9.9.9.9', 'duration' => $duration ) );
		$expires = SecurityWP_IP_Block::all()['9.9.9.9']['expires'] ?? -1;
		secwp_ipb_check( 0 === $seconds ? 0 === $expires : abs( $expires - time() - $seconds ) <= 2, "duration $duration applied" );
	}
	$send( $block, 'secwp_ipblock_action', array( 'do' => 'confirm_block', 'ip' => '8.8.4.4', 'duration' => '1h' ) );
	secwp_ipb_check( ! SecurityWP_IP_Block::is_blocked( '8.8.4.4' ), 'own address still cannot be blocked' );
	$url = $send( $block, 'secwp_ipblock_action', array( 'do' => 'confirm_block', 'ip' => '9.9.9.4', 'duration' => '1h', 'from' => 'traffic', 'hours' => 24 ) );
	secwp_ipb_check( false !== strpos( $url, 'page=ini-protector-traffic' ) && false !== strpos( $url, 'secwp_msg=blocked' ), 'returns to the Traffic page when it started there' );

	/* --- Suggestions --- */
	$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id > %d", $first_id ) ); // phpcs:ignore
	$add = static function ( string $ip, int $n, int $status, string $reason, int $suspicious, int $spread ) use ( $wpdb, $table ) {
		$rows = array();
		for ( $i = 0; $i < $n; $i++ ) {
			$rows[] = $wpdb->prepare( '(%s,%s,%s,%s,%d,%s,%s,%d)', gmdate( 'Y-m-d H:i:s', time() - (int) ( $i * $spread / $n ) ), $ip, 'GET', '/x', $status, $reason, 'M', $suspicious );
		}
		$wpdb->query( "INSERT INTO $table (created_at,ip,method,path,status,reason,user_agent,suspicious) VALUES " . implode( ',', $rows ) ); // phpcs:ignore
	};
	$week = 6 * DAY_IN_SECONDS;
	$add( '9.9.9.1', 21, 200, 'login_post', 1, $week );
	$add( '9.9.9.2', 56, 404, '404', 1, $week );
	$add( '9.9.9.3', 1050, 200, '', 0, 3600 );
	$add( '9.9.9.4', 60, 404, '404', 1, 1800 );
	$add( '9.9.9.5', 25, 200, 'login_post', 1, 1800 );
	$add( '9.9.9.6', 200, 302, 'login_ok', 0, 1800 );
	foreach ( array( 24, 168 ) as $hours ) {
		$ips = array_column( SecurityWP_Traffic_Log::summary( $hours, 100 )['suggested'], 'ip' );
		$ips = array_values( array_filter( $ips, static function ( $ip ) { return 0 === strpos( $ip, '9.9.9.' ); } ) );
		sort( $ips );
		secwp_ipb_check( array( '9.9.9.4', '9.9.9.5' ) === $ips, "report over {$hours}h suggests only the scanner and the password guesser" );
	}
	$verdict = SecurityWP_Traffic_Log::profile_ip( '9.9.9.3', 24 );
	secwp_ipb_check( 1050 === $verdict['totals']['requests'] && ! in_array( $verdict['verdict']['level'], array( 'suspicious', 'hostile' ), true ), 'volume alone stays visible but is not called suspicious' );
	update_option( SecurityWP_IP_Block::OPTION, array(), false );
	$html = $page( $block );
	secwp_ipb_check( false !== strpos( $html, 'block=9.9.9.5' ) && false !== strpos( $html, 'from=suggestion' ), 'suggestion links to the confirmation' );
	$html = $page( $block, array( 'block' => '9.9.9.5', 'from' => 'suggestion' ) );
	secwp_ipb_check( false !== strpos( $html, '25 failed logins' ), 'confirmation repeats why it was suggested' );
	$send( $block, 'secwp_ipblock_action', array( 'do' => 'confirm_block', 'ip' => '9.9.9.5', 'duration' => '24h', 'from' => 'suggestion' ) );
	$entry = SecurityWP_IP_Block::all()['9.9.9.5'];
	secwp_ipb_check( 'suggestion' === $entry['source'] && false !== strpos( $entry['reason'], '25 failed logins' ), 'block records where it came from and why' );

	/* --- What counts as a failed login --- */
	$assess = static function ( string $login, string $method = 'POST', string $path = '/wp-login.php', string $query = '', bool $is_login = true ) {
		return secwp_ipb_call( 'SecurityWP_Traffic_Log', 'assess', $method, $path, 200, 'ua', $query, $is_login, $login );
	};
	secwp_ipb_check( array( true, 'login_post' ) === $assess( 'failed' ), 'failed login counted' );
	secwp_ipb_check( array( false, 'login_ok' ) === $assess( 'ok' ), 'successful login recorded, not counted against the visitor' );
	secwp_ipb_check( array( false, '' ) === $assess( '' ), 'other login-page submissions (password-protected post, first 2FA step) not counted' );
	secwp_ipb_check( array( true, 'account_form' ) === $assess( '', 'POST', '/wp-login.php', 'action=lostpassword' ), 'lost-password submissions still flagged' );
	secwp_ipb_check( array( true, 'login_post' ) === $assess( 'failed', 'POST', '/my-account/', '', false ), 'failed login on another login form counted' );
	secwp_ipb_check( array( true, 'xmlrpc' ) === $assess( 'failed', 'POST', '/xmlrpc.php', '', false ), 'XML-RPC keeps its own reason' );

	/* --- The row cap still protects the last 24 hours --- */
	secwp_ipb_check( DAY_IN_SECONDS === secwp_ipb_call( 'SecurityWP_Traffic_Log', 'protected_seconds' ), 'row cap protects the same 24 hours that suggestions read' );

	/* --- Automatic blocking is gone --- */
	secwp_ipb_check( ! class_exists( 'SecurityWP_Autoblock' ) && ! isset( SecurityWP_Features::catalog()['autoblock'] ), 'automatic blocking removed' );
	secwp_ipb_check( array( 'enabled' => false ) === SecurityWP_Platform::state()['autoblock'], 'control panel is told it is off' );

	$state              = (array) get_option( SecurityWP_Features::OPT_STATE, array() );
	$state['autoblock'] = true;
	update_option( SecurityWP_Features::OPT_STATE, $state, false );
	$config              = (array) get_option( SecurityWP_Features::OPT_CONFIG, array() );
	$config['autoblock'] = array( 'enforce' => true, 'allowlist' => '' );
	update_option( SecurityWP_Features::OPT_CONFIG, $config, false );
	update_option( 'secwp_autoblock_state', array( '9.9.9.7' => array( 'level' => 2 ) ), false );
	$auto = array( '9.9.9.7' => array( 'reason' => 'Auto-block L2', 'time' => time() - 60, 'expires' => time() + 7200, 'source' => 'auto' ) );
	update_option( SecurityWP_IP_Block::OPTION, $auto, false );
	wp_schedule_event( time() + 60, 'hourly', 'secwp_autoblock_eval' );
	SecurityWP_IP_Block::retire_autoblock();
	secwp_ipb_check( false === wp_next_scheduled( 'secwp_autoblock_eval' ) && false === get_option( 'secwp_autoblock_state' ), 'leftover task and history cleared on update' );
	secwp_ipb_check( $auto === SecurityWP_IP_Block::all() && SecurityWP_IP_Block::is_blocked( '9.9.9.7' ), 'blocks it made stay until they expire' );
	secwp_ipb_check( false !== strpos( $page( $block ), '9.9.9.7' ), 'and are listed with an Unblock button' );
	set_current_screen( 'dashboard' );
	$notice = secwp_ipb_html( array( 'SecurityWP_IP_Block_Admin', 'autoblock_notice' ) );
	secwp_ipb_check( false !== strpos( $notice, 'Automatic IP blocking was removed' ), 'sites that relied on it are told' );
	$send( $block, 'secwp_ipblock_action', array( 'do' => 'dismiss_autoblock' ) );
	secwp_ipb_check( '' === secwp_ipb_html( array( 'SecurityWP_IP_Block_Admin', 'autoblock_notice' ) ), 'and can dismiss the message' );
	$config['autoblock']['enforce'] = false;
	update_option( SecurityWP_Features::OPT_CONFIG, $config, false );
	wp_schedule_event( time() + 60, 'hourly', 'secwp_autoblock_eval' );
	SecurityWP_IP_Block::retire_autoblock();
	secwp_ipb_check( false === wp_next_scheduled( 'secwp_autoblock_eval' ) && '' === secwp_ipb_html( array( 'SecurityWP_IP_Block_Admin', 'autoblock_notice' ) ), 'suggest-only sites lose nothing, so they get no message' );
	$_POST = array(); $_REQUEST = array();
	$send( $block, 'secwp_ipblock_action', array( 'do' => 'unblock', 'ip' => '9.9.9.7' ) );
	secwp_ipb_check( ! SecurityWP_IP_Block::is_blocked( '9.9.9.7' ), 'an old automatic block can be removed by hand' );

	$old = SecurityWP_Settings_Transfer::parse( wp_json_encode( array( 'format' => 'ini-protector-settings', 'schema' => 1, 'plugin_version' => '1.12.1', 'features' => array( 'autoblock' => array( 'on' => true, 'config' => array( 'enforce' => true, 'allowlist' => '9.9.9.9' ) ), 'limit_login' => array( 'on' => true ) ) ) ) );
	secwp_ipb_check( ! is_wp_error( $old ) && array( 'autoblock' ) === $old['ignored'] && isset( $old['features']['limit_login'] ), 'settings file from an older version imports without its Auto-Block part' );
	echo "IP block suite completed.\n";
} finally {
	$_SERVER = $server;
	$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id > %d", $first_id ) ); // phpcs:ignore
	foreach ( $saved as $o => $value ) {
		false === $value ? delete_option( $o ) : update_option( $o, $value, false );
	}
}

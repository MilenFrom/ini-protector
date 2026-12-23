<?php
/**
 * What the traffic log records for each kind of login-page submission, over real HTTP.
 * Run with `wp eval-file` on a disposable test installation only: the server must be able to
 * reach its own address, and needs MySQL or MariaDB (attempt counters do not work on SQLite).
 * Settings, the test users, the test post and the logged rows are removed at the end.
 */
global $wpdb;
( new SecurityWP_Traffic_Log() )->register();
$table   = SecurityWP_Traffic_Log::table_name();
$saved   = array( get_option( 'secwp_features' ), get_option( 'secwp_features_config' ) );
$user_id = 0;
$tfa_id  = 0;
$post_id = 0;
$check   = static function ( $condition, $message ) {
	if ( ! $condition ) {
		throw new RuntimeException( $message );
	}
	echo "PASS: $message\n";
};
$post    = static function ( string $query, array $body, array $cookies = array() ) {
	$r = wp_remote_post( home_url( '/wp-login.php' ) . $query, array( 'redirection' => 0, 'timeout' => 20, 'sslverify' => false, 'body' => $body, 'cookies' => $cookies, 'user-agent' => 'inipr-login-log' ) );
	if ( is_wp_error( $r ) ) {
		throw new RuntimeException( $r->get_error_message() );
	}
	return $r;
};
/** Reason and suspicious flag of the newest logged row, waiting for the shutdown write. */
$last_id = (int) $wpdb->get_var( "SELECT COALESCE( MAX(id), 0 ) FROM $table" ); // phpcs:ignore
$start   = $last_id;
$logged  = static function () use ( $wpdb, $table, &$last_id ) {
	for ( $i = 0; $i < 30; $i++ ) {
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, reason, suspicious FROM $table WHERE id > %d AND user_agent = 'inipr-login-log' ORDER BY id DESC LIMIT 1", $last_id ), ARRAY_A ); // phpcs:ignore
		if ( $row ) {
			$last_id = (int) $row['id'];
			return $row['reason'] . '/' . $row['suspicious'];
		}
		usleep( 100000 );
	}
	return 'nothing logged';
};

try {
	update_option( 'secwp_features', array( 'traffic_log' => true, 'two_factor' => true ) );
	update_option( 'secwp_features_config', array( 'two_factor' => array( 'roles' => array() ) ) );
	$pass    = wp_generate_password( 20, false );
	$user_id = wp_insert_user( array( 'user_login' => 'inipr_log_' . wp_rand(), 'user_pass' => $pass, 'role' => 'subscriber' ) );
	$tfa_id  = wp_insert_user( array( 'user_login' => 'inipr_tfa_' . wp_rand(), 'user_pass' => $pass, 'role' => 'subscriber' ) );
	$name    = get_userdata( $user_id )->user_login;
	$post_id = wp_insert_post( array( 'post_title' => 'inipr log', 'post_status' => 'publish', 'post_password' => 'pp' ) );
	$test    = array( 'wordpress_test_cookie' => 'WP%20Cookie%20check' );

	$r = $post( '', array( 'log' => $name, 'pwd' => $pass ), $test );
	$check( 302 === wp_remote_retrieve_response_code( $r ) && 'login_ok/0' === $logged(), 'successful login: recorded, not suspicious' );
	$post( '', array( 'log' => $name, 'pwd' => 'wrong' ), $test );
	$check( 'login_post/1' === $logged(), 'wrong password: failed login' );
	$post( '', array( 'log' => 'nobody_' . wp_rand(), 'pwd' => 'wrong' ), $test );
	$check( 'login_post/1' === $logged(), 'unknown user: failed login' );
	$post( '?action=postpass', array( 'post_password' => 'pp' ) );
	$check( '/0' === $logged(), 'password of a protected post: not a login' );
	$post( '?action=lostpassword', array( 'user_login' => 'nobody_' . wp_rand() ) );
	$check( 'account_form/1' === $logged(), 'lost-password form: flagged, but not as a failed login' );

	// Two-factor: right password, then wrong and right codes.
	$secret = SecurityWP_TOTP::generate_secret();
	SecurityWP_TOTP::set_secret( $tfa_id, $secret );
	SecurityWP_TOTP::confirm( $tfa_id, SecurityWP_TOTP::code_at( $secret, SecurityWP_TOTP::slot() - 1 ) );
	$check( SecurityWP_TOTP::is_enabled( $tfa_id ), 'two-factor enabled for the test user' );
	$fields = static function ( $response ): array {
		preg_match_all( '/<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"/', wp_remote_retrieve_body( $response ), $m );
		return array_map( 'html_entity_decode', array_combine( $m[1], $m[2] ) );
	};
	$r = $post( '', array( 'log' => get_userdata( $tfa_id )->user_login, 'pwd' => $pass ), $test );
	$check( isset( $fields( $r )['secwp_token'] ) && '/0' === $logged(), 'right password, code still to come: not counted' );
	$f = $fields( $r );
	$r = $post( '?action=secwp_2fa', array( 'secwp_code' => '000000' ) + $f, $test );
	$check( 'login_post/1' === $logged(), 'wrong two-factor code: failed login' );
	$r = $post( '?action=secwp_2fa', array( 'secwp_code' => SecurityWP_TOTP::code_at( $secret, SecurityWP_TOTP::slot() ) ) + $fields( $r ), $test );
	$check( 302 === wp_remote_retrieve_response_code( $r ) && 'login_ok/0' === $logged(), 'right two-factor code: successful login' );

	// Too many codes: refused before the code is even read, and still part of the same attack.
	$r = $post( '', array( 'log' => get_userdata( $tfa_id )->user_login, 'pwd' => $pass ), $test );
	$logged();
	for ( $i = 0; $i < SecurityWP_2FA::MAX_ATTEMPTS; $i++ ) {
		$r = $post( '?action=secwp_2fa', array( 'secwp_code' => '000000' ) + $fields( $r ), $test );
		$logged();
	}
	$r = $post( '?action=secwp_2fa', array( 'secwp_code' => '000000' ) + $fields( $r ), $test );
	$check( false !== strpos( wp_remote_retrieve_body( $r ), 'Too many incorrect codes' ) && 'login_post/1' === $logged(), 'two-factor attempt over the limit: still counted' );

	// Locked out: WordPress never gets to judge these, but an attack must not look smaller for it.
	update_option( 'secwp_features', array( 'traffic_log' => true, 'limit_login' => true ) );
	update_option( 'secwp_features_config', array( 'limit_login' => array( 'max' => 2, 'lockout' => 1 ) ) );
	for ( $i = 0; $i < 2; $i++ ) {
		$post( '', array( 'log' => $name, 'pwd' => 'wrong' ), $test );
		$logged();
	}
	$r = $post( '', array( 'log' => $name, 'pwd' => $pass ), $test );
	$check( false !== strpos( wp_remote_retrieve_body( $r ), 'Too many failed login attempts' ) && 'login_post/1' === $logged(), 'attempt during a lockout: still counted' );
	echo "Login log suite completed.\n";
} finally {
	update_option( 'secwp_features', $saved[0] );
	false === $saved[1] ? delete_option( 'secwp_features_config' ) : update_option( 'secwp_features_config', $saved[1] );
	$ip = $wpdb->get_var( $wpdb->prepare( "SELECT ip FROM $table WHERE id > %d AND user_agent = 'inipr-login-log' LIMIT 1", $start ) ); // phpcs:ignore
	if ( $ip ) { // Do not leave the test server locked out.
		delete_transient( 'secwp_ll_lock_' . md5( $ip ) );
		SecurityWP_Atomic::delete( 'secwp_ll_count_' . md5( $ip ) );
	}
	$wpdb->query( $wpdb->prepare( "DELETE FROM $table WHERE id > %d AND user_agent = 'inipr-login-log'", $start ) ); // phpcs:ignore
	require_once ABSPATH . 'wp-admin/includes/user.php';
	$user_id && wp_delete_user( $user_id );
	$tfa_id && wp_delete_user( $tfa_id );
	$post_id && wp_delete_post( $post_id, true );
}

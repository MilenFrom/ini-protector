<?php
/**
 * Run with wp eval-file on a disposable test installation only.
 *
 * Checks over real HTTP that an anonymous visitor cannot learn the hidden login address, and
 * that everything reached from that address still works. Settings, the test post and the test
 * user are restored or removed at the end, including after a failure.
 */
$failures = 0;
$check    = static function ( $condition, $message ) use ( &$failures ) {
	echo ( $condition ? 'PASS: ' : 'FAIL: ' ) . $message . "\n";
	$failures += $condition ? 0 : 1;
};

$slug     = 'inipr-' . strtolower( wp_generate_password( 12, false ) );
$old      = array( get_option( 'secwp_features' ), get_option( 'secwp_features_config' ), get_option( 'users_can_register' ) );
$request  = static function ( $path, $args = array() ) {
	// Send the address exactly as written. home_url( $path ) collapses '//', and the HTTP
	// library decodes '%73', which would quietly turn several cases below into plain ones.
	$url = untrailingslashit( home_url() ) . $path;
	$raw = static function ( $handle ) use ( $url ) {
		curl_setopt( $handle, CURLOPT_URL, $url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
		curl_setopt( $handle, CURLOPT_PATH_AS_IS, true ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
	};
	add_action( 'http_api_curl', $raw );
	$response = wp_remote_request( $url, $args + array( 'redirection' => 0, 'timeout' => 20, 'sslverify' => false ) );
	remove_action( 'http_api_curl', $raw );
	if ( is_wp_error( $response ) ) {
		throw new RuntimeException( $path . ': ' . $response->get_error_message() );
	}
	return array(
		'code'     => (int) wp_remote_retrieve_response_code( $response ),
		'location' => (string) wp_remote_retrieve_header( $response, 'location' ),
		'body'     => wp_remote_retrieve_body( $response ),
		'cookies'  => wp_remote_retrieve_cookies( $response ),
	);
};
$reveals  = static function ( $r ) use ( $slug ) {
	return false !== strpos( $r['location'] . $r['body'], $slug );
};
$post_id  = 0;
$user_id  = 0;

try {
	// Only the feature under test: a CAPTCHA or 2FA would stop the sign-in checks below.
	update_option( 'secwp_features', array( 'hide_login' => true ) );
	update_option( 'secwp_features_config', array( 'hide_login' => array( 'slug' => $slug ) ) );
	update_option( 'users_can_register', 1 );

	$page = $request( "/$slug/" );
	if ( false === strpos( $page['body'], 'id="loginform"' ) ) {
		throw new RuntimeException( 'The hidden login page is not being served; nothing below would mean anything.' );
	}

	// 1) Anonymous requests that must not name the address.
	foreach ( array(
		'/wp-signup.php',
		'//wp-signup.php',
		'/wp-register.php',
		'//wp-register.php',
		'/index.php/wp-register.php',
		'/wp-register.php?cpage=1',
		// Servers decode the path before picking the file; REQUEST_URI stays encoded.
		'/wp-%73ignup.php',
		'/wp-signup%2Ephp',
		'//wp-%73ignup.php',
		'/wp-%73ignup.php/x',
		'/wp-%72egister.php',
		'/wp-register%2Ephp',
		'/x%3F/wp-register.php',
		'/%77p-login.php',
		'/wp-login.php/x',
		'/index.php/wp-login.php',
		'/wp-login.php',
		'//wp-login.php',
		'/wp-login.php?action=register',
		'/wp-login.php?action=postpass',
		'/login',
		'/login/',
		'/admin',
		'/dashboard',
		'/wp-admin/',
		'/wp-admin/admin-post.php',
		'/wp-admin/admin-ajax.php',
		'/',
	) as $path ) {
		$check( ! $reveals( $request( $path ) ), 'anonymous request does not reveal the login address: ' . $path );
	}

	// 2) Password-protected posts: the form must work without printing the address.
	$post_id = wp_insert_post( array( 'post_title' => 'Hidden login test', 'post_content' => 'inipr-protected-body', 'post_status' => 'publish', 'post_password' => 'inipr-post-pass' ) );
	$post    = wp_make_link_relative( get_permalink( $post_id ) );
	$form    = $request( $post );
	$check( false !== strpos( $form['body'], 'name="post_password"' ), 'protected post shows its password form' );
	$check( ! $reveals( $form ), 'protected post form does not reveal the login address' );
	preg_match( '/<form[^>]+action="([^"]+action=postpass[^"]*)"/', $form['body'], $m );
	$action = isset( $m[1] ) ? wp_make_link_relative( html_entity_decode( $m[1] ) ) : '';
	$unlock = $request( $action, array( 'method' => 'POST', 'body' => array( 'post_password' => 'inipr-post-pass', 'redirect_to' => get_permalink( $post_id ) ) ) );
	$opened = $request( $post, array( 'cookies' => $unlock['cookies'] ) );
	$check( false !== strpos( $opened['body'], 'inipr-protected-body' ), 'protected post opens with the right password' );

	// The post-password exception must not become a way to the login screen.
	foreach ( array(
		'/wp-login.php?action=postpass&checkemail=1',
		'/wp-login.php?action=postpass&key=1',
		'/wp-login.php?action=login',
		'/wp-login.php',
	) as $path ) {
		$r = $request( $path, array( 'method' => 'POST', 'body' => array( 'post_password' => 'x' ) ) );
		$check( 302 === $r['code'] && '' === trim( $r['body'] ) && ! $reveals( $r ), 'login screen stays closed to POST ' . $path );
	}
	$r = $request( '/wp-login.php?action=postpass', array( 'method' => 'POST', 'body' => array( 'post_password' => 'x', 'action' => 'login' ) ) );
	$check( false === strpos( $r['body'], 'id="loginform"' ) && ! $reveals( $r ), 'login screen stays closed when the body overrides the action' );
	$r = $request( '/wp-login.php?action=postpass', array( 'method' => 'POST', 'body' => array( 'post_password' => 'x', 'redirect_to' => home_url( '/wp-login.php' ) ) ) );
	$check( ! $reveals( $r ), 'post-password redirect target cannot be used to read the address' );

	// 3) From the secret address everything still works.
	$check( false !== strpos( $page['body'], $slug . '" method="post"' ) || preg_match( '/<form[^>]+action="[^"]*' . $slug . '/', $page['body'] ), 'login form posts to the hidden address' );
	$check( false !== strpos( $request( "/$slug/?action=lostpassword" )['body'], 'id="lostpasswordform"' ), 'lost-password form is served' );
	$check( false !== strpos( $request( "/$slug/?action=register" )['body'], 'id="registerform"' ), 'registration form is served' );
	$r = $request( "/$slug/?action=rp&key=bad&login=nobody" );
	$check( false !== strpos( $r['location'], "/$slug" ), 'reset link redirect stays on the hidden address' );

	$password = wp_generate_password( 20, false );
	$user_id  = wp_insert_user( array( 'user_login' => $slug . '-user', 'user_pass' => $password, 'user_email' => $slug . '@example.test', 'role' => 'subscriber' ) );
	$login    = $request( "/$slug/", array( 'method' => 'POST', 'cookies' => array( 'wordpress_test_cookie' => 'WP Cookie check' ), 'body' => array( 'log' => $slug . '-user', 'pwd' => $password, 'testcookie' => 1 ) ) );
	$check( 302 === $login['code'] && ! empty( $login['cookies'] ) && false === strpos( $login['location'], 'wp-login.php' ), 'sign-in works from the hidden address' );
	$profile = $request( '/wp-admin/profile.php', array( 'cookies' => $login['cookies'] ) );
	$check( 200 === $profile['code'], 'signed-in user reaches wp-admin' );
	preg_match( '/href=[\'"]([^\'"]*action=logout[^\'"]*)[\'"]/', $profile['body'], $m );
	$logout = isset( $m[1] ) ? html_entity_decode( $m[1] ) : '';
	$check( false !== strpos( $logout, $slug ), 'signed-in user gets a working logout link' );
	$out = $request( wp_make_link_relative( $logout ), array( 'cookies' => $login['cookies'] ) );
	$check( 302 === $out['code'] && false !== strpos( $out['location'], 'loggedout=true' ) && false !== strpos( $out['location'], $slug ), 'logout returns to the hidden address' );

	// 4) Links sent by email are built outside a login request and must still point there.
	$hide = new SecurityWP_Hide_Login();
	$hide->register();
	$check( false !== strpos( network_site_url( 'wp-login.php?action=rp&key=k&login=u', 'login' ), $slug ), 'emailed password links use the hidden address' );
} finally {
	foreach ( array( 'secwp_features', 'secwp_features_config', 'users_can_register' ) as $i => $name ) {
		false === $old[ $i ] ? delete_option( $name ) : update_option( $name, $old[ $i ] );
	}
	if ( $post_id ) {
		wp_delete_post( $post_id, true );
	}
	if ( $user_id ) {
		require_once ABSPATH . 'wp-admin/includes/user.php';
		wp_delete_user( $user_id );
	}
}

if ( $failures ) {
	echo "Hidden login regressions FAILED: $failures\n";
	exit( 1 );
}
echo "Hidden login regressions passed.\n";

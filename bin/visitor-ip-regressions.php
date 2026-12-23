<?php
/**
 * Visitor IP resolution, the trusted proxy list and the old setting names.
 * Run with `wp eval-file` on a disposable test installation only (plugin active). Constants cannot
 * be undefined, so each wp-config.php case runs this file again in its own process (--exec).
 */

function secwp_vip_check( $condition, $message ) {
	if ( ! $condition ) {
		throw new RuntimeException( $message );
	}
	echo "PASS: $message\n";
}

/** The address a request is recorded under: peer, then the headers it carried. */
function secwp_vip_seen( string $peer, string $xff = '', string $cf = '' ): string {
	unset( $_SERVER['HTTP_X_FORWARDED_FOR'], $_SERVER['HTTP_CF_CONNECTING_IP'] );
	$_SERVER['REMOTE_ADDR'] = $peer;
	if ( '' !== $xff ) {
		$_SERVER['HTTP_X_FORWARDED_FOR'] = $xff;
	}
	if ( '' !== $cf ) {
		$_SERVER['HTTP_CF_CONNECTING_IP'] = $cf;
	}
	return SecurityWP_Traffic_Log::client_ip();
}

function secwp_vip_html( callable $render ): string {
	ob_start();
	$render();
	return (string) ob_get_clean();
}

$vip_config = get_option( SecurityWP_Features::OPT_CONFIG );
$vip_undo   = get_option( SecurityWP_Settings_Transfer::OPT_UNDO );
$vip_server = $_SERVER;
wp_set_current_user( (int) ( get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) )[0] ?? 0 ) );

$cdn  = '151.101.1.6'; // On the list in every case below.
$list = '151.101.0.0/16';
$case = $args[0] ?? '';

/* Cases that need constants in wp-config.php. Each runs in its own process. */
$cases = array(
	'new'        => "define('INIPR_TRUSTED_PROXIES','151.101.0.0/16');",
	'new_array'  => "define('INIPR_TRUSTED_PROXIES',array('151.101.0.0/16','10.0.0.0/8'));",
	'new_empty'  => "define('INIPR_TRUSTED_PROXIES','');",
	'new_bad'    => "define('INIPR_TRUSTED_PROXIES','151.101.0.0/16, 0.0.0.0/0, nonsense');",
	'old'        => "define('SECWP_TRUSTED_PROXIES','151.101.0.0/16');",
	'old_broad'  => "define('SECWP_TRUSTED_PROXIES','0.0.0.0/0');",
	'both'       => "define('INIPR_TRUSTED_PROXIES','151.101.0.0/16');define('SECWP_TRUSTED_PROXIES','8.8.8.0/24');",
	'legacy'     => "define('SECWP_TRUST_PROXY',true);",
	'legacy_off' => "define('SECWP_TRUST_PROXY',false);",
	'cf'         => "define('SECWP_TRUST_CF_CONNECTING_IP',true);",
	'vuln_old'   => "define('SECWP_VULN_API_BASE','https://mirror.example.test');",
	'vuln_new'   => "define('INIPR_VULN_API_BASE','https://new.example.test');define('SECWP_VULN_API_BASE','https://mirror.example.test');",
);

try {
	if ( '' === $case ) {
		/* Address ranges. */
		foreach ( array( '203.0.113.0/garbage', '203.0.113.0/-1', '203.0.113.0/33', '::/129', '::/1/2', '::/', '203.0.113.0/999999999999', 'nonsense', '' ) as $entry ) {
			secwp_vip_check( ! SecurityWP_Visitor_IP::valid_range( $entry ) && ! SecurityWP_Visitor_IP::matches( '203.0.113.4', $entry ), "invalid range fails closed: '$entry'" );
		}
		secwp_vip_check( SecurityWP_Visitor_IP::matches( '203.0.113.4', '203.0.113.0/24' ) && ! SecurityWP_Visitor_IP::matches( '203.0.114.4', '203.0.113.0/24' ), 'IPv4 range matches only its own addresses' );
		secwp_vip_check( SecurityWP_Visitor_IP::matches( '2001:db8::1', '2001:db8::/32' ) && ! SecurityWP_Visitor_IP::matches( '2001:db9::1', '2001:db8::/32' ), 'IPv6 range matches only its own addresses' );
		secwp_vip_check( SecurityWP_Visitor_IP::matches( '::ffff:203.0.113.5', '203.0.113.0/24' ), 'IPv4-mapped address matches an IPv4 range' );
		foreach ( array( '0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '8.0.0.0/8', '::/0', '2000::/3', '2a00::/12' ) as $entry ) {
			secwp_vip_check( SecurityWP_Visitor_IP::too_broad( $entry ), "too broad: $entry" );
		}
		foreach ( array_merge( array( '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10', 'fc00::/7', '203.0.113.7', '2001:db8::1' ), SecurityWP_Visitor_IP::CLOUDFLARE ) as $entry ) {
			secwp_vip_check( SecurityWP_Visitor_IP::valid_range( $entry ) && ! SecurityWP_Visitor_IP::too_broad( $entry ), "accepted: $entry" );
		}
		secwp_vip_check( 22 === count( SecurityWP_Visitor_IP::CLOUDFLARE ), 'all 22 Cloudflare ranges present' );

		/* Checking what an administrator typed. */
		$checked = SecurityWP_Visitor_IP::check( "10.0.0.5\n10.0.0.5, 151.101.0.0/16 0.0.0.0/0\nproxy.example.test" );
		secwp_vip_check( array( '10.0.0.5', '151.101.0.0/16' ) === $checked['ok'], 'valid entries kept once each, any separator' );
		secwp_vip_check( array( 'proxy.example.test' ) === $checked['invalid'] && array( '0.0.0.0/0' ) === $checked['broad'], 'refused entries reported, not dropped silently' );

		/* Nothing configured. */
		SecurityWP_Visitor_IP::save( array() );
		secwp_vip_check( 'server' === SecurityWP_Visitor_IP::source() && array() === SecurityWP_Visitor_IP::trusted(), 'no list: the web server decides' );
		secwp_vip_check( $cdn === secwp_vip_seen( $cdn, '9.9.9.9', '9.9.9.9' ), 'no list: forwarded headers ignored' );
		secwp_vip_check( '' === secwp_vip_seen( 'not-an-ip', '9.9.9.9' ), 'no list: malformed server address gives no address' );

		/* List saved in the settings screen. */
		SecurityWP_Visitor_IP::save( array( $list, '10.0.0.0/8' ) );
		secwp_vip_check( 'setting' === SecurityWP_Visitor_IP::source() && array( $list, '10.0.0.0/8' ) === SecurityWP_Visitor_IP::trusted(), 'saved list in force' );
		secwp_vip_check( '9.9.9.9' === secwp_vip_seen( $cdn, '9.9.9.9' ), 'visitor behind the listed proxy recognised' );
		secwp_vip_check( '9.9.9.9' === secwp_vip_seen( $cdn, '1.2.3.4, 9.9.9.9' ), 'forged entry in front ignored' );
		secwp_vip_check( '9.9.9.9' === secwp_vip_seen( '10.0.0.2', '1.2.3.4, 9.9.9.9, 151.101.7.7' ), 'chain of two listed proxies followed' );
		secwp_vip_check( '2001:db8::1' === secwp_vip_seen( $cdn, '[2001:DB8::1]:443' ), 'port stripped and IPv6 normalised' );
		secwp_vip_check( '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '1.2.3.4' ), 'direct connection cannot claim another address' );
		secwp_vip_check( $cdn === secwp_vip_seen( $cdn, '9.9.9.9, garbage' ), 'garbage in the chain falls back to the connection' );
		secwp_vip_check( '9.9.9.9' === secwp_vip_seen( '9.9.9.9', '9.9.9.9' ), 'server that already restores the address still works' );
		secwp_vip_check( $cdn === secwp_vip_seen( $cdn, '', '1.2.3.4' ), 'CF-Connecting-IP alone is not read' );
		secwp_vip_check( '9.9.9.9' === secwp_vip_seen( $cdn, '9.9.9.9', '1.2.3.4' ), 'forged CF-Connecting-IP ignored' );

		/* Preview of a list that is not saved. */
		SecurityWP_Visitor_IP::save( array() );
		secwp_vip_seen( $cdn, '9.9.9.9' );
		secwp_vip_check( '9.9.9.9' === SecurityWP_Visitor_IP::address_with( array( $list ) ) && $cdn === SecurityWP_Traffic_Log::client_ip(), 'preview shows the new address without changing anything' );

		/* Signs of a problem, judged on the current page view. */
		secwp_vip_seen( '9.9.9.9' );
		secwp_vip_check( '' === SecurityWP_Visitor_IP::concern(), 'public address, no headers: no banner' );
		secwp_vip_check( '' === trim( secwp_vip_html( array( 'SecurityWP_Visitor_IP', 'banner' ) ) ), 'nothing printed when there is no sign of a problem' );
		secwp_vip_seen( '9.9.9.9', '9.9.9.9, 151.101.1.6' );
		secwp_vip_check( '' === SecurityWP_Visitor_IP::concern(), 'header that agrees: no banner' );
		secwp_vip_seen( $cdn, '9.9.9.9' );
		secwp_vip_check( 'forwarded' === SecurityWP_Visitor_IP::concern(), 'header naming someone else: banner' );
		secwp_vip_seen( $cdn, '', '9.9.9.9' );
		secwp_vip_check( 'forwarded' === SecurityWP_Visitor_IP::concern(), 'CF-Connecting-IP naming someone else: banner' );
		secwp_vip_seen( '10.0.0.2' );
		secwp_vip_check( 'internal' === SecurityWP_Visitor_IP::concern(), 'private address: banner' );
		$html = secwp_vip_html( array( 'SecurityWP_Visitor_IP', 'banner' ) );
		secwp_vip_check( false !== strpos( $html, 'ini-protector-utilities#secwp-visitor-ip' ), 'banner links to the settings section' );
		$vip_state = get_option( SecurityWP_Features::OPT_STATE );
		$settings  = new SecurityWP_Admin();
		foreach ( array( array( array(), 0 ), array( array( 'limit_login' => true ), 1 ), array( array( 'limit_login' => true, 'password_protect' => true ), 2 ) ) as $vip_row ) {
			update_option( SecurityWP_Features::OPT_STATE, $vip_row[0] );
			secwp_vip_check( $vip_row[1] === substr_count( secwp_vip_html( array( $settings, 'render' ) ), 'secwp-visitor-ip-banner' ), 'settings screen: ' . $vip_row[1] . ' banner(s) beside the limits that are on' );
		}
		// The cards sit in a two-column grid, so a banner between them ends up beside another feature.
		preg_match( '/<div class="secwp-feature-info">(?:(?!secwp-feature-info).)*?Limit login attempts(?:(?!<form).)*/s', secwp_vip_html( array( $settings, 'render' ) ), $vip_card );
		secwp_vip_check( false !== strpos( $vip_card[0] ?? '', 'secwp-visitor-ip-banner' ), 'settings screen: the banner is inside its own card' );
		secwp_vip_seen( '9.9.9.9' );
		secwp_vip_check( false === strpos( secwp_vip_html( array( $settings, 'render' ) ), 'secwp-visitor-ip-banner' ), 'settings screen: no banner without a sign of a problem' );
		update_option( SecurityWP_Features::OPT_STATE, $vip_state );

		/* Settings screen. */
		$screen = new SecurityWP_Utilities_Admin();
		SecurityWP_Visitor_IP::save( array( $list ) );
		secwp_vip_seen( $cdn, '9.9.9.9' );
		$html = secwp_vip_html( array( $screen, 'render' ) );
		secwp_vip_check( false !== strpos( $html, 'id="secwp-visitor-ip"' ) && 1 === preg_match( '#<textarea[^>]*name="proxies"[^>]*>151\.101\.0\.0/16</textarea>#', $html ), 'saved list shown in the field' );
		secwp_vip_check( false !== strpos( $html, '9.9.9.9' ) && false !== strpos( $html, $cdn ), 'recorded address and connection address shown' );
		$_SERVER['SERVER_SOFTWARE'] = '<script>alert(1)</script>nginx';
		secwp_vip_check( false === strpos( secwp_vip_html( array( $screen, 'render' ) ), '<script>alert(1)' ), 'server software is escaped' );

		/* Saving goes through a preview, and refused entries are never stored. */
		class Secwp_Vip_Redirect extends Exception {}
		remove_all_filters( 'wp_redirect' ); // WP-CLI's own handler prints a backtrace.
		add_filter( 'wp_redirect', static function ( $url ) {
			throw new Secwp_Vip_Redirect( $url );
		} );
		$post = static function ( array $fields ) use ( $screen ): string {
			$_POST    = array_merge( array( 'action' => 'secwp_utilities_action' ), $fields );
			$_REQUEST = $_POST + array( '_wpnonce' => wp_create_nonce( 'secwp_utilities_action' ) );
			try {
				$screen->handle_action();
			} catch ( Secwp_Vip_Redirect $r ) {
				return $r->getMessage();
			}
			return '';
		};
		SecurityWP_Visitor_IP::save( array() );
		$url = $post( array( 'do' => 'proxies_preview', 'proxies' => $list ) );
		secwp_vip_check( array() === SecurityWP_Visitor_IP::trusted() && false !== strpos( $url, '#secwp-visitor-ip' ), 'preview saves nothing' );
		$html = secwp_vip_html( array( $screen, 'render' ) );
		secwp_vip_check( false !== strpos( $html, 'value="proxies_save"' ) && false !== strpos( $html, '9.9.9.9' ), 'preview shows the resulting address and a save button' );
		$post( array( 'do' => 'proxies_save' ) );
		secwp_vip_check( array( $list ) === SecurityWP_Visitor_IP::trusted(), 'previewed list saved' );
		$post( array( 'do' => 'proxies_save' ) );
		secwp_vip_check( array( $list ) === SecurityWP_Visitor_IP::trusted(), 'saving without a preview changes nothing' );
		$url = $post( array( 'do' => 'proxies_preview', 'proxies' => "$list\n0.0.0.0/0\nnonsense" ) );
		$html = secwp_vip_html( array( $screen, 'render' ) );
		secwp_vip_check( false === strpos( $html, 'value="proxies_save"' ) && false !== strpos( $html, '0.0.0.0/0' ) && false !== strpos( $html, 'nonsense' ), 'a list with refused entries cannot be saved and says why' );
		$post( array( 'do' => 'proxies_save' ) );
		secwp_vip_check( array( $list ) === SecurityWP_Visitor_IP::trusted(), 'refused list is not saved' );
		$post( array( 'do' => 'proxies_cancel' ) );
		$post( array( 'do' => 'proxies_cloudflare', 'proxies' => '10.0.0.1' ) );
		$post( array( 'do' => 'proxies_save' ) );
		secwp_vip_check( array_merge( array( '10.0.0.1' ), SecurityWP_Visitor_IP::CLOUDFLARE ) === SecurityWP_Visitor_IP::trusted(), 'Cloudflare button adds its ranges to what was typed' );
		$post( array( 'do' => 'proxies_preview', 'proxies' => '' ) );
		$post( array( 'do' => 'proxies_save' ) );
		secwp_vip_check( 'server' === SecurityWP_Visitor_IP::source(), 'an empty list turns the feature off' );

		/* A new address that is already blocked would lock the administrator's own visitors out. */
		$blocks = get_option( SecurityWP_IP_Block::OPTION );
		update_option( SecurityWP_IP_Block::OPTION, array( '9.9.9.9' => array( 'reason' => 't', 'time' => time(), 'expires' => 0, 'source' => 'manual' ) ), false );
		$post( array( 'do' => 'proxies_preview', 'proxies' => $list ) );
		secwp_vip_check( false !== strpos( secwp_vip_html( array( $screen, 'render' ) ), 'is on the block list' ), 'preview warns when the new address is blocked' );
		$post( array( 'do' => 'proxies_cancel' ) );
		false === $blocks ? delete_option( SecurityWP_IP_Block::OPTION ) : update_option( SecurityWP_IP_Block::OPTION, $blocks, false );

		/* Settings export and import. */
		SecurityWP_Visitor_IP::save( array() );
		secwp_vip_check( ! isset( SecurityWP_Settings_Transfer::export()['features']['visitor_ip'] ), 'an empty list is not exported, so importing never clears one' );
		SecurityWP_Visitor_IP::save( array( $list ) );
		$json = SecurityWP_Settings_Transfer::export_json();
		secwp_vip_check( array() === SecurityWP_Settings_Transfer::diff( SecurityWP_Settings_Transfer::parse( $json ) ), 'own export shows no changes' );
		SecurityWP_Visitor_IP::save( array( '10.0.0.1' ) );
		$parsed = SecurityWP_Settings_Transfer::parse( $json );
		$rows   = SecurityWP_Settings_Transfer::diff( $parsed );
		secwp_vip_check( 1 === count( $rows ) && $rows[0]['sensitive'] && '10.0.0.1' === $rows[0]['from'] && $list === $rows[0]['to'], 'list change shown and highlighted before import' );
		SecurityWP_Settings_Transfer::apply( $parsed, 'test' );
		secwp_vip_check( array( $list ) === SecurityWP_Visitor_IP::trusted(), 'import applies the list' );
		SecurityWP_Settings_Transfer::undo( 'test' );
		secwp_vip_check( array( '10.0.0.1' ) === SecurityWP_Visitor_IP::trusted(), 'undo restores the previous list' );
		$bad = SecurityWP_Settings_Transfer::parse( wp_json_encode( array( 'format' => 'ini-protector-settings', 'schema' => 1, 'features' => array( 'visitor_ip' => array( 'config' => array( 'trusted_proxies' => "$list\n0.0.0.0/0" ) ) ) ) ) );
		secwp_vip_check( $list === SecurityWP_Settings_Transfer::diff( $bad )[0]['to'] && false !== strpos( implode( ' ', $bad['ignored'] ), '0.0.0.0/0' ), 'too-broad entry in a file is skipped and reported' );
		$bad = SecurityWP_Settings_Transfer::parse( wp_json_encode( array( 'format' => 'ini-protector-settings', 'schema' => 1, 'features' => array( 'visitor_ip' => array( 'config' => array( 'trusted_proxies' => array( 'x' ) ) ) ) ) ) );
		secwp_vip_check( array() === SecurityWP_Settings_Transfer::diff( $bad ), 'malformed list in a file changes nothing' );

		/* No old names on this site: nothing to say. */
		secwp_vip_check( array() === SecurityWP_Old_Names::in_use(), 'no old names in use' );
		set_current_screen( 'dashboard' );
		secwp_vip_check( '' === secwp_vip_html( array( 'SecurityWP_Old_Names', 'notice' ) ), 'no notice without old names' );
		secwp_vip_check( 0 === strpos( SecurityWP_Vuln_Scan::endpoint_for( 'plugin', 'x' ), 'https://www.wpvulnerability.net/' ), 'default vulnerability database address unchanged' );

		foreach ( $cases as $name => $exec ) {
			$run = WP_CLI::runcommand( 'eval-file ' . escapeshellarg( __FILE__ ) . ' ' . $name, array( 'launch' => true, 'return' => 'all', 'exit_error' => false, 'command_args' => array( '--exec=' . escapeshellarg( $exec ) ) ) );
			echo rtrim( $run->stdout ), "\n";
			if ( 0 !== $run->return_code || false === strpos( $run->stdout, "PASS: [$name]" ) ) {
				throw new RuntimeException( "case $name: " . $run->stderr );
			}
		}
		echo "Visitor IP suite completed.\n";
	} else {
		SecurityWP_Visitor_IP::save( array( '8.8.4.0/24' ) ); // A different list saved in the screen.
		$ok    = static function ( $condition, $message ) use ( $case ) {
			secwp_vip_check( $condition, "[$case] $message" );
		};
		$names = array_keys( SecurityWP_Old_Names::in_use() );
		set_current_screen( 'dashboard' );
		$notice = secwp_vip_html( array( 'SecurityWP_Old_Names', 'notice' ) );
		$utils  = secwp_vip_html( array( new SecurityWP_Utilities_Admin(), 'render' ) );
		$field  = 1 === preg_match( '/<textarea[^>]*name="proxies"[^>]*>/', $utils );
		switch ( $case ) {
			case 'new':
			case 'new_array':
			case 'both':
				$ok( 'constant' === SecurityWP_Visitor_IP::source() && '9.9.9.9' === secwp_vip_seen( $cdn, '9.9.9.9' ), 'list in wp-config.php in force' );
				$ok( '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '9.9.9.9' ) && '8.8.8.8' === secwp_vip_seen( '8.8.8.8', '9.9.9.9' ), 'it replaces the saved list and the old name' );
				$ok( ! $field && false !== strpos( $utils, 'INIPR_TRUSTED_PROXIES' ), 'screen is read-only and says why' );
				$ok( ( 'both' === $case ? array( 'SECWP_TRUSTED_PROXIES' ) : array() ) === $names, 'only the leftover old name is reported' );
				break;
			case 'new_empty':
				$ok( 'constant' === SecurityWP_Visitor_IP::source() && '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '9.9.9.9' ), 'an empty list in wp-config.php switches the saved one off (way back in)' );
				break;
			case 'new_bad':
				$ok( array( '151.101.0.0/16' ) === SecurityWP_Visitor_IP::trusted() && '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '9.9.9.9' ), 'refused entries never trusted' );
				$ok( false !== strpos( $utils, '0.0.0.0/0' ) && false !== strpos( $utils, 'nonsense' ), 'refused entries shown on the screen' );
				break;
			case 'old':
				$ok( 'old_constant' === SecurityWP_Visitor_IP::source() && '9.9.9.9' === secwp_vip_seen( $cdn, '1.2.3.4, 9.9.9.9' ) && '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '9.9.9.9' ), 'old list name works as before' );
				$ok( array( 'SECWP_TRUSTED_PROXIES' ) === $names && false !== strpos( $notice, 'INIPR_TRUSTED_PROXIES' ) && false !== strpos( $notice, '2.0' ), 'notice names the new name and the version it stops working in' );
				$ok( ! $field, 'screen is read-only' );
				break;
			case 'old_broad':
				$ok( '1.2.3.4' === secwp_vip_seen( '1.2.3.4', '0.0.0.0' ) || '' !== secwp_vip_seen( $cdn, '9.9.9.9' ), 'old name keeps accepting what it accepted' );
				$ok( array( '0.0.0.0/0' ) === SecurityWP_Visitor_IP::trusted() && false !== strpos( $utils, 'too broad' ), 'and the screen points out the range' );
				break;
			case 'legacy':
				$ok( false !== strpos( $notice, 'no longer does anything here' ), 'with a saved list the notice only asks to delete the line' );
				SecurityWP_Visitor_IP::save( array() );
				$notice = secwp_vip_html( array( 'SecurityWP_Old_Names', 'notice' ) );
				$ok( 'old_setting' === SecurityWP_Visitor_IP::source() && '9.9.9.9' === secwp_vip_seen( $cdn, '9.9.9.9, 8.8.8.8' ), 'old proxy setting works as before (left-most address)' );
				$ok( '1.2.3.4' === secwp_vip_seen( $cdn, '9.9.9.9', '1.2.3.4' ) && $cdn === secwp_vip_seen( $cdn, '10.0.0.9' ), 'header order and private-address rule unchanged' );
				$ok( 'old_setting' === SecurityWP_Visitor_IP::concern(), 'banner explains the old setting' );
				$ok( array( 'SECWP_TRUST_PROXY' ) === $names && false !== strpos( $notice, 'version 2.0' ) && false !== strpos( $notice, 'get around' ) && false !== strpos( $notice, 'ini-protector-utilities#secwp-visitor-ip' ), 'notice says why it is unsafe, when it goes, and links to the replacement' );
				SecurityWP_Visitor_IP::save( array( $list ) );
				$ok( 'setting' === SecurityWP_Visitor_IP::source() && '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '9.9.9.9' ), 'a saved list replaces it at once' );
				secwp_vip_seen( $cdn, '9.9.9.9' );
				$ok( '' === SecurityWP_Visitor_IP::concern(), 'then the banner is gone' );
				secwp_vip_seen( $cdn, '7.7.7.7, 9.9.9.9' );
				$ok( '7.7.7.7' === SecurityWP_Visitor_IP::address_with( array() ) && '9.9.9.9' === SecurityWP_Visitor_IP::address_with( array( $list ) ), 'preview of an emptied list accounts for the old setting' );
				wp_set_current_user( 0 );
				$ok( '' === secwp_vip_html( array( 'SecurityWP_Old_Names', 'notice' ) ), 'notice is for administrators only' );
				break;
			case 'legacy_off':
				$ok( array() === $names && '' === $notice, 'a setting that is off is not reported' );
				break;
			case 'cf':
				SecurityWP_Visitor_IP::save( array( $list ) );
				$ok( '1.2.3.4' === secwp_vip_seen( $cdn, '9.9.9.9', '1.2.3.4' ) && '8.8.4.4' === secwp_vip_seen( '8.8.4.4', '', '1.2.3.4' ), 'CF-Connecting-IP opt-in works as before' );
				$ok( array( 'SECWP_TRUST_CF_CONNECTING_IP' ) === $names && false !== strpos( $notice, 'version 2.0' ), 'and is reported with its deadline' );
				break;
			case 'vuln_old':
				$ok( 0 === strpos( SecurityWP_Vuln_Scan::endpoint_for( 'plugin', 'x' ), 'https://mirror.example.test/' ), 'old mirror name still works' );
				$ok( array( 'SECWP_VULN_API_BASE' ) === $names && false !== strpos( $notice, 'INIPR_VULN_API_BASE' ), 'notice names the new name' );
				break;
			case 'vuln_new':
				$ok( 0 === strpos( SecurityWP_Vuln_Scan::endpoint_for( 'plugin', 'x' ), 'https://new.example.test/' ), 'new mirror name wins' );
				break;
		}
	}
} finally {
	$_SERVER = $vip_server;
	false === $vip_config ? delete_option( SecurityWP_Features::OPT_CONFIG ) : update_option( SecurityWP_Features::OPT_CONFIG, $vip_config, false );
	false === $vip_undo ? delete_option( SecurityWP_Settings_Transfer::OPT_UNDO ) : update_option( SecurityWP_Settings_Transfer::OPT_UNDO, $vip_undo, false );
}

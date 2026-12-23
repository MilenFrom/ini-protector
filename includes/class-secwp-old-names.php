<?php
/**
 * Settings and commands from before the plugin was called INI Protector. They keep working for
 * now; sites that use one are told what to write instead and when the old name stops working.
 *
 * Only names people type are listed here. Internal class, option and hook names keep their
 * secwp_ / SecurityWP_ prefix: nobody sees them, and saved settings depend on them.
 *
 * @package INI Protector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityWP_Old_Names {

	/** The version that stops accepting renamed constants and `wp secwp`. */
	const RENAMED_UNTIL = '2.0';

	/** The version that drops the two settings that trust a header without a good reason to. */
	const UNSAFE_UNTIL = '1.15.0';

	/**
	 * Old names this site's wp-config.php still uses, each with what to do about it.
	 *
	 * @return array<string,string> name => advice
	 */
	public static function in_use(): array {
		$out = array();
		foreach ( array( 'SECWP_TRUSTED_PROXIES' => 'INIPR_TRUSTED_PROXIES', 'SECWP_VULN_API_BASE' => 'INIPR_VULN_API_BASE' ) as $old => $new ) {
			if ( defined( $old ) ) {
				/* translators: 1: old constant name, 2: new constant name, 3: version number. */
				$out[ $old ] = sprintf( __( '%1$s is now called %2$s. The old name stops working in version %3$s.', 'ini-protector' ), $old, $new, self::RENAMED_UNTIL );
			}
		}
		if ( defined( 'SECWP_TRUST_PROXY' ) && SECWP_TRUST_PROXY ) {
			$out['SECWP_TRUST_PROXY'] = 'old_setting' === SecurityWP_Visitor_IP::source()
				/* translators: %s: version number. */
				? sprintf( __( 'SECWP_TRUST_PROXY lets visitors choose the IP address they are recorded under. It will be removed in version %s. List your proxy’s addresses under Visitor IP Configuration before then, or your visitors may all share one address and lock each other out.', 'ini-protector' ), self::UNSAFE_UNTIL )
				: __( 'SECWP_TRUST_PROXY no longer does anything here, because a trusted proxy list is in use. You can delete the line.', 'ini-protector' );
		}
		if ( defined( 'SECWP_TRUST_CF_CONNECTING_IP' ) && SECWP_TRUST_CF_CONNECTING_IP ) {
			/* translators: %s: version number. */
			$out['SECWP_TRUST_CF_CONNECTING_IP'] = sprintf( __( 'SECWP_TRUST_CF_CONNECTING_IP will be removed in version %s. Cloudflare also works without it, through the trusted proxy list, so you can delete the line.', 'ini-protector' ), self::UNSAFE_UNTIL );
		}
		return $out;
	}

	/**
	 * Dashboard, Plugins and INI Protector screens, for people who can act on it. It goes away by
	 * itself once wp-config.php is updated.
	 */
	public static function notice(): void {
		$screen = get_current_screen();
		$here   = $screen && ( in_array( $screen->base, array( 'dashboard', 'plugins' ), true ) || false !== strpos( $screen->id, 'ini-protector' ) );
		// On a network only super admins can edit wp-config.php.
		if ( ! $here || ! current_user_can( is_multisite() ? 'manage_network_options' : 'manage_options' ) ) {
			return;
		}
		$old = self::in_use();
		if ( ! $old ) {
			return;
		}
		echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'INI Protector: please update wp-config.php', 'ini-protector' ) . '</strong></p><ul class="ul-disc">';
		foreach ( $old as $advice ) {
			echo '<li>' . esc_html( $advice ) . '</li>';
		}
		printf( '</ul><p><a href="%s">%s</a></p></div>', esc_url( SecurityWP_Visitor_IP::settings_url() ), esc_html__( 'Open Visitor IP Configuration', 'ini-protector' ) );
	}

	/** Runs before any `wp secwp …` command. Goes to the error output, so scripts reading the result are unaffected. */
	public static function cli_warning(): void {
		static $said = false; // WP-CLI fires the hook for the command and for its parent.
		if ( $said ) {
			return;
		}
		$said = true;
		WP_CLI::warning( sprintf( '"wp secwp" is now "wp inipr". The old name stops working in version %s.', self::RENAMED_UNTIL ) );
	}
}

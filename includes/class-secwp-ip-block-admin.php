<?php
/**
 * INI Protector → IP Block admin page.
 *
 * The home for blocking decisions, separate from the Traffic monitor (which is a read-only
 * forensics view):
 *
 *   1. Suggested by the system — addresses the traffic monitor flags as abusive.
 *   2. Currently blocked — the active blocklist, with Unblock.
 *   3. Manual add — block an address by hand.
 *
 * Every block, wherever it starts (a suggestion, the form here, the Traffic page), goes through
 * the same confirmation, which says how many people it may affect and asks how long it should
 * last. Nothing is blocked automatically: the plugin cannot tell how many people share an address.
 *
 * Verdict badges reuse the same level→label mapping as the Traffic page so the two views agree.
 *
 * @package INI Protector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityWP_IP_Block_Admin {

	const SLUG = 'ini-protector-ipblock';
	const CAP  = 'manage_options';

	/** How many suggested rules to show. */
	const SUGGEST_LIMIT = 25;

	private $page_hook = '';

	public function __construct() {
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
		add_action( 'admin_menu', array( $this, 'menu' ), 21 );
		add_action( 'admin_post_secwp_ipblock_action', array( $this, 'handle_action' ) );
		add_action( 'admin_notices', array( __CLASS__, 'autoblock_notice' ) );
	}

	/** The confirmation screen for blocking $ip. $extra: from (suggestion|traffic), hours, view. */
	public static function confirm_url( string $ip, array $extra = array() ): string {
		return add_query_arg( array_merge( array( 'page' => self::SLUG, 'block' => rawurlencode( $ip ) ), $extra ), admin_url( 'admin.php' ) );
	}

	/** Tell sites that were blocking automatically that this stopped. Shown until dismissed. */
	public static function autoblock_notice(): void {
		$screen = get_current_screen();
		$here   = $screen && ( in_array( $screen->base, array( 'dashboard', 'plugins' ), true ) || false !== strpos( $screen->id, 'ini-protector' ) );
		if ( ! $here || ! current_user_can( self::CAP ) || ! get_option( SecurityWP_IP_Block::OPT_AUTOBLOCK_REMOVED ) ) {
			return;
		}
		printf(
			'<div class="notice notice-warning"><p><strong>%s</strong> %s</p><form method="post" action="%s"><p><input type="hidden" name="action" value="secwp_ipblock_action" /><input type="hidden" name="do" value="dismiss_autoblock" />',
			esc_html__( 'Automatic IP blocking was removed from INI Protector.', 'ini-protector' ),
			esc_html__( 'It was on here. Many people can share one address, and it could shut all of them out. Login, two-factor and site-password limits still work, blocks it already made end on their own, and suspicious addresses are still suggested on the IP Block page for you to decide.', 'ini-protector' ),
			esc_url( admin_url( 'admin-post.php' ) )
		);
		wp_nonce_field( 'secwp_ipblock_action' );
		printf(
			'<a class="button" href="%s">%s</a> <button type="submit" class="button-link">%s</button></p></form></div>',
			esc_url( admin_url( 'admin.php?page=' . self::SLUG ) ),
			esc_html__( 'Open IP Block', 'ini-protector' ),
			esc_html__( 'Dismiss', 'ini-protector' )
		);
	}

	public function enqueue( string $hook ): void {
		if ( $hook !== $this->page_hook ) {
			return;
		}
		wp_enqueue_style( 'secwp-ip-block-admin-css', SECWP_PLUGIN_URL . 'assets/ip-block-admin.css', array(), SECWP_VERSION );
	}

	public function menu(): void {
		$this->page_hook = add_submenu_page(
			'ini-protector',
			__( 'IP Block', 'ini-protector' ),
			__( 'IP Block', 'ini-protector' ),
			self::CAP,
			self::SLUG,
			array( $this, 'render' )
		);
	}

	/* --------------------------------------------------------------------- */
	/* Actions                                                                */
	/* --------------------------------------------------------------------- */

	public function handle_action(): void {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission.', 'ini-protector' ) );
		}
		check_admin_referer( 'secwp_ipblock_action' );

		$do   = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$ip   = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$from = isset( $_POST['from'] ) ? sanitize_key( wp_unslash( $_POST['from'] ) ) : '';
		$args = array( 'page' => self::SLUG );
		$msg  = 'invalid';

		switch ( $do ) {
			case 'confirm_block':
				$duration = isset( $_POST['duration'] ) ? sanitize_key( wp_unslash( $_POST['duration'] ) ) : '';
				$why      = 'suggestion' === $from ? $this->suggested_reason( $ip ) : '';
				if ( '' !== $why ) {
					/* translators: %s: why the IP was suggested */
					$reason = sprintf( __( 'Suggested: %s', 'ini-protector' ), $why );
				} else {
					$reason = 'traffic' === $from ? __( 'Blocked from Traffic view', 'ini-protector' ) : __( 'Blocked from IP Block page', 'ini-protector' );
				}
				$res = SecurityWP_IP_Block::block_for( $ip, $duration, $reason, '' !== $why ? SecurityWP_IP_Block::SOURCE_SUGGESTION : SecurityWP_IP_Block::SOURCE_MANUAL );
				$msg = is_wp_error( $res ) ? $res->get_error_code() : 'blocked';
				if ( 'traffic' === $from ) {
					$args = $this->traffic_args( $ip, $_POST );
				}
				break;
			case 'block':
			case 'apply':
				// A form from a page opened before the update: ask first, like everything else.
				wp_safe_redirect( self::confirm_url( $ip, 'apply' === $do ? array( 'from' => 'suggestion' ) : array() ) );
				exit;
			case 'unblock':
				SecurityWP_IP_Block::unblock( $ip );
				$msg = 'unblocked';
				break;
			case 'dismiss_autoblock':
				delete_option( SecurityWP_IP_Block::OPT_AUTOBLOCK_REMOVED );
				$msg = 'dismissed';
				break;
		}

		$args['secwp_msg'] = $msg;
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/** Why the system suggests blocking this address right now, or ''. Never taken from the request. */
	private function suggested_reason( string $ip ): string {
		$ip = SecurityWP_Input::normalize_ip( $ip );
		return '' === $ip ? '' : (string) ( SecurityWP_Traffic_Log::suggestions( 1, $ip )[0]['reason'] ?? '' );
	}

	/** Query arguments that lead back to the Traffic view a block was started from. */
	private function traffic_args( string $ip, array $input ): array {
		$args = array( 'page' => SecurityWP_Traffic_Admin::SLUG, 'hours' => isset( $input['hours'] ) && is_scalar( $input['hours'] ) ? (int) $input['hours'] : 24 );
		if ( 'ip' === ( $input['view'] ?? '' ) && filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			$args['ip'] = $ip;
		}
		return $args;
	}

	/* --------------------------------------------------------------------- */
	/* Render                                                                 */
	/* --------------------------------------------------------------------- */

	public function render(): void {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only shows the confirmation; blocking needs its nonce.
		if ( isset( $_GET['block'] ) && is_string( $_GET['block'] ) ) {
			$this->render_confirm( sanitize_text_field( wp_unslash( $_GET['block'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}
		delete_option( 'secwp_autoblock_state' ); // Left by versions before 1.13.0 where Auto-Block was off.

		$monitor_on = class_exists( 'SecurityWP_Features' ) && SecurityWP_Features::is_on( 'traffic_log' );
		$suggested  = $monitor_on ? SecurityWP_Traffic_Log::suggestions( self::SUGGEST_LIMIT ) : array();
		$blocked    = SecurityWP_IP_Block::all();

		// Don't suggest an IP that is already blocked (an expired temp block no longer is).
		$active    = SecurityWP_IP_Block::active();
		$suggested = array_values( array_filter(
			$suggested,
			static function ( $row ) use ( $active ) {
				return ! isset( $active[ (string) ( $row['ip'] ?? '' ) ] );
			}
		) );

		echo '<div class="wrap secwp-wrap">';
		echo '<h1 class="secwp-h1"><span class="dashicons dashicons-shield"></span> ' . esc_html__( 'IP Block', 'ini-protector' ) . '</h1>';
		$this->notice();

		SecurityWP_Visitor_IP::banner();
		$this->render_suggested( $suggested, $monitor_on );
		$this->render_blocklist( $blocked );

		echo '</div>';
	}

	/**
	 * The one screen every block goes through. It says who may be affected and asks for how long;
	 * nothing is blocked until its form is sent.
	 */
	private function render_confirm( string $raw ): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only; decides wording and where Cancel leads.
		$from  = isset( $_GET['from'] ) ? sanitize_key( wp_unslash( $_GET['from'] ) ) : '';
		$view  = isset( $_GET['view'] ) && 'ip' === $_GET['view'] ? 'ip' : '';
		$hours = isset( $_GET['hours'] ) && is_scalar( $_GET['hours'] ) ? (int) $_GET['hours'] : 24;
		// phpcs:enable
		$ip   = SecurityWP_Input::normalize_ip( $raw );
		$back = add_query_arg( 'traffic' === $from ? $this->traffic_args( $ip, array( 'hours' => $hours, 'view' => $view ) ) : array( 'page' => self::SLUG ), admin_url( 'admin.php' ) );

		echo '<div class="wrap secwp-wrap">';
		echo '<h1 class="secwp-h1"><span class="dashicons dashicons-shield"></span> ' . esc_html__( 'Block an IP address', 'ini-protector' ) . '</h1>';

		$refused = '';
		if ( '' === $ip ) {
			$refused = __( 'That is not a valid IP address.', 'ini-protector' );
		} elseif ( SecurityWP_IP_Block::current_ip() === $ip ) {
			$refused = __( 'You can’t block your own current IP address.', 'ini-protector' );
		}
		if ( '' !== $refused ) {
			printf( '<div class="notice notice-error inline"><p>%s</p></div><p><a class="button" href="%s">%s</a></p></div>', esc_html( $refused ), esc_url( $back ), esc_html__( 'Back', 'ini-protector' ) );
			return;
		}

		$why = 'suggestion' === $from ? $this->suggested_reason( $ip ) : '';
		echo '<div class="secwp-card secwp-card-wide"><div class="secwp-card-body">';
		echo '<table class="secwp-confirm"><tbody>';
		printf( '<tr><th>%s</th><td><code class="secwp-ip-big">%s</code></td></tr>', esc_html__( 'IP address', 'ini-protector' ), esc_html( $ip ) );
		if ( '' !== $why ) {
			printf( '<tr><th>%s</th><td>%s</td></tr>', esc_html__( 'Why it was suggested', 'ini-protector' ), esc_html( $why ) );
		}
		$current = SecurityWP_IP_Block::active()[ $ip ] ?? null;
		if ( $current ) {
			printf(
				'<tr><th>%s</th><td>%s</td></tr>',
				esc_html__( 'Already blocked', 'ini-protector' ),
				/* translators: %s: "Permanent" or the date the current block ends. */
				esc_html( sprintf( __( '%s. Your choice below replaces this.', 'ini-protector' ), $this->expires_label( (int) ( $current['expires'] ?? 0 ) ) ) )
			);
		}
		echo '</tbody></table>';

		foreach ( $this->strong_warnings( $ip ) as $warning ) {
			printf( '<div class="notice notice-error inline secwp-block-strong"><p>%s</p></div>', esc_html( $warning ) );
		}
		printf(
			'<div class="notice notice-warning inline"><p>%s</p></div>',
			esc_html__( 'Many people can share one IP address, for example in an office, on a mobile network or behind a CDN. Blocking it blocks all of them.', 'ini-protector' )
		);

		printf( '<form method="post" action="%s">', esc_url( admin_url( 'admin-post.php' ) ) );
		foreach ( array( 'action' => 'secwp_ipblock_action', 'do' => 'confirm_block', 'ip' => $ip, 'from' => $from, 'view' => $view, 'hours' => (string) $hours ) as $name => $value ) {
			printf( '<input type="hidden" name="%s" value="%s" />', esc_attr( $name ), esc_attr( $value ) );
		}
		wp_nonce_field( 'secwp_ipblock_action' );
		printf( '<p><label for="secwp-duration"><strong>%s</strong></label> <select id="secwp-duration" name="duration">', esc_html__( 'Block for', 'ini-protector' ) );
		foreach ( self::duration_labels() as $key => $label ) {
			printf( '<option value="%s"%s>%s</option>', esc_attr( $key ), selected( $key, SecurityWP_IP_Block::DEFAULT_DURATION, false ), esc_html( $label ) );
		}
		printf(
			'</select></p><p><button type="submit" class="button button-primary">%s</button> <a class="button" href="%s">%s</a></p></form>',
			esc_html__( 'Block this address', 'ini-protector' ),
			esc_url( $back ),
			esc_html__( 'Cancel', 'ini-protector' )
		);
		echo '</div></div></div>';
	}

	private static function duration_labels(): array {
		return array(
			'15m'       => __( '15 minutes', 'ini-protector' ),
			'1h'        => __( '1 hour', 'ini-protector' ),
			'24h'       => __( '24 hours', 'ini-protector' ),
			'7d'        => __( '7 days', 'ini-protector' ),
			'permanent' => __( 'Permanently, until someone removes it', 'ini-protector' ),
		);
	}

	/** Reasons this particular address is probably the wrong one to block. */
	private function strong_warnings( string $ip ): array {
		$out = array();
		if ( SecurityWP_Visitor_IP::in_list( $ip, SecurityWP_Visitor_IP::trusted() ) || SecurityWP_Input::remote_ip() === $ip ) {
			$out[] = __( 'This address is on your trusted proxy list, or your own visit came through it. It is probably a proxy or CDN, and blocking it could shut out every visitor.', 'ini-protector' );
		}
		if ( SecurityWP_Visitor_IP::is_internal( $ip ) ) {
			$out[] = __( 'This is a private address. It is probably your own server, proxy or network, not a visitor, and blocking it could shut out everyone.', 'ini-protector' );
		} elseif ( SecurityWP_Visitor_IP::is_verified_bot( $ip ) ) {
			$out[] = __( 'This is a verified search engine crawler. Blocking it can remove your pages from search results.', 'ini-protector' );
		}
		return $out;
	}

	private function render_suggested( array $suggested, bool $monitor_on ): void {
		echo '<div class="secwp-card secwp-card-wide"><div class="secwp-card-head"><span class="dashicons dashicons-lightbulb"></span><h2>' . esc_html__( 'Suggested by the system', 'ini-protector' ) . '</h2></div><div class="secwp-card-body">';

		if ( ! $monitor_on ) {
			printf(
				'<p class="secwp-empty">%s <a href="%s">%s</a></p>',
				esc_html__( 'The traffic monitor is off, so there are no suggestions yet. Turn on “Traffic monitor” to start flagging abusive IPs.', 'ini-protector' ),
				esc_url( admin_url( 'admin.php?page=ini-protector' ) ),
				esc_html__( 'Go to settings', 'ini-protector' )
			);
			echo '</div></div>';
			return;
		}

		if ( empty( $suggested ) ) {
			echo '<p class="secwp-empty">' . esc_html__( 'No IPs are over the abuse threshold right now. Nothing to suggest.', 'ini-protector' ) . '</p>';
			echo '</div></div>';
			return;
		}

		printf(
			'<p class="secwp-hint">%s</p>',
			esc_html(
				sprintf(
					/* translators: %d: look-back window in hours */
					__( 'Addresses with many failed logins, missing pages or probes in the last %d hours. Nothing is blocked until you decide. Open an address to look into it first.', 'ini-protector' ),
					SecurityWP_Traffic_Log::SUGGEST_HOURS
				)
			)
		);

		echo '<table class="widefat striped"><thead><tr>';
		foreach ( array( __( 'IP', 'ini-protector' ), __( 'Severity', 'ini-protector' ), __( 'Why', 'ini-protector' ), '' ) as $h ) {
			echo '<th>' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $suggested as $row ) {
			$ip       = (string) ( $row['ip'] ?? '' );
			$why      = (string) ( $row['reason'] ?? '' );
			$severity = (string) ( $row['severity'] ?? 'medium' );
			if ( '' === $ip ) {
				continue;
			}
			echo '<tr>';
			printf( '<td><a class="secwp-ip-link" href="%s"><code>%s</code></a></td>', esc_url( $this->ip_detail_url( $ip ) ), esc_html( $ip ) );
			echo '<td>' . $this->severity_badge( $severity ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput -- built from esc_* in helper.
			printf( '<td>%s</td>', esc_html( $why ) );
			printf( '<td><a class="button button-small button-primary" href="%s">%s</a></td>', esc_url( self::confirm_url( $ip, array( 'from' => 'suggestion' ) ) ), esc_html__( 'Block…', 'ini-protector' ) );
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '</div></div>';
	}

	private function render_blocklist( array $blocked ): void {
		echo '<div class="secwp-card secwp-card-wide"><div class="secwp-card-head"><span class="dashicons dashicons-dismiss"></span><h2>' . esc_html__( 'Currently blocked', 'ini-protector' ) . '</h2></div><div class="secwp-card-body">';

		// Manual add form.
		?>
		<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="secwp-block-add">
			<input type="hidden" name="page" value="<?php echo esc_attr( self::SLUG ); ?>" />
			<input type="text" name="block" class="secwp-input" required placeholder="<?php esc_attr_e( 'IP address to block', 'ini-protector' ); ?>" style="max-width:240px;" />
			<button type="submit" class="button"><?php esc_html_e( 'Block IP…', 'ini-protector' ); ?></button>
		</form>
		<?php

		if ( empty( $blocked ) ) {
			echo '<p class="secwp-empty">' . esc_html__( 'No IPs are blocked.', 'ini-protector' ) . '</p>';
		} else {
			echo '<table class="widefat striped"><thead><tr>';
			foreach ( array( __( 'IP', 'ini-protector' ), __( 'Reason', 'ini-protector' ), __( 'Source', 'ini-protector' ), __( 'Blocked', 'ini-protector' ), __( 'Expires', 'ini-protector' ), '' ) as $h ) {
				echo '<th>' . esc_html( $h ) . '</th>';
			}
			echo '</tr></thead><tbody>';
			foreach ( $blocked as $ip => $meta ) {
				echo '<tr>';
				printf( '<td><a class="secwp-ip-link" href="%s"><code>%s</code></a></td>', esc_url( $this->ip_detail_url( (string) $ip ) ), esc_html( (string) $ip ) );
				printf( '<td>%s</td>', esc_html( (string) ( $meta['reason'] ?? '' ) ) );
				echo '<td>' . $this->source_label( (string) ( $meta['source'] ?? SecurityWP_IP_Block::SOURCE_MANUAL ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput -- built from esc_* in helper.
				printf( '<td>%s</td>', esc_html( ! empty( $meta['time'] ) ? date_i18n( 'Y-m-d H:i', (int) $meta['time'] ) : '' ) );
				printf( '<td>%s</td>', esc_html( $this->expires_label( (int) ( $meta['expires'] ?? 0 ) ) ) );
				echo '<td>' . $this->unblock_button( (string) $ip ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput -- built from esc_* in helper.
				echo '</tr>';
			}
			echo '</tbody></table>';
		}
		echo '</div></div>';
	}

	/* --------------------------------------------------------------------- */
	/* Helpers                                                                */
	/* --------------------------------------------------------------------- */

	/** Link to the Traffic single-IP drill-down so the admin can investigate before blocking. */
	private function ip_detail_url( string $ip ): string {
		return add_query_arg(
			array( 'page' => SecurityWP_Traffic_Admin::SLUG, 'ip' => $ip, 'hours' => 168 ),
			admin_url( 'admin.php' )
		);
	}

	private function source_label( string $source ): string {
		$map = array(
			SecurityWP_IP_Block::SOURCE_MANUAL     => array( 'medium', __( 'Manual', 'ini-protector' ) ),
			SecurityWP_IP_Block::SOURCE_SUGGESTION => array( 'medium', __( 'Suggested', 'ini-protector' ) ),
			SecurityWP_IP_Block::SOURCE_AUTO       => array( 'high', __( 'Auto', 'ini-protector' ) ),
		);
		$m = $map[ $source ] ?? $map[ SecurityWP_IP_Block::SOURCE_MANUAL ];
		return sprintf( '<span class="secwp-badge secwp-badge-%s">%s</span>', esc_attr( $m[0] ), esc_html( $m[1] ) );
	}

	/** "Permanent" for a 0/absent expiry, otherwise a human date. */
	private function expires_label( int $expires ): string {
		if ( $expires <= 0 ) {
			return __( 'Permanent', 'ini-protector' );
		}
		if ( time() >= $expires ) {
			return __( 'Expired', 'ini-protector' );
		}
		return date_i18n( 'Y-m-d H:i', $expires );
	}

	private function severity_badge( string $severity ): string {
		$map = array(
			'high'   => array( 'high', __( 'High', 'ini-protector' ) ),
			'medium' => array( 'medium', __( 'Medium', 'ini-protector' ) ),
		);
		$m = $map[ $severity ] ?? $map['medium'];
		return sprintf( '<span class="secwp-badge secwp-badge-%s">%s</span>', esc_attr( $m[0] ), esc_html( $m[1] ) );
	}

	private function unblock_button( string $ip ): string {
		ob_start();
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin:0;">
			<input type="hidden" name="action" value="secwp_ipblock_action" />
			<input type="hidden" name="do" value="unblock" />
			<input type="hidden" name="ip" value="<?php echo esc_attr( $ip ); ?>" />
			<?php wp_nonce_field( 'secwp_ipblock_action' ); ?>
			<button type="submit" class="button button-small"><?php esc_html_e( 'Unblock', 'ini-protector' ); ?></button>
		</form>
		<?php
		return (string) ob_get_clean();
	}

	private function notice(): void {
		if ( empty( $_GET['secwp_msg'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return;
		}
		$msg = sanitize_key( wp_unslash( $_GET['secwp_msg'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$map = array(
			'blocked'          => array( 'success', __( 'IP blocked.', 'ini-protector' ) ),
			'unblocked'        => array( 'success', __( 'IP unblocked.', 'ini-protector' ) ),
			'secwp_self_block' => array( 'error', __( 'You can’t block your own current IP address.', 'ini-protector' ) ),
			'secwp_bad_ip'     => array( 'error', __( 'That is not a valid IP address.', 'ini-protector' ) ),
			'secwp_block_full' => array( 'error', __( 'The blocklist is full.', 'ini-protector' ) ),
			'secwp_bad_duration' => array( 'error', __( 'Nothing was blocked. Choose how long the block should last.', 'ini-protector' ) ),
		);
		if ( isset( $map[ $msg ] ) ) {
			printf( '<div class="notice notice-%s is-dismissible"><p>%s</p></div>', esc_attr( $map[ $msg ][0] ), esc_html( $map[ $msg ][1] ) );
		}
	}


}

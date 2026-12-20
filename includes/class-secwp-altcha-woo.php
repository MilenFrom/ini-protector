<?php
/**
 * ALTCHA on WooCommerce forms: My Account login, registration and lost password, and the
 * checkout (classic form and the Checkout Block's Store API request).
 *
 * Each form is its own switch in the 'altcha' config, all off by default, and every check is
 * made on the server from the real login and checkout state. The browser only decides whether
 * to show the widget. Signed-in customers are never asked, and nothing here touches payment
 * callbacks, background jobs or other API requests.
 *
 * @package INI_Protector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityWP_Altcha_Woo {

	/** wc-ajax endpoint that hands the checkout widget a fresh challenge. */
	const CHALLENGE_ENDPOINT = 'secwp_altcha_challenge';

	/** Namespace of our data in a Store API checkout request: extensions[ini-protector][altcha]. */
	const STORE_NAMESPACE = 'ini-protector';

	/** @var SecurityWP_Altcha */
	private $altcha;

	public function __construct( SecurityWP_Altcha $altcha ) {
		$this->altcha = $altcha;
	}

	/** Whether one of the WooCommerce switches is ticked. */
	public static function protects( string $switch ): bool {
		return (bool) SecurityWP_Features::get( 'altcha', $switch, false );
	}

	/**
	 * True only while WooCommerce's own handler is processing its My Account lost-password form.
	 *
	 * The posted field alone proves nothing: anyone can add it to a wp-login.php request. What
	 * cannot be faked is where the code is running. WooCommerce handles its form inside the
	 * wp_loaded action; wp-login.php calls retrieve_password() after every action has finished.
	 */
	public static function is_lost_password_request(): bool {
		return class_exists( 'WooCommerce' )
			&& doing_action( 'wp_loaded' )
			&& isset( $_POST['wc_reset_password'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
	}

	public function register(): void {
		if ( self::protects( 'wc_login' ) ) {
			add_action( 'woocommerce_login_form', array( $this, 'render_account_widget' ) );
			add_filter( 'woocommerce_process_login_errors', array( $this, 'verify_account_form' ), 10, 1 );
		}
		if ( self::protects( 'wc_register' ) ) {
			add_action( 'woocommerce_register_form', array( $this, 'render_account_widget' ) );
			// Not woocommerce_registration_errors: that one also runs for accounts created at
			// checkout, which has its own check below.
			add_filter( 'woocommerce_process_registration_errors', array( $this, 'verify_account_form' ), 10, 1 );
		}
		if ( self::protects( 'wc_lost_password' ) ) {
			// Verified by SecurityWP_Altcha::verify_lostpassword(): WooCommerce fires core's hook.
			add_action( 'woocommerce_lostpassword_form', array( $this, 'render_account_widget' ) );
		}

		if ( self::protects( 'wc_checkout_account' ) || self::protects( 'wc_guest_orders' ) ) {
			add_action( 'wc_ajax_' . self::CHALLENGE_ENDPOINT, array( $this, 'send_challenge' ) );

			// Classic checkout.
			add_action( 'woocommerce_checkout_after_customer_details', array( $this, 'render_checkout_widget' ) );
			add_action( 'woocommerce_after_checkout_validation', array( $this, 'verify_checkout' ), 10, 2 );

			// Checkout Block: the order is placed through the Store API, not the form above.
			add_filter( 'rest_request_before_callbacks', array( $this, 'verify_store_api' ), 10, 3 );
			add_action( 'woocommerce_blocks_enqueue_checkout_block_scripts_after', array( $this, 'enqueue_block_checkout' ) );
			if ( did_action( 'woocommerce_blocks_loaded' ) ) {
				$this->register_store_api_data();
			} else {
				add_action( 'woocommerce_blocks_loaded', array( $this, 'register_store_api_data' ) );
			}
		}
	}

	// ── My Account ──────────────────────────────────────────────────────────────

	public function render_account_widget(): void {
		$this->altcha->enqueue();
		echo $this->altcha->widget_html(); // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in widget_html().
	}

	/** Login and registration on My Account: add an error when the proof is missing or invalid. */
	public function verify_account_form( $errors ) {
		if ( is_wp_error( $errors ) && ! $this->altcha->verify( $this->altcha->solution_from_post() ) ) {
			$errors->add( 'secwp_altcha', __( 'Please complete the verification challenge.', 'ini-protector' ) );
		}
		return $errors;
	}

	// ── checkout policy ─────────────────────────────────────────────────────────

	/**
	 * Does this checkout have to carry a valid proof?
	 *
	 * The single place that decides it, for the classic form, the Checkout Block and what the
	 * browser is told to show. Callers pass facts they established on the server.
	 *
	 * @param bool $logged_in        The shopper is signed in.
	 * @param bool $creating_account This order will create a customer account: the shopper ticked
	 *                               "Create an account?", or the store requires an account.
	 * @param bool $protect_account  Switch "account creation during checkout".
	 * @param bool $protect_guest    Switch "guest orders".
	 */
	public static function checkout_needs_proof( bool $logged_in, bool $creating_account, bool $protect_account, bool $protect_guest ): bool {
		// The two switches stay independent: an account-creating order follows the account
		// switch only, every other anonymous order follows the guest switch only. So with only
		// "guest orders" ticked, an order that creates an account is not challenged; tick both
		// to cover every anonymous order.
		if ( $logged_in ) {
			return false;
		}
		return $creating_account ? $protect_account : $protect_guest;
	}

	/** checkout_needs_proof() for the current visitor, given whether the order creates an account. */
	private function needs_proof( bool $creating_account ): bool {
		return self::checkout_needs_proof(
			is_user_logged_in(),
			$creating_account,
			self::protects( 'wc_checkout_account' ),
			self::protects( 'wc_guest_orders' )
		);
	}

	private function failure_message(): string {
		return __( 'Please complete the verification challenge, then place the order again.', 'ini-protector' );
	}

	private function challenge_url(): string {
		return class_exists( 'WC_AJAX' ) ? WC_AJAX::get_endpoint( self::CHALLENGE_ENDPOINT ) : '';
	}

	/** wc-ajax: a fresh, signed challenge. Stateless, so there is nothing to protect or cache. */
	public function send_challenge(): void {
		nocache_headers();
		wp_send_json( $this->altcha->challenge() );
	}

	// ── classic checkout ────────────────────────────────────────────────────────

	/**
	 * One widget, outside the parts of the form WooCommerce re-renders on every shipping or
	 * payment change, so a solved challenge and the typed fields survive those refreshes.
	 * The script shows it only while the current choice needs it.
	 */
	public function render_checkout_widget(): void {
		if ( is_user_logged_in() || ! function_exists( 'WC' ) ) {
			return;
		}
		$checkout  = WC()->checkout();
		$required  = (bool) $checkout->is_registration_required();
		$can_tick  = ! $required && (bool) $checkout->is_registration_enabled();
		$if_create = $this->needs_proof( true );
		$if_guest  = $this->needs_proof( false );
		// Nothing this visitor can choose leads to a check: render nothing.
		if ( $required ? ! $if_create : ( ! $if_guest && ! ( $can_tick && $if_create ) ) ) {
			return;
		}

		$this->altcha->enqueue();
		wp_enqueue_script( 'secwp-altcha-checkout', SECWP_PLUGIN_URL . 'assets/altcha-checkout.js', array( 'jquery' ), SECWP_VERSION, true );
		printf(
			'<div class="secwp-altcha-checkout" data-required="%d" data-if-create="%d" data-if-guest="%d">%s</div>',
			$required ? 1 : 0,
			$if_create ? 1 : 0,
			$if_guest ? 1 : 0,
			$this->altcha->widget_html( $this->challenge_url() ) // phpcs:ignore WordPress.Security.EscapeOutput -- escaped in widget_html().
		);
	}

	/**
	 * Runs after WooCommerce validated the posted checkout and before it creates the customer,
	 * the order or a payment.
	 *
	 * @param array    $data   Posted checkout data.
	 * @param WP_Error $errors Validation errors so far.
	 */
	public function verify_checkout( $data, $errors ): void {
		if ( ! is_wp_error( $errors ) || ! function_exists( 'WC' ) ) {
			return;
		}
		// "Update totals" (the no-JavaScript recalculation) places no order.
		if ( ! empty( $data['woocommerce_checkout_update_totals'] ) ) {
			return;
		}
		$creating = WC()->checkout()->is_registration_required() || ! empty( $data['createaccount'] );
		if ( ! $this->needs_proof( (bool) $creating ) ) {
			return;
		}
		// A proof is single-use. While other fields still fail the order cannot go through
		// anyway, so keep the shopper's proof for the attempt that can.
		if ( $errors->has_errors() ) {
			return;
		}
		// From here the proof is used up whatever happens next (a refused card, an email that
		// already has an account), so tell the script to ask for a new one if the order fails.
		if ( ! headers_sent() ) {
			header( 'X-INIPR-Altcha: renew' );
		}
		if ( ! $this->altcha->verify( $this->altcha->solution_from_post() ) ) {
			$errors->add( 'secwp_altcha', $this->failure_message() );
		}
	}

	// ── Checkout Block / Store API ──────────────────────────────────────────────

	/** Declare extensions[ini-protector][altcha] so the Store API accepts it on checkout. */
	public function register_store_api_data(): void {
		if ( ! function_exists( 'woocommerce_store_api_register_endpoint_data' ) ) {
			return;
		}
		woocommerce_store_api_register_endpoint_data(
			array(
				'endpoint'        => 'checkout',
				'namespace'       => self::STORE_NAMESPACE,
				'schema_callback' => static function () {
					return array(
						'altcha' => array(
							'description' => 'Solved ALTCHA challenge.',
							'type'        => array( 'string', 'null' ),
							'context'     => array(),
						),
					);
				},
				'schema_type'     => ARRAY_A,
			)
		);
	}

	/**
	 * Gate POST /wc/store/v1/checkout before its callback runs, so a refused request creates
	 * no draft order, customer or payment. Every other route and method passes straight through.
	 *
	 * @param mixed           $response Result so far (an error stops the request).
	 * @param array           $handler  Route handler.
	 * @param WP_REST_Request $request  Request.
	 */
	public function verify_store_api( $response, $handler, $request ) {
		if ( is_wp_error( $response ) || ! $request instanceof WP_REST_Request ) {
			return $response;
		}
		// Match as loosely as WordPress does ('@^route$@i'): any case, and a trailing newline.
		if ( 'POST' !== $request->get_method() || ! preg_match( '#^/wc/store(?:/v\d+)?/checkout$#i', $request->get_route() ) ) {
			return $response;
		}
		if ( is_user_logged_in() || ! function_exists( 'WC' ) ) {
			return $response;
		}
		// Same rule as the Store API's own should_create_customer_account().
		$checkout = WC()->checkout();
		$creating = $checkout->is_registration_enabled()
			&& ( $checkout->is_registration_required() || filter_var( $request['create_account'], FILTER_VALIDATE_BOOLEAN ) );
		if ( ! $this->needs_proof( (bool) $creating ) ) {
			return $response;
		}
		$extensions = $request['extensions'];
		$solution   = is_array( $extensions ) && isset( $extensions[ self::STORE_NAMESPACE ]['altcha'] ) && is_string( $extensions[ self::STORE_NAMESPACE ]['altcha'] )
			? $extensions[ self::STORE_NAMESPACE ]['altcha']
			: '';
		// No verdict reuse: a batch can carry several orders in one PHP request.
		if ( ! $this->altcha->verify( $solution, false ) ) {
			return new WP_Error( 'secwp_altcha', $this->failure_message(), array( 'status' => 400 ) );
		}
		return $response;
	}

	/** Load the widget and its Checkout Block glue on pages that render the block. */
	public function enqueue_block_checkout(): void {
		if ( is_user_logged_in() || ! function_exists( 'WC' ) ) {
			return;
		}
		$checkout  = WC()->checkout();
		$required  = (bool) $checkout->is_registration_required();
		$can_tick  = ! $required && (bool) $checkout->is_registration_enabled();
		$if_create = $checkout->is_registration_enabled() && $this->needs_proof( true );
		$if_guest  = $this->needs_proof( false );
		if ( $required ? ! $if_create : ( ! $if_guest && ! ( $can_tick && $if_create ) ) ) {
			return;
		}

		$this->altcha->enqueue();
		wp_enqueue_script( 'secwp-altcha-checkout-block', SECWP_PLUGIN_URL . 'assets/altcha-checkout-block.js', array( 'wp-data', 'wp-api-fetch' ), SECWP_VERSION, true );
		wp_localize_script(
			'secwp-altcha-checkout-block',
			'secwpAltchaCheckout',
			array(
				'namespace'    => self::STORE_NAMESPACE,
				'challengeUrl' => $this->challenge_url(),
				'required'     => $required,
				'ifCreate'     => (bool) $if_create,
				'ifGuest'      => (bool) $if_guest,
				'label'        => __( 'Verification', 'ini-protector' ),
			)
		);
	}
}

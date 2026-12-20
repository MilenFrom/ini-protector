<?php
/**
 * ALTCHA on WooCommerce forms. Run with wp eval-file on a disposable test installation only.
 * The WooCommerce cases run when WooCommerce is active; the rest run either way.
 * Saved INI Protector and WooCommerce options are restored at the end.
 */
function inipr_aw_assert( $condition, $message ) {
	if ( ! $condition ) { throw new RuntimeException( $message ); }
	echo "PASS: $message\n";
}
function inipr_aw_private( $object, $method, ...$args ) {
	$m = new ReflectionMethod( $object, $method );
	$m->setAccessible( true );
	return $m->invoke( $object, ...$args );
}
/** Forget this request's verdicts, as a new HTTP request would. */
function inipr_aw_new_request() {
	$p = new ReflectionProperty( 'SecurityWP_Altcha', 'verdicts' );
	$p->setAccessible( true );
	$p->setValue( null, array() );
	$_POST = array();
}
/** Solve a challenge the way the widget does. */
function inipr_aw_solve( array $c ) {
	for ( $n = 0; $n <= $c['maxnumber']; $n++ ) {
		if ( hash( 'sha256', $c['salt'] . $n ) === $c['challenge'] ) {
			return base64_encode( wp_json_encode( array( 'algorithm' => $c['algorithm'], 'challenge' => $c['challenge'], 'number' => $n, 'salt' => $c['salt'], 'signature' => $c['signature'] ) ) );
		}
	}
	throw new RuntimeException( 'challenge not solvable' );
}
function inipr_aw_proof( SecurityWP_Altcha $altcha ) {
	return inipr_aw_solve( $altcha->challenge() );
}
/** Run core's lost-password hook the way WooCommerce's form handler does: inside wp_loaded. */
function inipr_aw_lostpassword( SecurityWP_Altcha $altcha, $inside_wc_handler ) {
	global $wp_current_filter;
	$errors = new WP_Error();
	if ( $inside_wc_handler ) { $wp_current_filter[] = 'wp_loaded'; }
	try {
		$altcha->verify_lostpassword( $errors );
	} finally {
		if ( $inside_wc_handler ) { array_pop( $wp_current_filter ); }
	}
	return $errors->get_error_code();
}
function inipr_aw_switches( array $on ) {
	$values = array( '__submitted' => 1, 'complexity' => 1000 );
	foreach ( $on as $key ) { $values[ $key ] = 1; }
	SecurityWP_Features::set_config( 'altcha', $values );
}

$has_wc   = class_exists( 'WooCommerce' );
$snapshot = array();
foreach ( array( 'secwp_features', 'secwp_features_config', 'woocommerce_enable_guest_checkout', 'woocommerce_enable_signup_and_login_from_checkout' ) as $option ) {
	$snapshot[ $option ] = get_option( $option, null );
}

try {
	$altcha = new SecurityWP_Altcha();
	$woo    = new SecurityWP_Altcha_Woo( $altcha );
	$fields = SecurityWP_Features::catalog()['altcha']['fields'];
	$wc     = array( 'wc_login', 'wc_register', 'wc_lost_password', 'wc_checkout_account', 'wc_guest_orders' );

	// Settings: five independent switches, all off until ticked, existing values kept.
	foreach ( $wc as $key ) {
		inipr_aw_assert( isset( $fields[ $key ] ) && 'checkbox' === $fields[ $key ]['type'] && false === $fields[ $key ]['default'] && 'woocommerce' === $fields[ $key ]['requires'], "$key is an opt-in WooCommerce switch" );
	}
	update_option( 'secwp_features_config', array( 'altcha' => array( 'complexity' => 1234 ) ) );
	inipr_aw_assert( 1234 === (int) SecurityWP_Features::get( 'altcha', 'complexity' ), 'difficulty saved by an older version is kept' );
	foreach ( $wc as $key ) {
		inipr_aw_assert( false === SecurityWP_Altcha_Woo::protects( $key ), "$key is off after an upgrade" );
	}
	inipr_aw_assert( SecurityWP_Features::requirement_met( array() ) && $has_wc === SecurityWP_Features::requirement_met( array( 'requires' => 'woocommerce' ) ), 'WooCommerce requirement follows whether WooCommerce is active' );
	if ( $has_wc ) {
		foreach ( $wc as $key ) {
			inipr_aw_switches( array( $key ) );
			$on = array_filter( $wc, array( 'SecurityWP_Altcha_Woo', 'protects' ) );
			inipr_aw_assert( array( $key ) === array_values( $on ), "$key switches on alone" );
		}
	} else {
		update_option( 'secwp_features_config', array( 'altcha' => array( 'complexity' => 1000, 'wc_login' => true ) ) );
		SecurityWP_Features::set_config( 'altcha', array( '__submitted' => 1, 'complexity' => 1000 ) );
		inipr_aw_assert( true === SecurityWP_Altcha_Woo::protects( 'wc_login' ), 'a save while WooCommerce is inactive keeps the stored switch' );
	}

	// Policy: who must solve the challenge at checkout.
	$policy = array( 'SecurityWP_Altcha_Woo', 'checkout_needs_proof' );
	foreach ( array( true, false ) as $creating ) {
		foreach ( array( true, false ) as $account ) {
			foreach ( array( true, false ) as $guest ) {
				inipr_aw_assert( false === $policy( true, $creating, $account, $guest ), 'signed-in checkout is never challenged' );
			}
		}
	}
	inipr_aw_assert( false === $policy( false, true, false, false ) && false === $policy( false, false, false, false ), 'nothing is challenged with both checkout switches off' );
	inipr_aw_assert( true === $policy( false, true, true, false ), 'account creation is challenged when its switch is on' );
	inipr_aw_assert( false === $policy( false, false, true, false ), 'a guest order is not challenged by the account switch' );
	inipr_aw_assert( true === $policy( false, false, false, true ), 'a guest order is challenged when the guest switch is on' );

	// Proofs: single-use, but one verdict per request so overlapping hooks agree.
	inipr_aw_new_request();
	$proof = inipr_aw_proof( $altcha );
	inipr_aw_assert( false !== strpos( (string) base64_decode( $proof ), 'expires=' ), 'fetched challenge carries an expiry for the widget' );
	inipr_aw_assert( $altcha->verify( $proof ) && $altcha->verify( $proof ), 'a second hook in the same request reuses the verdict' );
	inipr_aw_new_request();
	inipr_aw_assert( ! $altcha->verify( $proof ), 'the same proof is refused in a later request' );
	inipr_aw_new_request();
	inipr_aw_assert( ! $altcha->verify( '' ) && ! $altcha->verify( 'not-base64!' ) && ! $altcha->verify( base64_encode( '{"algorithm":"SHA-256"}' ) ), 'missing and malformed proofs are refused' );
	$stale          = $altcha->challenge();
	$stale['salt']  = 'abc?ts=' . ( time() - SecurityWP_Altcha::MAX_AGE - 5 );
	$stale['challenge'] = hash( 'sha256', $stale['salt'] . '7' );
	$stale['maxnumber'] = 10;
	inipr_aw_assert( ! $altcha->verify( inipr_aw_solve( $stale ) ), 'a proof with a forged or expired timestamp is refused' );

	// My Account login and registration.
	inipr_aw_new_request();
	$errors = $woo->verify_account_form( new WP_Error() );
	inipr_aw_assert( 'secwp_altcha' === $errors->get_error_code(), 'account form without a proof is refused' );
	inipr_aw_new_request();
	$_POST[ SecurityWP_Altcha::FIELD ] = inipr_aw_proof( $altcha );
	$errors = $woo->verify_account_form( new WP_Error() );
	inipr_aw_assert( ! $errors->has_errors(), 'account form with a valid proof passes' );

	// Lost password: WooCommerce's form fires core's hook from inside its wp_loaded handler.
	wp_set_current_user( 0 );
	inipr_aw_switches( array() );
	inipr_aw_new_request();
	inipr_aw_assert( 'secwp_altcha' === inipr_aw_lostpassword( $altcha, false ), 'WordPress lost password still needs a proof' );
	inipr_aw_new_request();
	$_POST['wc_reset_password'] = 'true';
	inipr_aw_assert( 'secwp_altcha' === inipr_aw_lostpassword( $altcha, false ), 'adding the WooCommerce field to a wp-login.php request does not skip the proof' );
	if ( $has_wc ) {
		inipr_aw_new_request();
		$_POST['wc_reset_password'] = 'true';
		inipr_aw_assert( '' === inipr_aw_lostpassword( $altcha, true ), 'WooCommerce lost password is left alone while its switch is off' );
		inipr_aw_switches( array( 'wc_lost_password' ) );
		inipr_aw_new_request();
		$_POST['wc_reset_password'] = 'true';
		inipr_aw_assert( 'secwp_altcha' === inipr_aw_lostpassword( $altcha, true ), 'WooCommerce lost password needs a proof once its switch is on' );
		inipr_aw_new_request();
		$_POST['wc_reset_password']        = 'true';
		$_POST[ SecurityWP_Altcha::FIELD ] = inipr_aw_proof( $altcha );
		inipr_aw_assert( '' === inipr_aw_lostpassword( $altcha, true ), 'WooCommerce lost password with a valid proof passes' );
	} else {
		inipr_aw_new_request();
		$_POST['wc_reset_password'] = 'true';
		inipr_aw_assert( 'secwp_altcha' === inipr_aw_lostpassword( $altcha, true ), 'without WooCommerce the field never skips the proof' );
	}

	if ( ! $has_wc ) {
		echo "SKIP: WooCommerce is not active; checkout cases not run.\n";
	} else {
		update_option( 'woocommerce_enable_guest_checkout', 'yes' );
		update_option( 'woocommerce_enable_signup_and_login_from_checkout', 'yes' );
		$checkout = static function ( array $data, $with_error = false ) use ( $woo ) {
			$errors = new WP_Error();
			if ( $with_error ) { $errors->add( 'validation', 'Billing email is required.' ); }
			$woo->verify_checkout( $data, $errors );
			return in_array( 'secwp_altcha', $errors->get_error_codes(), true );
		};
		$store = static function ( array $body, $method = 'POST', $route = '/wc/store/v1/checkout' ) use ( $woo ) {
			$request = new WP_REST_Request( $method, $route );
			$request->set_body_params( $body );
			$result = $woo->verify_store_api( null, array(), $request );
			return is_wp_error( $result ) ? $result->get_error_code() : '';
		};
		$ext = static function ( $proof ) {
			return array( SecurityWP_Altcha_Woo::STORE_NAMESPACE => array( 'altcha' => $proof ) );
		};

		// Classic checkout, optional account creation, only the account switch on.
		inipr_aw_switches( array( 'wc_checkout_account' ) );
		inipr_aw_new_request();
		inipr_aw_assert( $checkout( array( 'createaccount' => 1 ) ), 'classic: account creation without a proof is refused' );
		inipr_aw_new_request();
		inipr_aw_assert( ! $checkout( array( 'createaccount' => 0 ) ), 'classic: guest order passes while guest protection is off' );
		inipr_aw_new_request();
		$proof = inipr_aw_proof( $altcha );
		$_POST[ SecurityWP_Altcha::FIELD ] = $proof;
		inipr_aw_assert( ! $checkout( array( 'createaccount' => 1 ), true ), 'classic: other validation errors are reported first' );
		inipr_aw_new_request();
		$_POST[ SecurityWP_Altcha::FIELD ] = $proof;
		inipr_aw_assert( ! $checkout( array( 'createaccount' => 1 ) ), 'classic: the proof survived the failed attempt and now passes' );
		inipr_aw_new_request();
		$_POST[ SecurityWP_Altcha::FIELD ] = $proof;
		inipr_aw_assert( $checkout( array( 'createaccount' => 1 ) ), 'classic: the used proof is refused on a second order' );
		inipr_aw_new_request();
		inipr_aw_assert( ! $checkout( array( 'createaccount' => 1, 'woocommerce_checkout_update_totals' => true ) ), 'classic: recalculating totals is not challenged' );
		wp_set_current_user( 1 );
		inipr_aw_new_request();
		inipr_aw_assert( ! $checkout( array( 'createaccount' => 1 ) ), 'classic: signed-in checkout is not challenged' );
		wp_set_current_user( 0 );

		// Mandatory account creation.
		update_option( 'woocommerce_enable_guest_checkout', 'no' );
		inipr_aw_new_request();
		inipr_aw_assert( $checkout( array() ), 'classic: required account creation is challenged without the checkbox' );
		inipr_aw_assert( 'secwp_altcha' === $store( array() ), 'block: required account creation is challenged without create_account' );
		update_option( 'woocommerce_enable_guest_checkout', 'yes' );

		// Guest protection.
		inipr_aw_switches( array( 'wc_guest_orders' ) );
		inipr_aw_new_request();
		inipr_aw_assert( $checkout( array( 'createaccount' => 0 ) ), 'classic: guest order is challenged when guest protection is on' );
		inipr_aw_assert( 'secwp_altcha' === $store( array() ), 'block: guest order is challenged when guest protection is on' );

		// Checkout Block / Store API.
		inipr_aw_switches( array( 'wc_checkout_account' ) );
		inipr_aw_new_request();
		inipr_aw_assert( 'secwp_altcha' === $store( array( 'create_account' => true ) ), 'block: account creation without a proof is refused' );
		inipr_aw_assert( 'secwp_altcha' === $store( array( 'create_account' => true, 'extensions' => $ext( array( 'x' ) ) ) ), 'block: a malformed proof is refused' );
		inipr_aw_assert( '' === $store( array( 'create_account' => false ) ), 'block: guest order passes while guest protection is off' );
		inipr_aw_new_request();
		$proof = inipr_aw_proof( $altcha );
		inipr_aw_assert( '' === $store( array( 'create_account' => true, 'extensions' => $ext( $proof ) ) ), 'block: a valid proof passes' );
		inipr_aw_new_request();
		inipr_aw_assert( 'secwp_altcha' === $store( array( 'create_account' => true, 'extensions' => $ext( $proof ) ) ), 'block: the used proof is refused on a second order' );
		$proof = inipr_aw_proof( $altcha );
		inipr_aw_new_request();
		inipr_aw_assert( '' === $store( array( 'create_account' => true, 'extensions' => $ext( $proof ) ) ), 'block: a second valid proof passes' );
		inipr_aw_assert( 'secwp_altcha' === $store( array( 'create_account' => true, 'extensions' => $ext( $proof ) ) ), 'block: a proof cannot pay for two orders in one request' );
		foreach ( array( '/WC/Store/V1/Checkout', '/wc/store/v1/CHECKOUT', "/wc/store/v1/checkout\n" ) as $variant ) {
			inipr_aw_assert( 'secwp_altcha' === $store( array( 'create_account' => true ), 'POST', $variant ), 'block: route spelling ' . wp_json_encode( $variant ) . ' is challenged' );
		}
		inipr_aw_new_request();
		foreach ( array( array( 'GET', '/wc/store/v1/checkout' ), array( 'PUT', '/wc/store/v1/checkout' ), array( 'POST', '/wc/store/v1/cart/add-item' ), array( 'POST', '/wc/store/v1/checkout/123' ), array( 'POST', '/wc/v3/orders' ) ) as $other ) {
			inipr_aw_assert( '' === $store( array( 'create_account' => true ), $other[0], $other[1] ), 'unrelated request is untouched: ' . $other[0] . ' ' . $other[1] );
		}
		$earlier = new WP_Error( 'rest_forbidden', 'x' );
		inipr_aw_assert( $earlier === $woo->verify_store_api( $earlier, array(), new WP_REST_Request( 'POST', '/wc/store/v1/checkout' ) ), 'block: an earlier error is passed through' );
		wp_set_current_user( 1 );
		inipr_aw_assert( '' === $store( array( 'create_account' => true ) ), 'block: signed-in checkout is not challenged' );
		wp_set_current_user( 0 );

		// The registered route really is gated before its callback (no draft order is made).
		$request = new WP_REST_Request( 'POST', '/wc/store/v1/checkout' );
		// The route validates its required parameters before any callback filter runs.
		$request->set_body_params(
			array(
				'create_account'  => true,
				'payment_method'  => 'cod',
				'billing_address' => array( 'first_name' => 'T', 'last_name' => 'T', 'address_1' => '1 Test St', 'city' => 'Sofia', 'postcode' => '1000', 'country' => 'BG', 'email' => 'inipr-regression@example.test', 'phone' => '0888' ),
			)
		);
		add_filter( 'rest_request_before_callbacks', array( $woo, 'verify_store_api' ), 10, 3 );
		$orders_before = (int) wc_orders_count( 'checkout-draft' );
		$response      = rest_do_request( $request );
		remove_filter( 'rest_request_before_callbacks', array( $woo, 'verify_store_api' ), 10 );
		$data = $response->get_data();
		inipr_aw_assert( 400 === $response->get_status() && 'secwp_altcha' === ( $data['code'] ?? '' ), 'block: the Store API route answers 400 secwp_altcha' );
		inipr_aw_assert( $orders_before === (int) wc_orders_count( 'checkout-draft' ), 'block: a refused request leaves no draft order' );
	}
} finally {
	foreach ( $snapshot as $option => $value ) {
		if ( null === $value ) {
			delete_option( $option );
		} else {
			update_option( $option, $value );
		}
	}
	wp_set_current_user( 0 );
	$_POST = array();
}
echo "ALTCHA WooCommerce regressions complete.\n";

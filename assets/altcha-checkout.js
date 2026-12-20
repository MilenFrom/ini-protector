/**
 * Classic WooCommerce checkout: show the ALTCHA widget only while the shopper's current choice
 * needs it, and ask for a new proof after a failed attempt.
 *
 * Display only. The server decides whether a proof is required and verifies it.
 */
( function ( $ ) {
	'use strict';

	var $box = $( '.secwp-altcha-checkout' ).first();
	if ( ! $box.length ) {
		return;
	}

	var required = 1 === Number( $box.data( 'required' ) );
	var ifCreate = 1 === Number( $box.data( 'if-create' ) );
	var ifGuest = 1 === Number( $box.data( 'if-guest' ) );

	function sync() {
		var creating = required || $( '#createaccount' ).is( ':checked' );
		$box.prop( 'hidden', ! ( creating ? ifCreate : ifGuest ) );
	}

	function reset() {
		var widget = $box.find( 'altcha-widget' ).get( 0 );
		if ( widget && 'function' === typeof widget.reset ) {
			widget.reset();
		}
	}

	$( document.body )
		.on( 'change', '#createaccount', sync )
		.on( 'updated_checkout', sync );

	// A proof is single-use. The server says when an attempt used it up (X-INIPR-Altcha: renew);
	// if that attempt then failed, the next one needs a new proof. A failure that never reached
	// the check (a missing field, say) keeps the solved one. Typed fields are untouched.
	$( document ).on( 'ajaxComplete', function ( event, xhr ) {
		if ( xhr && 'renew' === xhr.getResponseHeader( 'X-INIPR-Altcha' ) ) {
			reset();
		}
	} );

	sync();
} )( jQuery );

/**
 * WooCommerce Checkout Block: show the ALTCHA widget above "Place order" while the shopper's
 * current choice needs it, send the solved proof with the Store API checkout request
 * (extensions[ini-protector][altcha]) and ask for a new one after a failed attempt.
 *
 * Display and transport only. The server decides whether a proof is required and verifies it.
 */
( function () {
	'use strict';

	var cfg = window.secwpAltchaCheckout;
	if ( ! cfg || ! window.wp || ! wp.data || ! wp.apiFetch ) {
		return;
	}

	var STORE = 'wc/store/checkout';
	var on = function ( value ) {
		return true === value || 1 === value || '1' === value;
	};
	var required = on( cfg.required );
	var ifCreate = on( cfg.ifCreate );
	var ifGuest = on( cfg.ifGuest );

	// One widget for the life of the page. It sits next to, not inside, anything the block
	// re-renders, and is put back if the block rebuilds the form around it.
	var host = document.createElement( 'div' );
	host.className = 'secwp-altcha secwp-altcha-checkout';
	host.setAttribute( 'role', 'group' );
	host.setAttribute( 'aria-label', cfg.label );
	host.hidden = true;
	host.style.marginBottom = '16px';

	var widget = document.createElement( 'altcha-widget' );
	widget.setAttribute( 'challengeurl', cfg.challengeUrl );
	widget.setAttribute( 'refetchonexpire', '' );
	host.appendChild( widget );

	var sent = null;
	function setProof( payload ) {
		var value = payload || null;
		if ( value === sent ) {
			return;
		}
		sent = value;
		wp.data.dispatch( STORE ).setExtensionData( cfg.namespace, { altcha: value } );
	}

	widget.addEventListener( 'statechange', function ( event ) {
		var detail = event.detail || {};
		setProof( 'verified' === detail.state ? detail.payload : null );
	} );

	function needed() {
		var select = wp.data.select( STORE );
		if ( ! select ) {
			return false;
		}
		var creating = required || ( select.getShouldCreateAccount && select.getShouldCreateAccount() );
		return creating ? ifCreate : ifGuest;
	}

	function place() {
		var actions = document.querySelector( '.wc-block-checkout__actions' );
		if ( actions && actions.parentNode && host.nextElementSibling !== actions ) {
			actions.parentNode.insertBefore( host, actions );
		}
	}

	function reset() {
		setProof( null );
		if ( 'function' === typeof widget.reset ) {
			widget.reset();
		}
	}

	// A proof is single-use, and the server checks it before anything else. So once a
	// checkout request has been sent, a return to the form means the next attempt needs a
	// new proof. A failure caught in the browser sends no request and keeps the solved one.
	var spent = false;
	wp.apiFetch.use( function ( options, next ) {
		var result = next( options );
		var path = String( options.path || options.url || '' );
		if ( 'POST' === String( options.method || 'GET' ).toUpperCase() && /\/wc\/store(\/v\d+)?\/checkout(\?|$)/.test( path ) && sent ) {
			var mark = function () {
				spent = true;
			};
			result.then( mark, mark );
		}
		return result;
	} );

	function sync() {
		place();
		var show = needed();
		if ( host.hidden === show ) {
			host.hidden = ! show;
		}
		var select = wp.data.select( STORE );
		if ( spent && select && select.isIdle && select.isIdle() ) {
			spent = false;
			reset();
		}
	}

	wp.data.subscribe( sync );
	// The block mounts after this script runs, and can rebuild its form later.
	new MutationObserver( place ).observe( document.body, { childList: true, subtree: true } );
	sync();
} )();

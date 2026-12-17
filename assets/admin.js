/**
 * TowerHound admin screen: runs scan slices over AJAX while the page is open.
 * Without JavaScript the forms post to admin-post.php and the scan continues through WP-Cron.
 */
( function () {
	'use strict';

	var config = window.towerhoundAdmin;
	if ( ! config ) {
		return;
	}

	function request( op ) {
		var body = new window.FormData();
		body.append( 'action', 'towerhound_scan' );
		body.append( 'nonce', config.nonce );
		body.append( 'op', op );
		return window.fetch( config.ajaxUrl, { method: 'POST', body: body, credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					throw new Error( 'request failed' );
				}
				return json.data;
			} );
	}

	function boxes() {
		return Array.prototype.slice.call( document.querySelectorAll( '.th-scan-box' ) );
	}

	function show( data ) {
		boxes().forEach( function ( box ) {
			var text = box.querySelector( '.th-progress-text' );
			var bar = box.querySelector( '.th-progress' );
			if ( text && data.text ) {
				text.textContent = data.text;
			}
			if ( bar ) {
				bar.hidden = false;
				if ( typeof data.percent === 'number' ) {
					bar.value = data.percent;
				} else {
					bar.removeAttribute( 'value' );
				}
			}
		} );
	}

	function message( text ) {
		boxes().forEach( function ( box ) {
			var el = box.querySelector( '.th-progress-text' );
			if ( el ) {
				el.textContent = text;
			}
		} );
	}

	function loop( op ) {
		request( op ).then( function ( data ) {
			if ( data.status === 'running' ) {
				show( data );
				window.setTimeout( function () {
					loop( 'step' );
				}, 300 );
				return;
			}
			message( config.i18n.done );
			window.location.reload();
		} ).catch( function () {
			message( config.i18n.failed );
		} );
	}

	document.addEventListener( 'click', function ( event ) {
		var button = event.target.closest( '[data-th-scan], [data-th-confirm]' );
		if ( ! button ) {
			return;
		}
		if ( button.getAttribute( 'data-th-confirm' ) === 'clear' ) {
			if ( ! window.confirm( config.i18n.confirmClear ) ) {
				event.preventDefault();
			}
			return;
		}
		// Only the findings tab has a progress box; elsewhere the form posts normally.
		if ( ! boxes().length || ! window.fetch ) {
			return;
		}
		event.preventDefault();
		if ( button.getAttribute( 'data-th-scan' ) === 'cancel' ) {
			request( 'cancel' ).then( function () {
				window.location.reload();
			} );
			return;
		}
		button.disabled = true;
		message( config.i18n.starting );
		loop( 'start' );
	} );

	// Resume progress updates when the page is opened while a scan is running.
	boxes().forEach( function ( box ) {
		if ( box.getAttribute( 'data-th-running' ) === '1' && window.fetch ) {
			loop( 'step' );
		}
	} );
}() );

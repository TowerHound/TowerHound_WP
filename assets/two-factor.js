/**
 * TowerHound: helpers for the pages of two-factor login, mostly for the backup codes. The pages work without them.
 */
( function () {
	'use strict';

	// Browsers do not obey "autofocus" in the small window that WordPress opens over the admin area.
	var field = document.querySelector( '.th-own input[autofocus]' );
	if ( field ) {
		field.focus();
	}

	var list = document.getElementById( 'th-own-codes' );
	var tools = document.querySelector( '.th-own-tools' );
	if ( ! list || ! tools ) {
		return;
	}
	var text = Array.prototype.map.call( list.querySelectorAll( 'code' ), function ( code ) {
		return code.textContent;
	} ).join( '\n' ) + '\n';
	var copy = tools.querySelector( '[data-th2-copy]' );

	if ( navigator.clipboard ) { // Only on HTTPS.
		copy.addEventListener( 'click', function () {
			navigator.clipboard.writeText( text ).then( function () {
				copy.textContent = copy.getAttribute( 'data-th2-copy' );
				tools.querySelector( '[role="status"]' ).textContent = copy.textContent;
			} ).catch( function () {} );
		} );
	} else {
		copy.hidden = true;
	}

	tools.querySelector( '[data-th2-file]' ).addEventListener( 'click', function ( event ) {
		var link = document.createElement( 'a' );
		link.href = URL.createObjectURL( new Blob( [ text ], { type: 'text/plain' } ) );
		link.download = event.currentTarget.getAttribute( 'data-th2-file' );
		link.click();
		setTimeout( function () {
			URL.revokeObjectURL( link.href );
		}, 1000 );
	} );

	tools.querySelector( '[data-th2-print]' ).addEventListener( 'click', function () {
		window.print();
	} );

	tools.hidden = false;
}() );

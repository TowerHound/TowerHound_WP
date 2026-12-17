// Ordinary script that must not match any signature.
document.addEventListener( 'DOMContentLoaded', function () {
	var el = document.createElement( 'div' );
	el.textContent = String.fromCharCode( 72, 105 );
	document.body.appendChild( el );
} );

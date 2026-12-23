/**
 * TowerHound admin screens.
 *
 * Every screen is rendered by PHP and works without this file, except for the search dialog. The script saves page
 * loads, follows a running scan and adds small helpers. Text from the server is only ever inserted as text.
 */
( function () {
	'use strict';

	var config = window.towerhoundAdmin;
	var app = document.querySelector( '.th-app' );
	if ( ! config || ! app || ! window.fetch || ! window.DOMParser ) {
		return;
	}
	var i18n = config.i18n;
	var hasDialog = 'function' === typeof window.HTMLDialogElement;

	function find( selector, root ) {
		return ( root || app ).querySelector( selector );
	}

	function findAll( selector, root ) {
		return Array.prototype.slice.call( ( root || app ).querySelectorAll( selector ) );
	}

	function post( action, fields ) {
		var body = new window.FormData();
		body.append( 'action', action );
		body.append( 'nonce', config.nonce );
		Object.keys( fields ).forEach( function ( name ) {
			body.append( name, fields[ name ] );
		} );
		return window.fetch( config.ajaxUrl, { method: 'POST', body: body, credentials: 'same-origin' } )
			.then( function ( response ) {
				return response.json();
			} )
			.then( function ( json ) {
				if ( ! json || ! json.success ) {
					throw new Error( 'TowerHound request failed' );
				}
				return json.data;
			} );
	}

	/* ---- Loading parts of the page ---- */

	var loads = 0;

	/**
	 * Loads a TowerHound address and replaces the header and, unless told otherwise, the content.
	 *
	 * @param {string}  url      Address.
	 * @param {boolean} keepMain Whether to leave the content alone.
	 * @return {Promise} Resolves to false when a later load has taken over.
	 */
	function load( url, keepMain ) {
		var id = ++loads;
		var main = find( '.th-main' );
		if ( ! keepMain ) {
			main.classList.add( 'is-loading' );
		}
		return window.fetch( url, { credentials: 'same-origin' } )
			.then( function ( response ) {
				if ( ! response.ok ) {
					throw new Error( 'TowerHound page failed' );
				}
				return response.text();
			} )
			.then( function ( html ) {
				if ( id !== loads ) {
					return false;
				}
				var next = new window.DOMParser().parseFromString( html, 'text/html' ).querySelector( '.th-app' );
				if ( ! next ) {
					throw new Error( 'TowerHound page missing' ); // For example a login form.
				}
				find( '.th-header' ).replaceWith( find( '.th-header', next ) );
				if ( ! keepMain ) {
					find( '.th-main' ).replaceWith( find( '.th-main', next ) );
				}
				if ( next.hasAttribute( 'data-th-running' ) ) {
					app.setAttribute( 'data-th-running', '1' );
					follow();
				} else {
					app.removeAttribute( 'data-th-running' );
				}
				prepare();
				return true;
			} );
	}

	/**
	 * Goes to an address of the same screen without loading the whole page.
	 *
	 * @param {string}   url     Address.
	 * @param {boolean}  replace Whether to replace the history entry.
	 * @param {Function} after   Called when the content has been replaced.
	 */
	function go( url, replace, after ) {
		load( url ).then( function ( done ) {
			if ( ! done ) {
				return;
			}
			window.history[ replace ? 'replaceState' : 'pushState' ]( { towerhound: true }, '', url );
			if ( after ) {
				after();
			}
		} ).catch( function () {
			window.location.href = url;
		} );
	}

	function focus( element ) {
		if ( element ) {
			element.focus( { preventScroll: true } );
			var box = element.getBoundingClientRect();
			if ( box.top < 40 || box.top > window.innerHeight - 80 ) {
				element.scrollIntoView( { block: 'start' } );
			}
		}
	}

	app.addEventListener( 'click', function ( event ) {
		var link = event.target.closest( 'a[data-th-nav]' );
		if ( ! link || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey ) {
			return;
		}
		event.preventDefault();
		var isDetail = 'detail' === link.getAttribute( 'data-th-nav' );
		var inList = !! link.closest( '.th-table' );
		var isChip = link.classList.contains( 'th-chip' );
		var href = link.href;
		var rows = findAll( '.th-finding' ).length;
		go( href, false, function () {
			var detail = find( '.th-detail' );
			var list = find( '.th-split > .th-card-list' );
			var isStacked = detail && list && detail.getBoundingClientRect().top >= list.getBoundingClientRect().bottom;
			if ( isDetail ) {
				focus( inList && ! isStacked ? find( '.th-finding[aria-current]' ) : detail );
			} else if ( isChip ) {
				focus( find( '.th-chip[aria-current]' ) );
			} else {
				var same = findAll( 'a[data-th-nav]' ).filter( function ( other ) {
					return other.href === href;
				} )[ 0 ];
				focus( findAll( '.th-finding' )[ rows ] || same || null );
			}
		} );
	} );

	window.addEventListener( 'popstate', function () {
		load( window.location.href ).catch( function () {
			window.location.reload();
		} );
	} );

	/* ---- Filter forms ---- */

	function formUrl( form ) {
		var pairs = [];
		new window.FormData( form ).forEach( function ( value, name ) {
			if ( '' !== value ) {
				pairs.push( encodeURIComponent( name ) + '=' + encodeURIComponent( value ) );
			}
		} );
		return form.action.split( '?' )[ 0 ] + '?' + pairs.join( '&' );
	}

	var searchTimer = 0;

	function search( form ) {
		window.clearTimeout( searchTimer );
		go( formUrl( form ), true, function () {
			// The content was replaced while the field was in use: carry over what has been typed since.
			var old = find( 'input[type="search"]', form );
			var input = document.getElementById( old.id );
			if ( input && input !== old ) {
				var typed = old.value;
				var changed = input.value.trim() !== typed.trim();
				input.value = typed;
				input.focus( { preventScroll: true } );
				input.setSelectionRange( typed.length, typed.length );
				if ( changed ) {
					search( input.form );
				}
			}
		} );
	}

	app.addEventListener( 'input', function ( event ) {
		var form = event.target.closest( 'form[data-th-search]' );
		if ( form ) {
			window.clearTimeout( searchTimer );
			searchTimer = window.setTimeout( function () {
				search( form );
			}, 300 );
		}
	} );

	app.addEventListener( 'change', function ( event ) {
		var form = event.target.closest( 'form[data-th-autosubmit]' );
		if ( form ) {
			var id = event.target.id;
			go( formUrl( form ), false, function () {
				focus( document.getElementById( id ) );
			} );
		}
	} );

	/* ---- Confirmation ---- */

	var confirmed = null;

	app.addEventListener( 'click', function ( event ) {
		var button = event.target.closest( '[data-th-confirm]' );
		if ( ! button ) {
			return;
		}
		event.preventDefault();
		var title = button.getAttribute( 'data-th-confirm' );
		var text = button.getAttribute( 'data-th-confirm-text' );
		if ( ! hasDialog ) {
			if ( window.confirm( title + '\n\n' + text ) ) {
				button.form.submit();
			}
			return;
		}
		confirmed = button.form;
		find( '#th-confirm-title' ).textContent = title;
		find( '#th-confirm-text' ).textContent = text;
		find( '#th-confirm [data-th-ok]' ).textContent = button.getAttribute( 'data-th-confirm-ok' );
		find( '#th-confirm' ).showModal();
	} );

	app.addEventListener( 'click', function ( event ) {
		if ( event.target.closest( '[data-th-ok]' ) && confirmed ) {
			confirmed.submit();
		} else if ( event.target.closest( '[data-th-close]' ) ) {
			event.target.closest( 'dialog' ).close();
		}
	} );

	// Close on a click outside where the browser does not support closedby="any".
	if ( hasDialog && ! ( 'closedBy' in window.HTMLDialogElement.prototype ) ) {
		findAll( 'dialog' ).forEach( function ( dialog ) {
			var pressed = false;
			function isOutside( event ) {
				var box = dialog.getBoundingClientRect();
				return event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
			}
			dialog.addEventListener( 'pointerdown', function ( event ) {
				pressed = isOutside( event );
			} );
			dialog.addEventListener( 'pointerup', function ( event ) {
				if ( pressed && isOutside( event ) ) {
					dialog.close();
				}
			} );
		} );
	}

	/* ---- Copy ---- */

	function copy( text ) {
		if ( window.navigator.clipboard && window.isSecureContext ) {
			return window.navigator.clipboard.writeText( text );
		}
		// The clipboard API is not available on sites without HTTPS.
		var area = document.createElement( 'textarea' );
		area.value = text;
		area.style.position = 'fixed';
		area.style.opacity = '0';
		document.body.appendChild( area );
		area.select();
		var done = document.execCommand( 'copy' );
		area.remove();
		return done ? Promise.resolve() : Promise.reject( new Error( 'copy failed' ) );
	}

	app.addEventListener( 'click', function ( event ) {
		var button = event.target.closest( '[data-th-copy]' );
		if ( ! button ) {
			return;
		}
		copy( button.getAttribute( 'data-th-copy' ) ).then( function () {
			var label = find( 'span', button );
			var before = label.textContent;
			if ( before === i18n.copied ) {
				return;
			}
			button.focus();
			label.textContent = i18n.copied;
			label.setAttribute( 'role', 'status' );
			window.setTimeout( function () {
				label.textContent = before;
				label.removeAttribute( 'role' );
			}, 2000 );
		} ).catch( function () {} );
	} );

	/* ---- Settings forms ---- */

	var saved = '';
	var isSaving = false;

	function settingsForm() {
		return find( '.th-form' );
	}

	function values( form ) {
		var list = [];
		new window.FormData( form ).forEach( function ( value, name ) {
			list.push( name + '=' + String( value ).replace( /\r\n/g, '\n' ) );
		} );
		return list.join( '&' );
	}

	function isDirty() {
		var form = settingsForm();
		return !! form && ! isSaving && values( form ) !== saved;
	}

	function showDirty() {
		var status = find( '[data-th-dirty]' );
		if ( ! status ) {
			return;
		}
		if ( ! status.hasAttribute( 'data-th-clean' ) ) {
			status.setAttribute( 'data-th-clean', status.textContent );
		}
		var text = status.getAttribute( isDirty() ? 'data-th-dirty' : 'data-th-clean' );
		if ( status.textContent !== text ) {
			status.textContent = text;
		}
	}

	function myAddress() {
		var select = find( '[data-th-ips]' );
		return select ? JSON.parse( select.getAttribute( 'data-th-ips' ) )[ select.value ] || '' : '';
	}

	app.addEventListener( 'input', showDirty );
	app.addEventListener( 'change', function ( event ) {
		if ( event.target.hasAttribute( 'data-th-ips' ) ) {
			find( '[data-th-my-ip]' ).textContent = myAddress() || i18n.noAddress;
		}
		showDirty();
	} );

	app.addEventListener( 'click', function ( event ) {
		if ( ! event.target.closest( '[data-th-add-ip]' ) ) {
			return;
		}
		event.preventDefault();
		var area = find( '#th-allowlist_ips' );
		var ip = myAddress();
		var lines = area.value.split( /\s+/ ).filter( Boolean );
		if ( ip && lines.indexOf( ip ) < 0 ) {
			lines.push( ip );
			area.value = lines.join( '\n' );
		}
		area.focus();
		showDirty();
	} );

	app.addEventListener( 'submit', function ( event ) {
		if ( event.target.hasAttribute( 'data-th-search' ) ) {
			event.preventDefault();
			search( event.target );
		} else if ( event.target === settingsForm() ) {
			isSaving = true;
		}
	} );

	window.addEventListener( 'beforeunload', function ( event ) {
		if ( isDirty() ) {
			event.preventDefault();
			event.returnValue = '';
		}
	} );

	/* ---- Running scan ---- */

	var isFollowing = false;
	var isStepping = false;

	function setText( name, text ) {
		var element = find( '[data-th-scan="' + name + '"]' );
		if ( element && element.textContent !== text ) {
			element.textContent = text;
		}
	}

	function showScan( data ) {
		setText( 'label', i18n.scanning.replace( '%s', data.percent ) );
		if ( ! find( '[data-th-scan-view]' ) ) {
			return;
		}
		[ 'hint', 'found', 'found_text', 'earlier' ].forEach( function ( name ) {
			setText( name, data[ name ] );
		} );
		var bar = find( '[data-th-scan="bar"]' );
		bar.setAttribute( 'aria-valuenow', data.percent );
		bar.firstElementChild.style.width = data.percent + '%';
		findAll( '.th-steps li' ).forEach( function ( item, index ) {
			var step = data.steps[ index ];
			var text = find( '[data-th-step]', item );
			item.setAttribute( 'data-state', step.state );
			if ( 'current' === step.state ) {
				item.setAttribute( 'aria-current', 'step' );
			} else {
				item.removeAttribute( 'aria-current' );
			}
			text.textContent = step.text;
			text.title = step.mono ? step.text : '';
			text.classList.toggle( 'is-path', step.mono );
		} );
	}

	/**
	 * Asks for the progress until the scan ends. Sites that cannot send requests to themselves need someone to keep
	 * the scan going, so this page does it when the scan does not run in the background.
	 */
	function follow() {
		if ( isFollowing ) {
			return;
		}
		isFollowing = true;
		var started = Date.now();
		var errors = 0;

		function ended() {
			isFollowing = false;
			app.removeAttribute( 'data-th-running' );
			var isTyping = document.activeElement && find( '.th-main' ).contains( document.activeElement ) && document.activeElement.matches( 'input, textarea, select' );
			load( window.location.href, isDirty() || isTyping ).catch( function () {} );
		}

		function work() {
			if ( isStepping || ! isFollowing ) {
				return;
			}
			isStepping = true;
			post( 'towerhound_scan', { op: 'step' } ).catch( function () {} ).then( function () {
				isStepping = false;
			} );
		}

		function check() {
			post( 'towerhound_scan', { op: 'status' } ).then( function ( data ) {
				errors = 0;
				if ( 'running' !== data.status ) {
					ended();
					return;
				}
				showScan( data );
				if ( ! data.background && Date.now() - started > 4000 ) {
					work();
				}
				window.setTimeout( check, 1500 );
			} ).catch( function () {
				errors++;
				if ( errors < 20 ) {
					window.setTimeout( check, Math.min( 30000, 1500 * errors ) );
				} else {
					isFollowing = false;
				}
			} );
		}

		window.setTimeout( check, 600 );
	}

	/* ---- Search dialog ---- */

	var finder = find( '#th-finder' );
	var finderInput = find( '#th-finder-input' );
	var finderList = find( '#th-finder-results' );
	var finderStatus = find( '.th-finder-status' );
	var finderTimer = 0;
	var finderRun = 0;

	function options() {
		return findAll( '[role="option"]', finderList );
	}

	function select( option ) {
		options().forEach( function ( other ) {
			other.setAttribute( 'aria-selected', other === option ? 'true' : 'false' );
		} );
		if ( option ) {
			finderInput.setAttribute( 'aria-activedescendant', option.id );
			option.scrollIntoView( { block: 'nearest' } );
		} else {
			finderInput.removeAttribute( 'aria-activedescendant' );
		}
	}

	/**
	 * Adds text to an element and marks the words that were searched for.
	 *
	 * @param {Element}  element Element.
	 * @param {string}   text    Text.
	 * @param {string[]} words   Words.
	 */
	function mark( element, text, words ) {
		var lower = text.toLowerCase();
		var position = 0;
		while ( position < text.length ) {
			var at = -1;
			var length = 0;
			words.forEach( function ( word ) {
				var index = lower.indexOf( word, position );
				if ( index >= 0 && ( at < 0 || index < at || ( index === at && word.length > length ) ) ) {
					at = index;
					length = word.length;
				}
			} );
			if ( at < 0 || lower.length !== text.length ) {
				break;
			}
			element.appendChild( document.createTextNode( text.slice( position, at ) ) );
			var hit = document.createElement( 'mark' );
			hit.textContent = text.slice( at, at + length );
			element.appendChild( hit );
			position = at + length;
		}
		element.appendChild( document.createTextNode( text.slice( position ) ) );
	}

	function element( tag, name, text ) {
		var node = document.createElement( tag );
		if ( name ) {
			node.className = name;
		}
		if ( text ) {
			node.textContent = text;
		}
		return node;
	}

	function showResults( groups, query ) {
		var words = query.toLowerCase().split( /\s+/ ).filter( Boolean );
		var icons = find( '#th-finder-icons' ).content;
		var count = 0;
		finderList.textContent = '';
		groups.forEach( function ( group, index ) {
			var box = element( 'div' );
			var title = element( 'div', 'th-finder-group', group.title );
			title.id = 'th-finder-group-' + index;
			box.setAttribute( 'role', 'group' );
			box.setAttribute( 'aria-labelledby', title.id );
			box.appendChild( title );
			group.items.forEach( function ( item ) {
				var link = element( 'a', 'th-finder-item' );
				var text = element( 'span' );
				var name = element( 'b', item.mono ? 'is-mono' : '' );
				var icon = icons.querySelector( '.th-icon-' + item.icon );
				link.id = 'th-finder-item-' + count++;
				link.href = item.url;
				link.tabIndex = -1;
				link.setAttribute( 'role', 'option' );
				if ( icon ) {
					link.appendChild( icon.cloneNode( true ) );
				}
				mark( name, item.title, words );
				text.appendChild( name );
				text.appendChild( element( 'span', '', item.text ) );
				link.appendChild( text );
				link.appendChild( element( 'kbd', '', i18n.enter ) );
				link.lastChild.setAttribute( 'aria-hidden', 'true' );
				box.appendChild( link );
			} );
			finderList.appendChild( box );
		} );
		finderStatus.textContent = count ? '' : i18n.noResults;
		finderInput.setAttribute( 'aria-expanded', count ? 'true' : 'false' );
		select( options()[ 0 ] );
	}

	function runFinder() {
		var id = ++finderRun;
		var query = finderInput.value.trim();
		post( 'towerhound_find', { q: query } ).then( function ( groups ) {
			if ( id === finderRun ) {
				showResults( groups, query );
			}
		} ).catch( function () {
			if ( id === finderRun ) {
				showResults( [], query );
				finderStatus.textContent = i18n.searchError;
			}
		} );
	}

	function openFinder() {
		if ( ! finder.open ) {
			finder.showModal();
			finderInput.focus();
			finderInput.select();
			runFinder();
		}
	}

	function openResult( option ) {
		var here = window.location.href.split( '#' );
		var there = option.href.split( '#' );
		finder.close();
		window.location.href = option.href;
		if ( here[ 0 ] === there[ 0 ] && there[ 1 ] ) {
			focusTarget();
		}
	}

	if ( hasDialog ) {
		app.addEventListener( 'click', function ( event ) {
			var button = event.target.closest( '[data-th-find]' );
			if ( button && ! event.metaKey && ! event.ctrlKey && ! event.shiftKey ) {
				event.preventDefault();
				openFinder();
			}
		} );

		document.addEventListener( 'keydown', function ( event ) {
			var target = event.target;
			if ( '/' !== event.key || event.ctrlKey || event.metaKey || event.altKey || event.isComposing || event.defaultPrevented ) {
				return;
			}
			if ( target.isContentEditable || ( target.closest && target.closest( 'input, textarea, select, dialog, [role="textbox"]' ) ) || document.querySelector( 'dialog[open]' ) ) {
				return;
			}
			event.preventDefault();
			openFinder();
		} );

		finderInput.addEventListener( 'input', function () {
			window.clearTimeout( finderTimer );
			finderTimer = window.setTimeout( runFinder, 200 );
		} );

		finderInput.addEventListener( 'keydown', function ( event ) {
			var list = options();
			var index = list.findIndex( function ( option ) {
				return 'true' === option.getAttribute( 'aria-selected' );
			} );
			if ( event.isComposing || ! list.length ) {
				return;
			}
			if ( 'ArrowDown' === event.key || 'ArrowUp' === event.key ) {
				event.preventDefault();
				select( list[ ( index + ( 'ArrowDown' === event.key ? 1 : list.length - 1 ) ) % list.length ] );
			} else if ( 'Enter' === event.key && list[ index ] ) {
				event.preventDefault();
				openResult( list[ index ] );
			}
		} );

		finderList.addEventListener( 'pointermove', function ( event ) {
			var option = event.target.closest( '[role="option"]' );
			if ( option && 'true' !== option.getAttribute( 'aria-selected' ) ) {
				select( option );
			}
		} );

		finderList.addEventListener( 'click', function ( event ) {
			var option = event.target.closest( '[role="option"]' );
			if ( option && ! event.metaKey && ! event.ctrlKey && ! event.shiftKey ) {
				event.preventDefault();
				openResult( option );
			}
		} );
	}

	/* ---- Start ---- */

	/**
	 * Puts the cursor into the setting that the address points to.
	 */
	function focusTarget() {
		var id = window.location.hash.slice( 1 );
		var target = 0 === id.indexOf( 'th-' ) ? document.getElementById( id ) : null;
		if ( target && target.matches( 'input, textarea, select' ) ) {
			target.focus( { preventScroll: true } );
			target.scrollIntoView( { block: 'center' } );
		}
	}

	/**
	 * Prepares content that has just been put on the page.
	 */
	function prepare() {
		var tab = find( '.th-tabs [aria-current]' );
		if ( tab && tab.parentNode.scrollWidth > tab.parentNode.clientWidth ) {
			tab.parentNode.scrollLeft = tab.offsetLeft - 16;
		}
		findAll( '[data-th-copy]' ).forEach( function ( button ) {
			button.hidden = false;
		} );
		if ( settingsForm() ) {
			saved = values( settingsForm() );
			showDirty();
		}
	}

	prepare();
	focusTarget();
	if ( app.hasAttribute( 'data-th-running' ) ) {
		follow();
	}
}() );

/**
 * TowerHound admin screens.
 *
 * Every screen is rendered by PHP and works without this file, except for the search dialog. The script saves page
 * loads, sends the forms without leaving the page, follows a running scan and adds small helpers. Text from the server
 * is only ever inserted as text.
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

	/**
	 * Sends a request to admin-ajax.php.
	 *
	 * @param {FormData} body Fields.
	 * @return {Promise} Resolves to the answer, rejects with an Error whose message can be shown.
	 */
	function send( body ) {
		return window.fetch( config.ajaxUrl, { method: 'POST', body: body, credentials: 'same-origin' } ).then( function ( response ) {
			return response.text().then( function ( text ) {
				var json = null;
				try {
					json = JSON.parse( text );
				} catch ( error ) {} // For example an error page of the server.
				if ( json && json.success ) {
					return json.data;
				}
				if ( json && json.data && json.data.message ) {
					throw new Error( json.data.message );
				}
				throw new Error( '0' === text.trim() ? i18n.loggedOut : i18n.failed.replace( '%s', response.status ) );
			} );
		}, function () {
			throw new Error( i18n.offline );
		} );
	}

	function post( action, fields ) {
		var body = new window.FormData();
		body.append( 'action', action );
		body.append( 'nonce', config.nonce );
		Object.keys( fields ).forEach( function ( name ) {
			body.append( name, fields[ name ] );
		} );
		return send( body );
	}

	/* ---- Loading parts of the page ---- */

	var loads = 0;
	var going = null; // Repeats the step to another address that is still being loaded.

	/**
	 * Loads a TowerHound address and replaces the header, the counters in the WordPress menu and the content.
	 *
	 * @param {string}   url  Address.
	 * @param {Function} keep For an update of what is on the screen already: tells, once the new content has arrived,
	 *                        whether to leave the content alone.
	 * @return {Promise} Resolves to false when a later load has taken over.
	 */
	function load( url, keep ) {
		if ( keep && going ) {
			going(); // The user is on the way to something else. Load that again, so that it is up to date as well.
			return Promise.resolve( false );
		}
		var id = ++loads;
		if ( ! keep ) {
			find( '.th-main' ).classList.add( 'is-loading' );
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
				var page = new window.DOMParser().parseFromString( html, 'text/html' );
				var next = page.querySelector( '.th-app' );
				if ( ! next ) {
					throw new Error( 'TowerHound page missing' ); // For example a login form.
				}
				find( '.th-header' ).replaceWith( find( '.th-header', next ) );
				showTab();
				[ '.wp-menu-name', '.wp-submenu-head' ].forEach( function ( name ) {
					var now = document.querySelector( '#toplevel_page_towerhound ' + name );
					var then = page.querySelector( '#toplevel_page_towerhound ' + name );
					if ( now && then ) {
						now.replaceWith( then );
					}
				} );
				if ( next.hasAttribute( 'data-th-running' ) ) {
					app.setAttribute( 'data-th-running', '1' );
					follow();
				} else {
					app.removeAttribute( 'data-th-running' );
					isFollowing = false;
				}
				if ( ! keep ) {
					find( '.th-main' ).replaceWith( find( '.th-main', next ) );
					prepare();
				} else if ( ! keep() ) {
					update( find( '.th-main', next ) );
				}
				return true;
			} );
	}

	/**
	 * Replaces the content with a newer version of itself: open details stay open, and the cursor stays in its field.
	 *
	 * @param {Element} next New content.
	 */
	function update( next ) {
		var main = find( '.th-main' );
		var active = main.contains( document.activeElement ) ? document.activeElement : null;
		var open = findAll( 'details[open][id]', main );
		main.replaceWith( next );
		open.forEach( function ( details ) {
			var same = document.getElementById( details.id );
			if ( same ) {
				same.open = true;
			}
		} );
		prepare();
		var field = active && active.id && active.matches( 'input, textarea, select' ) ? document.getElementById( active.id ) : null;
		if ( ! field ) {
			return;
		}
		field.focus( { preventScroll: true } );
		if ( 'search' === field.type && field.value !== active.value ) {
			field.value = active.value; // Typed, but not searched for yet.
			search( field.form );
		}
	}

	/**
	 * Goes to an address of the same screen without loading the whole page.
	 *
	 * @param {string}   url     Address.
	 * @param {boolean}  replace Whether to replace the history entry.
	 * @param {Function} after   Called when the content has been replaced.
	 */
	function go( url, replace, after ) {
		going = function () {
			go( url, replace, after );
		};
		load( url ).then( function ( done ) {
			if ( ! done ) {
				return;
			}
			going = null;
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
		going = null;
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
		// Some buttons ask only when a switch that was off is saved as on.
		var toggle = document.getElementById( button.getAttribute( 'data-th-confirm-on' ) );
		if ( toggle && ( ! toggle.checked || toggle.defaultChecked ) ) {
			return;
		}
		event.preventDefault();
		ask( button, 'data-th-confirm', function () {
			submit( button.form );
		} );
	} );

	/**
	 * Asks a question and goes on if the answer is yes.
	 *
	 * @param {Element}  element Element with the texts.
	 * @param {string}   name    Attribute with the title; the others start with it.
	 * @param {Function} action  What to do then.
	 */
	function ask( element, name, action ) {
		var title = element.getAttribute( name );
		var text = element.getAttribute( name + '-text' );
		if ( ! hasDialog ) {
			if ( window.confirm( title + '\n\n' + text ) ) {
				action();
			}
			return;
		}
		confirmed = action;
		find( '#th-confirm-title' ).textContent = title;
		find( '#th-confirm-text' ).textContent = text;
		find( '#th-confirm [data-th-ok]' ).textContent = element.getAttribute( name + '-ok' );
		find( '#th-confirm' ).showModal();
	}

	app.addEventListener( 'click', function ( event ) {
		if ( event.target.closest( '[data-th-ok]' ) && confirmed ) {
			var action = confirmed;
			confirmed = null;
			event.target.closest( 'dialog' ).close();
			action();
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
		return !! form && values( form ) !== saved;
	}

	/**
	 * Whether the content must not be replaced: there are unsaved changes, the cursor is in a field of the settings or of
	 * the connection, a password is being asked for, or the page shows something once: a key, backup codes of two-factor login
	 * or what was done after an attack.
	 *
	 * @return {boolean}
	 */
	function isEditing() {
		var form = settingsForm();
		var active = document.activeElement;
		return isDirty() || !! find( '.th-fix-form, .th-own, .th-recovery' ) || ( active.matches( 'input, textarea, select' ) && ( ( !! form && form.contains( active ) ) || !! active.closest( '.th-connect-form' ) ) );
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
		} else if ( actionOf( event.target ) ) {
			event.preventDefault();
			submit( event.target );
		}
	} );

	/* ---- Countries ---- */

	/** Letters without accents, so that "Turkiye" finds "Türkiye". */
	function plain( text ) {
		return text.toLowerCase().normalize( 'NFD' ).replace( /[\u0300-\u036f]/g, '' ).replace( /ı/g, 'i' );
	}

	function showCountries() {
		var select = find( '[data-th-shows]' );
		if ( ! select ) {
			return;
		}
		var box = document.getElementById( select.getAttribute( 'data-th-shows' ) );
		var status = find( '[data-th-chosen]', box );
		var names = findAll( 'input:checked', find( '.th-country-list', box ) ).map( function ( input ) {
			return input.nextElementSibling.firstChild.textContent.trim();
		} ).sort( function ( a, b ) {
			return a.localeCompare( b );
		} );
		var text = names.length ? status.getAttribute( 'data-th-chosen' ).replace( '%1$s', names.length ).replace( '%2$s', names.join( ', ' ) ) : status.getAttribute( 'data-th-none' );
		box.hidden = '' === select.value;
		find( '[data-th-filter]', box ).hidden = false;
		findAll( '.th-continent', box ).forEach( function ( continent ) {
			var count = find( '[data-th-count]', continent );
			count.textContent = count.getAttribute( 'data-th-count' ).replace( '%1$s', findAll( 'input:checked', continent ).length ).replace( '%2$s', findAll( 'input', continent ).length );
			// While a search hides countries, a button would change some that nobody sees.
			find( '.th-continent-all', continent ).hidden = '' !== find( '[data-th-filter]', box ).value.trim();
		} );
		if ( status.textContent !== text ) {
			status.textContent = text;
		}
	}

	app.addEventListener( 'change', function ( event ) {
		if ( event.target.hasAttribute( 'data-th-shows' ) || 'countries[]' === event.target.name ) {
			showCountries();
		}
	} );

	app.addEventListener( 'input', function ( event ) {
		if ( ! event.target.hasAttribute( 'data-th-filter' ) ) {
			return;
		}
		var words = plain( event.target.value.trim() );
		var found = 0;
		findAll( '[data-th-words]' ).forEach( function ( label ) {
			label.hidden = plain( label.getAttribute( 'data-th-words' ) ).indexOf( words ) < 0;
			found += label.hidden ? 0 : 1;
		} );
		findAll( '.th-continent' ).forEach( function ( continent ) {
			continent.hidden = ! find( 'label:not([hidden])', continent );
		} );
		showCountries();
		var status = find( '[data-th-no-match]' );
		status.textContent = found ? '' : status.getAttribute( 'data-th-no-match' );
	} );

	app.addEventListener( 'keydown', function ( event ) {
		// The Enter key would save the settings.
		if ( 'Enter' === event.key && event.target.hasAttribute( 'data-th-filter' ) ) {
			event.preventDefault();
		}
	} );

	app.addEventListener( 'click', function ( event ) {
		var button = event.target.closest( '[data-th-select]' );
		if ( ! button ) {
			return;
		}
		// The country the administrator is in is disabled and stays as it is.
		findAll( 'input:not(:disabled)', button.closest( '.th-continent' ) ).forEach( function ( input ) {
			input.checked = '' !== button.getAttribute( 'data-th-select' );
		} );
		showCountries();
		showDirty();
	} );

	/* ---- After an attack ---- */

	// This form leaves the page, because the browser gets a new login. A second click must not send it again.
	app.addEventListener( 'submit', function ( event ) {
		if ( ! event.target.hasAttribute( 'data-th-once' ) ) {
			return;
		}
		var button = buttonOf( event.target );
		if ( button.classList.contains( 'is-busy' ) ) {
			event.preventDefault();
			return;
		}
		button.classList.add( 'is-busy' );
		button.setAttribute( 'aria-disabled', 'true' );
	} );

	window.addEventListener( 'pageshow', function ( event ) {
		var form = event.persisted && find( '[data-th-once]' ); // Back from the next page.
		if ( form ) {
			release( buttonOf( form ) );
		}
	} );

	app.addEventListener( 'click', function ( event ) {
		var button = event.target.closest( '[data-th-pick]' );
		if ( button ) {
			var kind = button.getAttribute( 'data-th-pick' );
			findAll( 'input[name="users[]"]' ).forEach( function ( box ) {
				box.checked = 'all' === kind || ( 'full' === kind && box.hasAttribute( 'data-th-full' ) );
			} );
		}
	} );

	window.addEventListener( 'beforeunload', function ( event ) {
		if ( isDirty() ) {
			event.preventDefault();
			event.returnValue = '';
		}
	} );

	/* ---- Actions ---- */

	// One at a time: two actions at once could overwrite each other's change of the settings.
	var queue = Promise.resolve();
	var messageTimer = 0;

	// Where the keyboard goes when the button that was used is no longer there.
	var focusAfter = {
		towerhound_save_settings: '.th-savebar button',
		towerhound_scan_start: '.th-scanning',
		towerhound_scan_cancel: '.th-run',
		towerhound_allow_ip: '#th-requests',
		towerhound_block_ip: '#th-requests, #th-traffic, #th-blocks',
		towerhound_unblock_ip: '#th-requests, #th-traffic, #th-blocks',
		towerhound_add_exception: '#th-requests',
		towerhound_remove_exception: '#th-exceptions',
		towerhound_clear_log: '#th-requests',
		towerhound_unlock: '#th-lockouts',
		towerhound_early_on: '#th-early',
		towerhound_early_off: '#th-early',
		towerhound_uploads_on: '#th-uploads',
		towerhound_uploads_off: '#th-uploads',
		towerhound_uploads_check: '#th-uploads',
		towerhound_change_key: '#th-have-key summary'
	};

	/**
	 * Name of the action that a form stands for. The field is called "action", which hides form.action.
	 *
	 * @param {Element} form Form.
	 * @return {string} Empty for other forms.
	 */
	function actionOf( form ) {
		var field = find( 'input[name="action"]', form );
		return field && 0 === field.value.indexOf( 'towerhound_' ) ? field.value : '';
	}

	/**
	 * Button that sends a form.
	 *
	 * @param {Element} form Form.
	 * @return {Element}
	 */
	function buttonOf( form ) {
		return find( '.th-savebar [type="submit"]', form ) || find( '[type="submit"]', form );
	}

	/**
	 * Sends an action and updates the page. What the user is doing elsewhere on the page is left alone.
	 *
	 * @param {Element} form Form.
	 */
	function submit( form ) {
		var button = buttonOf( form );
		if ( button.classList.contains( 'is-busy' ) ) {
			return;
		}
		var body = new window.FormData( form );
		var sent = form === settingsForm() ? values( form ) : null;
		var from = window.location.href;
		button.classList.add( 'is-busy' );
		button.setAttribute( 'aria-disabled', 'true' );
		showMessage( '' );
		showProblem( form, '' );

		queue = queue.catch( function () {} ).then( function () {
			return send( body );
		} ).then( function ( result ) {
			release( button );
			if ( null !== sent && form === settingsForm() ) {
				saved = sent;
				showDirty();
			}
			showMessage( result.message, result.tone );
			// The next finding belongs to the list that the action was started from.
			refresh( result.url && from === window.location.href ? result.url : window.location.href, form, null !== sent ? isDirty : form.classList.contains( 'th-fix-form' ) ? isDirty : isEditing );
		}, function ( error ) {
			release( button );
			showProblem( form, error.message );
		} );
	}

	function release( button ) {
		button.classList.remove( 'is-busy' );
		button.removeAttribute( 'aria-disabled' );
	}

	/**
	 * Shows the state after an action without moving the page.
	 *
	 * @param {string}   url  Address.
	 * @param {Element}  form Form of the action.
	 * @param {Function} keep Whether to leave the content alone, see load().
	 */
	function refresh( url, form, keep ) {
		load( url, keep ).then( function ( done ) {
			if ( ! done ) {
				return;
			}
			if ( url !== window.location.href ) {
				window.history.replaceState( { towerhound: true }, '', url );
			}
			if ( document.activeElement && document.activeElement !== document.body ) {
				return;
			}
			var action = actionOf( form );
			var same = findAll( '.th-detail form' ).filter( function ( other ) {
				return actionOf( other ) === action;
			} )[ 0 ];
			var target = focusAfter[ action ] ? find( focusAfter[ action ] ) : same && buttonOf( same );
			target = target || find( '.th-main h1' );
			if ( target ) {
				if ( ! target.matches( 'a, button' ) ) {
					target.tabIndex = -1;
				}
				target.focus( { preventScroll: true } );
			}
		} ).catch( function () {
			showMessage( i18n.outdated, 'error' );
		} );
	}

	function icon( name ) {
		return find( '#th-finder-icons' ).content.querySelector( '.th-icon-' + name ).cloneNode( true );
	}

	/**
	 * Shows a message on top of the content, so that nothing on the page moves.
	 *
	 * @param {string} text Text, empty to remove the message.
	 * @param {string} tone ok or error. Errors stay until they are closed or the next action is started.
	 */
	function showMessage( text, tone ) {
		var live = find( '[data-th-live]' );
		window.clearTimeout( messageTimer );
		live.textContent = '';
		if ( ! text ) {
			return;
		}
		var box = element( 'div', 'th-flash th-flash-' + tone );
		var close = element( 'button', 'th-flash-close' );
		close.type = 'button';
		close.setAttribute( 'aria-label', i18n.close );
		close.appendChild( icon( 'close' ) );
		close.addEventListener( 'click', function () {
			showMessage( '' );
		} );
		box.appendChild( icon( 'error' === tone ? 'medium' : 'ok' ) );
		box.appendChild( element( 'p', '', text ) );
		box.appendChild( close );
		live.appendChild( box );
		if ( 'error' !== tone ) {
			messageTimer = window.setTimeout( function () {
				showMessage( '' );
			}, 6000 );
		}
	}

	/**
	 * Shows next to the button why an action failed.
	 *
	 * @param {Element} form Form of the action.
	 * @param {string}  text Text, empty to remove the message.
	 */
	function showProblem( form, text ) {
		var bar = find( '.th-savebar', form );
		var row = form.closest( 'tr' );
		var place = row || form.closest( '.th-actions' ) || form;
		var old = bar ? bar.firstElementChild : place.nextElementSibling;
		if ( old && old.matches( '.th-problem, .th-problem-row' ) ) {
			old.remove();
		}
		if ( ! text ) {
			return;
		}
		if ( ! app.contains( form ) || form.closest( '.th-header' ) ) {
			showMessage( text, 'error' ); // Right below the header, or the row is no longer there.
			return;
		}
		var problem = element( 'p', 'th-problem' );
		problem.setAttribute( 'role', 'alert' );
		problem.appendChild( icon( 'medium' ) );
		problem.appendChild( element( 'span', '', text ) );
		if ( bar ) {
			bar.insertBefore( problem, bar.firstChild );
		} else if ( row ) {
			var line = element( 'tr', 'th-problem-row' );
			var cell = element( 'td' );
			cell.colSpan = row.cells.length;
			cell.appendChild( problem );
			line.appendChild( cell );
			row.parentNode.insertBefore( line, row.nextSibling );
		} else {
			place.parentNode.insertBefore( problem, place.nextSibling );
		}
	}

	/* ---- Live traffic ---- */

	var TRAFFIC_ROWS = 100; // Rows that stay on the page.
	var traffic = null; // The list on the page: {box, news, last, timer, isAsking, isInterrupted}. A new one is made when the content is replaced.
	var isPaused = false;

	/**
	 * Starts asking for new requests when the live traffic is on the page. The site records requests only for as long
	 * as this goes on.
	 */
	function followTraffic() {
		var box = find( '[data-th-traffic]' );
		if ( traffic ) {
			window.clearTimeout( traffic.timer );
			traffic = null;
		}
		if ( ! box ) {
			isPaused = false;
			return;
		}
		traffic = { box: box, news: [], last: box.getAttribute( 'data-th-traffic' ), timer: 0 };
		find( '[data-th-traffic-pause]', box ).hidden = false;
		find( '[data-th-traffic-reload]', box ).hidden = true;
		showTraffic();
		askTraffic( 3000 );
	}

	/**
	 * Asks for new requests after a while, unless the list is paused or nobody can see it.
	 *
	 * @param {number} delay Milliseconds.
	 */
	function askTraffic( delay ) {
		var current = traffic;
		window.clearTimeout( current.timer );
		current.timer = window.setTimeout( function () {
			if ( isPaused || document.hidden || current.isAsking ) {
				return;
			}
			current.isAsking = true;
			post( 'towerhound_traffic', { after: current.last } ).then( function ( data ) {
				current.isAsking = false;
				if ( current !== traffic ) {
					return;
				}
				var table = new window.DOMParser().parseFromString( '<table><tbody>' + data.rows + '</tbody></table>', 'text/html' );
				current.last = data.last;
				current.news = findAll( 'tr', table ).concat( current.news ).slice( 0, TRAFFIC_ROWS );
				current.isInterrupted = false;
				showTraffic();
				askTraffic( 3000 );
			} ).catch( function () {
				current.isAsking = false;
				if ( current === traffic ) {
					current.isInterrupted = true;
					showTraffic();
					askTraffic( 15000 );
				}
			} );
		}, delay );
	}

	/**
	 * Whether the rows must not move because someone is about to use one of them.
	 *
	 * @return {boolean}
	 */
	function isUsingTraffic() {
		var rows = find( 'tbody', traffic.box );
		return rows.matches( ':hover' ) || rows.contains( document.activeElement ) || !! find( 'dialog[open]' );
	}

	/**
	 * Shows the state of the recording and puts new rows on top of the list.
	 *
	 * @param {boolean} now Whether to add the rows even if the list is in use.
	 */
	function showTraffic( now ) {
		var box = traffic.box;
		var status = find( '[data-th-traffic-status]', box );
		var button = find( '[data-th-traffic-show]', box );
		var text = isPaused ? i18n.paused : ( traffic.isInterrupted ? i18n.interrupted : i18n.recording );
		if ( status.textContent !== text ) {
			status.textContent = text;
		}
		status.classList.toggle( 'is-off', isPaused || !! traffic.isInterrupted );
		find( '[data-th-traffic-pause]', box ).textContent = isPaused ? i18n.resume : i18n.pause;

		if ( traffic.news.length && ( now || ! isUsingTraffic() ) ) {
			var rows = find( 'tbody', box );
			traffic.news.reverse().forEach( function ( row ) {
				rows.insertBefore( document.importNode( row, true ), rows.firstChild );
			} );
			traffic.news = [];
			while ( rows.rows.length > TRAFFIC_ROWS ) {
				rows.lastElementChild.remove();
			}
			find( 'table', box ).hidden = false;
			find( '[data-th-traffic-empty]', box ).hidden = true;
		}
		button.hidden = ! traffic.news.length;
		button.textContent = i18n.showNew.replace( '%s', traffic.news.length );
	}

	app.addEventListener( 'click', function ( event ) {
		if ( ! traffic ) {
			return;
		}
		if ( event.target.closest( '[data-th-traffic-pause]' ) ) {
			isPaused = ! isPaused;
			showTraffic();
			askTraffic( 0 );
		} else if ( event.target.closest( '[data-th-traffic-show]' ) ) {
			find( '[data-th-traffic-pause]', traffic.box ).focus(); // The button that was used disappears.
			showTraffic( true );
		}
	} );

	document.addEventListener( 'visibilitychange', function () {
		if ( traffic && ! document.hidden ) {
			askTraffic( 0 );
		}
	} );

	/* ---- Registration that waits for the email to be confirmed ---- */

	var CONNECTION_EVERY = 30000;
	var connectionTimer = 0;
	var connectionAsked = 0; // Time of the last question.

	/**
	 * Asks whether the registration was confirmed, and shows what comes next.
	 */
	function askConnection() {
		connectionAsked = Date.now();
		post( 'towerhound_connection', {} ).then( function ( data ) {
			if ( 'pending' === data.state || ! find( '[data-th-pending]' ) ) {
				return false;
			}
			return load( window.location.href ).then( function ( done ) {
				if ( done && 'active' === data.state ) {
					showMessage( i18n.connected, 'ok' );
				}
			} );
		} ).catch( function () {} ).then( followConnection );
	}

	/**
	 * Asks again after a while, as long as the registration is on the page and somebody can see it.
	 */
	function followConnection() {
		window.clearTimeout( connectionTimer );
		if ( find( '[data-th-pending]' ) && ! document.hidden ) {
			connectionTimer = window.setTimeout( askConnection, CONNECTION_EVERY );
		}
	}

	// The link in the email opens in another tab. Whoever comes back from there should not have to wait.
	document.addEventListener( 'visibilitychange', function () {
		if ( ! document.hidden && find( '[data-th-pending]' ) ) {
			window.clearTimeout( connectionTimer );
			connectionTimer = window.setTimeout( askConnection, Math.max( 0, 7000 - ( Date.now() - connectionAsked ) ) );
		} else {
			window.clearTimeout( connectionTimer );
		}
	} );

	/* ---- Running scan ---- */

	var isFollowing = false;
	var isStepping = false;
	var follows = 0;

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
		var id = ++follows;
		var started = Date.now();
		var errors = 0;

		function ended() {
			isFollowing = false;
			app.removeAttribute( 'data-th-running' );
			load( window.location.href, isEditing ).catch( function () {} );
		}

		// A scan that was stopped on this page is no longer followed, even if another one has been started since.
		function isOver() {
			return ! isFollowing || id !== follows;
		}

		function work() {
			if ( isStepping || isOver() ) {
				return;
			}
			isStepping = true;
			post( 'towerhound_scan', { op: 'step' } ).catch( function () {} ).then( function () {
				isStepping = false;
			} );
		}

		function check() {
			if ( isOver() ) {
				return;
			}
			post( 'towerhound_scan', { op: 'status' } ).then( function ( data ) {
				if ( isOver() ) {
					return;
				}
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
				if ( isOver() ) {
					return;
				}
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
				link.id = 'th-finder-item-' + count++;
				link.href = item.url;
				link.tabIndex = -1;
				link.setAttribute( 'role', 'option' );
				link.appendChild( icon( item.icon ) );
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
	 * Scrolls the tabs and the views of a tab to the current one.
	 */
	function showTab() {
		findAll( '.th-tabs [aria-current], .th-subnav [aria-current]' ).forEach( function ( tab ) {
			var bar = tab.parentNode;
			if ( bar.scrollWidth > bar.clientWidth ) {
				bar.scrollLeft += tab.getBoundingClientRect().left - bar.getBoundingClientRect().left - 16;
			}
		} );
	}

	/**
	 * Prepares content that has just been put on the page.
	 */
	function prepare() {
		findAll( '[data-th-copy]' ).forEach( function ( button ) {
			button.hidden = false;
		} );
		findAll( '[data-th-select]' ).forEach( function ( buttons ) {
			buttons.hidden = false;
		} );
		showCountries();
		if ( settingsForm() ) {
			saved = values( settingsForm() );
			showDirty();
		}
		showTab();
		followTraffic();
		followConnection();
	}

	showTab();
	prepare();
	focusTarget();
	if ( app.hasAttribute( 'data-th-running' ) ) {
		follow();
	}
}() );

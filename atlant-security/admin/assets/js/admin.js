/**
 * Atlant Security Admin JavaScript
 * Handles: live visitor feed, visitor log table, IP blocking/unblocking,
 *          IP detail modal, traffic charts, filter bar, pagination.
 */
/* global aswp, Chart, jQuery */

// ── Shared utilities (file scope - accessible to all IIFEs) ──────────────────
var ajax, showToast, escHtml, escAttr, decodeEntities;

// HTML entity encoding - prevents stored XSS when rendering AJAX data
escHtml = function ( str ) {
    var div = document.createElement( 'div' );
    div.appendChild( document.createTextNode( str == null ? '' : String( str ) ) );
    return div.innerHTML;
};
escAttr = function ( str ) {
    return ( str == null ? '' : String( str ) )
        .replace( /&/g, '&amp;' )
        .replace( /"/g, '&quot;' )
        .replace( /'/g, '&#39;' )
        .replace( /</g, '&lt;' )
        .replace( />/g, '&gt;' );
};
// Decode HTML entities (&#8211; → –) then re-escape for safe insertion.
decodeEntities = function ( str ) {
    var ta = document.createElement( 'textarea' );
    ta.innerHTML = str || '';
    return escHtml( ta.value );
};
( function ( $ ) {
    'use strict';

    // AJAX wrapper - returns a Promise
    ajax = function ( action, data, method ) {
        data   = data   || {};
        method = method || 'GET';
        return new Promise( function ( resolve, reject ) {
            $.ajax( {
                url:      aswp.ajax_url,
                method:   method,
                dataType: 'json',
                data:     jQuery.extend( { action: action, nonce: aswp.nonce }, data ),
                success:  function ( res ) {
                    if ( res && res.success ) { resolve( res.data ); return; }
                    var d = res ? res.data : null;
                    if ( ! d || typeof d !== 'object' || Array.isArray( d ) ) d = { message: 'Request failed.' };
                    reject( d );
                },
                error:    function ( xhr, status, err ) {
                    var body = '';
                    try { body = xhr.responseText ? xhr.responseText.substring( 0, 500 ) : '(empty)'; } catch ( ex ) { body = '(unreadable)'; }
                    console.error( 'ASWP AJAX error [' + action + ']:', { status: status, error: err, httpCode: xhr.status, response: body } );
                    // Prefer the server's own message (wp_send_json_error sends
                    // JSON with a non-2xx status, which lands here) over
                    // jQuery's status text. A 403 on a tab left open for hours
                    // is almost always an expired nonce - say so.
                    var message = '';
                    var code    = '';
                    try {
                        var parsed = JSON.parse( xhr.responseText || '' );
                        if ( parsed && parsed.data ) {
                            if ( parsed.data.message ) message = String( parsed.data.message );
                            if ( parsed.data.code )    code    = String( parsed.data.code );
                        }
                    } catch ( ex2 ) {}
                    if ( ! message ) {
                        message = xhr.status === 403
                            ? 'Your session or security token has expired - reload the page and try again.'
                            : ( err || status || 'AJAX request failed' );
                    }
                    reject( { message: message, code: code, httpCode: xhr.status, response: body } );
                },
            } );
        } );
    };

    // Toast notification
    var toastTimer;
    showToast = function ( message, type ) {
        type = type || 'info';
        var $toast = $( '#aswp-toast' );
        if ( ! $toast.length ) {
            // Announced by screen readers as it appears.
            $toast = $( '<div id="aswp-toast" role="status" aria-live="polite"></div>' ).appendTo( 'body' );
        }
        clearTimeout( toastTimer );
        var colors = { success: '#27ae60', danger: '#c0392b', error: '#c0392b', info: '#2471a3' };
        $toast.css( {
            position: 'fixed', bottom: '24px', right: '24px',
            background: colors[ type ] || '#333', color: '#fff',
            padding: '12px 20px', borderRadius: '8px',
            fontFamily: '-apple-system, sans-serif', fontSize: '.88rem', fontWeight: '600',
            zIndex: 200000, boxShadow: '0 4px 16px rgba(0,0,0,.25)', maxWidth: '340px',
        } ).text( message ).stop( true ).fadeIn( 200 );
        toastTimer = setTimeout( function () { $toast.fadeOut( 300 ); }, 3500 );
    };
} )( jQuery );

// ── Main Dashboard / Visitor Log / IP Management / Settings ──────────────────
( function ( $ ) {
    'use strict';

    // ── State ─────────────────────────────────────────────────────────────────
    const state = {
        log:  { page: 1, pages: 1, total: 0, filters: {}, loading: false },
        live: { timer: null, lastData: [] },
        stats: { chart: null, browserChart: null, hourlyData: [] },
        blockModal: { ip: null },
    };

    // ── Utility: format helpers ───────────────────────────────────────────────
    //
    // TIMEZONE CONTRACT: every datetime string the server sends is the
    // WordPress SITE-LOCAL wall-clock (produced by current_time('mysql')),
    // NOT UTC. We must display it in the site timezone so the admin sees
    // the same times WordPress itself shows - regardless of where the
    // browser is.
    //
    // The trick: append 'Z' so the string parses as UTC, then read the
    // value back with the getUTC* accessors. Because we declared the
    // wall-clock to be UTC, the UTC getters return that exact wall-clock
    // with NO browser-timezone conversion. (The previous code used
    // toLocaleTimeString(), which DOES convert to the browser timezone -
    // that double shift was the "weird timezone artifact" users saw.)
    var ASWP_MONTHS = [ 'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                        'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec' ];
    function pad2( n ) { return ( n < 10 ? '0' : '' ) + n; }

    // Parse a site-local datetime string into a Date whose UTC fields
    // equal the original wall-clock. Returns null on bad input.
    function parseWpLocal( datetime ) {
        if ( ! datetime ) return null;
        const d = new Date( String( datetime ).replace( ' ', 'T' ) + 'Z' );
        return isNaN( d.getTime() ) ? null : d;
    }

    function fmtTime( datetime ) {
        const d = parseWpLocal( datetime );
        if ( ! d ) return '-';
        return pad2( d.getUTCHours() ) + ':' + pad2( d.getUTCMinutes() ) + ':' + pad2( d.getUTCSeconds() );
    }
    function fmtDateTime( datetime ) {
        const d = parseWpLocal( datetime );
        if ( ! d ) return '-';
        return ASWP_MONTHS[ d.getUTCMonth() ] + ' ' + d.getUTCDate()
             + ' ' + pad2( d.getUTCHours() ) + ':' + pad2( d.getUTCMinutes() );
    }
    function fmtNumber( n ) { return Number( n ).toLocaleString(); }
    // Shared with the page-specific closures further down this file.
    window.aswpFmt = { number: n => fmtNumber( n ), dateTime: d => fmtDateTime( d ), time: d => fmtTime( d ) };
    // Today's date (YYYY-MM-DD) in the SITE timezone - for export filenames.
    function wpLocalDateStamp() {
        const offsetMs = ( ( aswp && aswp.gmt_offset ) || 0 ) * 1000;
        return new Date( Date.now() + offsetMs ).toISOString().slice( 0, 10 );
    }
    function timeSince( datetime ) {
        const d = parseWpLocal( datetime );
        if ( ! d ) return '-';
        // Both operands must be in the SAME frame. `d` is site wall-clock
        // expressed as fake-UTC ms. Shift real "now" by the site GMT
        // offset so it is also site wall-clock, then diff.
        const offsetMs   = ( ( aswp && aswp.gmt_offset ) || 0 ) * 1000;
        const nowWpLocal = Date.now() + offsetMs;
        const secs = Math.floor( ( nowWpLocal - d.getTime() ) / 1000 );
        if ( secs < 5  ) return 'just now';
        if ( secs < 60 ) return secs + 's ago';
        if ( secs < 3600 ) return Math.floor( secs / 60 ) + 'm ago';
        return Math.floor( secs / 3600 ) + 'h ago';
    }
    function methodBadge( method ) {
        const m   = ( method || 'GET' ).toUpperCase();
        const cls = { GET: 'get', POST: 'post', PUT: 'put', DELETE: 'delete' }[ m ] || 'other';
        return `<span class="aswp-method aswp-method--${ cls }">${ m }</span>`;
    }
    function statusBadge( code ) {
        code = parseInt( code ) || 200;
        const cls = code < 300 ? '2xx' : code < 400 ? '3xx' : code < 500 ? '4xx' : '5xx';
        return `<span class="aswp-status aswp-status--${ cls }">${ code }</span>`;
    }
    function countryFlag( code ) {
        if ( ! code || code.length !== 2 ) return '';
        // Convert country code to flag emoji
        const flag = code.toUpperCase().split( '' ).map( c =>
            String.fromCodePoint( c.charCodeAt( 0 ) + 127397 ) ).join( '' );
        return `<span title="${ code }">${ flag }</span>`;
    }
    function truncateUrl( url, max = 50 ) {
        try {
            const u = new URL( url );
            const p = u.pathname + ( u.search ? u.search : '' );
            return p.length > max ? p.substring( 0, max ) + '…' : p;
        } catch {
            return ( url || '' ).substring( 0, max );
        }
    }

    function showFormResult( selector, message, type ) {
        var $el = $( selector );
        $el.removeClass( 'aswp-notice--success aswp-notice--error aswp-notice--info' )
           .addClass( 'aswp-notice aswp-notice--' + type )
           .text( message )
           .show();
    }

    // ── Block / Unblock IP actions ────────────────────────────────────────────
    function blockIP( ip, reason, duration ) {
        return ajax( 'aswp_block_ip', { ip, reason, duration }, 'POST' );
    }
    function unblockIP( ip ) {
        return ajax( 'aswp_unblock_ip', { ip }, 'POST' );
    }

    // ── Inline Block Button (used in both Live table and Log table) ───────────
    function makeBlockBtn( ip, isBlocked, isWhitelisted ) {
        if ( isWhitelisted ) {
            return `<span class="aswp-badge aswp-badge--green" title="Whitelisted">✓ Safe</span>`;
        }
        if ( ip === aswp.my_ip ) {
            return `<span class="aswp-badge aswp-badge--blue" title="Your IP">You</span>`;
        }
        if ( isBlocked ) {
            return `<button class="aswp-btn aswp-btn--sm aswp-unblock-inline-btn" data-ip="${ escAttr( ip ) }">✓ Unblock</button>`;
        }
        return `<button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-block-inline-btn" data-ip="${ escAttr( ip ) }">🚫 Block</button>`;
    }

    function makeDetailBtn( ip ) {
        return `<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-ip-detail-btn" data-ip="${ escAttr( ip ) }" title="View IP details" aria-label="Details for ${ escAttr( ip ) }">🔍</button>`;
    }

    function makeVTBtn( ip ) {
        return `<a href="https://www.virustotal.com/gui/ip-address/${ encodeURIComponent( ip ) }" target="_blank" rel="noopener" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-vt-btn" title="Lookup on VirusTotal" aria-label="Look up ${ escAttr( ip ) } on VirusTotal (opens in a new tab)">🛡️ VT</a>`;
    }

    // ── Modal focus: move into the dialog on open, back to the trigger on close ──
    // A stack, because the block dialog opens from inside the IP dialog.
    const modalReturnFocus = [];
    function modalOpened( $overlay ) {
        modalReturnFocus.push( document.activeElement );
        setTimeout( () => $overlay.find( '.aswp-modal__close' ).first().trigger( 'focus' ), 30 );
    }
    function modalClosed( $overlay ) {
        if ( ! $overlay.is( ':visible' ) ) return;
        $overlay.hide();
        const back = modalReturnFocus.pop();
        if ( back && document.body.contains( back ) ) back.focus();
    }
    // Escape closes the IP-detail and block dialogs.
    $( document ).on( 'keydown', function ( e ) {
        if ( e.key !== 'Escape' ) return;
        const $open = $( '#aswp-block-modal:visible, #aswp-ip-modal:visible' ).last();
        if ( $open.length ) modalClosed( $open );
    } );

    // ── Delegate block/unblock clicks (works for dynamically rendered rows) ───
    $( document ).on( 'click', '.aswp-block-inline-btn', function () {
        const ip  = $( this ).data( 'ip' );
        const btn = $( this );
        openBlockModal( ip, function ( reason, duration ) {
            btn.text( '…' ).prop( 'disabled', true );
            blockIP( ip, reason, duration ).then( () => {
                btn.replaceWith( `<button class="aswp-btn aswp-btn--sm aswp-unblock-inline-btn" data-ip="${ ip }">✓ Unblock</button>` );
                markRowBlocked( ip );
                showToast( `🚫 ${ ip } blocked.`, 'danger' );
            } ).catch( e => {
                // Give the button back: it used to stay disabled, showing "…".
                btn.text( '🚫 Block' ).prop( 'disabled', false );
                showToast( e.message || 'Error blocking IP', 'error' );
            } );
        } );
    } );

    $( document ).on( 'click', '.aswp-unblock-inline-btn', function () {
        const ip  = $( this ).data( 'ip' );
        const btn = $( this );
        if ( ! confirm( aswp.strings.confirm_unblock ) ) return;
        btn.text( '…' ).prop( 'disabled', true );
        unblockIP( ip ).then( () => {
            btn.replaceWith( `<button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-block-inline-btn" data-ip="${ ip }">🚫 Block</button>` );
            markRowUnblocked( ip );
            showToast( `✓ ${ ip } unblocked.`, 'success' );
        } ).catch( e => {
            btn.text( '✓ Unblock' ).prop( 'disabled', false );
            showToast( e.message || 'Error', 'error' );
        } );
    } );

    // Remove-from-whitelist buttons on pages that list whitelisted addresses
    // without the whitelist table (the IP Block List page). The handler lives
    // in initWhitelistPage(), which only runs on the whitelist page, so these
    // buttons did nothing at all.
    $( document ).on( 'click', '.aswp-remove-wl-btn', function () {
        if ( $( '#whitelist-table' ).length ) return; // that page has its own handler
        const $btn = $( this );
        const id   = $btn.data( 'id' );
        const ip   = $btn.attr( 'data-ip' );
        // data-me: your address, or a range that holds it.
        const msg  = ( $btn.attr( 'data-me' ) === '1' || ip === aswp.my_ip )
            ? 'This entry covers YOUR address. Removing it from the whitelist could lock you out of wp-admin. Remove it anyway?'
            : 'Remove ' + ip + ' from the whitelist?';
        if ( ! confirm( msg ) ) return;
        $btn.prop( 'disabled', true );
        ajax( 'aswp_remove_whitelist', { id }, 'POST' ).then( () => {
            $btn.closest( 'li, tr' ).fadeOut( 200, function () { $( this ).remove(); } );
            showToast( ip + ' removed from whitelist.', 'info' );
        } ).catch( e => {
            $btn.prop( 'disabled', false );
            showToast( ( e && e.message ) || 'Could not remove ' + ip + '.', 'error' );
        } );
    } );

    function markRowBlocked( ip ) {
        $( `[data-ip="${ ip }"]` ).closest( 'tr' ).addClass( 'aswp-row--blocked' );
    }
    function markRowUnblocked( ip ) {
        $( `[data-ip="${ ip }"]` ).closest( 'tr' ).removeClass( 'aswp-row--blocked' );
    }

    // ── Block Modal ───────────────────────────────────────────────────────────
    function openBlockModal( ip, onConfirm ) {
        state.blockModal.ip = ip;
        $( '#block-modal-ip' ).text( ip );
        $( '#block-reason-input' ).val( 'Manually blocked' );
        $( '#block-duration-select' ).val( '0' );
        $( '#aswp-block-modal' ).show();
        modalOpened( $( '#aswp-block-modal' ) );
        $( '#confirm-block-btn' ).off( 'click' ).on( 'click', function () {
            const reason   = $( '#block-reason-input' ).val() || 'Manually blocked';
            const duration = parseInt( $( '#block-duration-select' ).val() ) || 0;
            modalClosed( $( '#aswp-block-modal' ) );
            onConfirm( reason, duration );
        } );
    }
    $( document ).on( 'click', '.aswp-block-modal-close', () => modalClosed( $( '#aswp-block-modal' ) ) );
    $( document ).on( 'click', '#aswp-block-modal', function ( e ) {
        if ( $( e.target ).is( '#aswp-block-modal' ) ) modalClosed( $( this ) );
    } );

    // ── IP Detail Modal ───────────────────────────────────────────────────────
    $( document ).on( 'click', '.aswp-ip-detail-btn', function () {
        const ip = $( this ).data( 'ip' );
        openIPModal( ip );
    } );

    function openIPModal( ip ) {
        $( '#modal-ip-title' ).text( 'IP Details: ' + ip );
        $( '#aswp-modal-body' ).html( '<div class="aswp-loading-cell"><div class="aswp-spinner"></div> Loading…</div>' );
        if ( ! $( '#aswp-ip-modal' ).is( ':visible' ) ) {
            $( '#aswp-ip-modal' ).show();
            modalOpened( $( '#aswp-ip-modal' ) );
        }

        ajax( 'aswp_get_ip_info', { ip } ).then( data => {
            const blocked     = data.is_blocked;
            const whitelisted = data.is_whitelisted;
            const myIP        = ip === aswp.my_ip;

            let blockAction = '';
            if ( ! myIP && ! whitelisted ) {
                if ( blocked ) {
                    blockAction = `<button class="aswp-btn aswp-btn--sm aswp-unblock-modal-btn" data-ip="${ escAttr( ip ) }">✓ Unblock IP</button>`;
                } else {
                    blockAction = `<button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-block-modal-action-btn" data-ip="${ escAttr( ip ) }">🚫 Block IP</button>`;
                }
            }

            let recentRows = '';
            ( data.recent_pages || [] ).forEach( r => {
                recentRows += `<tr>
                    <td>${ fmtDateTime( r.created_at ) }</td>
                    <td>${ methodBadge( r.method ) }</td>
                    <td class="aswp-truncate" title="${ escAttr( r.url ) }">${ escHtml( truncateUrl( r.url ) ) }</td>
                    <td>
                        ${ statusBadge( r.status_code ) }
                        ${ r.block_reason ? `<div style="font-size:.65rem;color:${ +r.is_blocked ? '#e74c3c' : '#b45309' }">${ escHtml( r.block_reason ) }</div>` : '' }
                    </td>
                    <td>
                        ${ escHtml( r.ua_family ) || '-' }
                        ${ r.user_agent ? `<div style="font-size:.6rem;color:var(--c-text-3);max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${ escAttr( r.user_agent ) }">${ escHtml( r.user_agent ) }</div>` : '' }
                    </td>
                </tr>`;
            } );

            $( '#aswp-modal-body' ).html( `
                <div class="aswp-modal-ip-meta">
                    <div class="aswp-meta-item"><label>IP Address</label><span><code class="aswp-ip-code">${ escHtml( ip ) }</code></span></div>
                    <div class="aswp-meta-item"><label>Status</label><span>${
                        blocked ? '<span class="aswp-badge aswp-badge--red">🚫 Blocked</span>' :
                        whitelisted ? '<span class="aswp-badge aswp-badge--green">✓ Whitelisted</span>' :
                        myIP ? '<span class="aswp-badge aswp-badge--blue">Your IP</span>' :
                        '<span class="aswp-badge aswp-badge--gray">Normal</span>'
                    }</span></div>
                    <div class="aswp-meta-item"><label>Total Requests</label><span>${ fmtNumber( data.total_requests ) }</span></div>
                    <div class="aswp-meta-item"><label>First Seen</label><span>${ fmtDateTime( data.first_seen ) }</span></div>
                    <div class="aswp-meta-item"><label>Last Seen</label><span>${ fmtDateTime( data.last_seen ) }</span></div>
                    ${ data.block_detail ? `<div class="aswp-meta-item"><label>Block Reason</label><span>${ escHtml( data.block_detail.reason ) }</span></div>` : '' }
                </div>
                <div class="aswp-modal-actions">${ blockAction }
                    ${ ! whitelisted && ! myIP ? `<button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-whitelist-modal-btn" data-ip="${ escAttr( ip ) }">✓ Whitelist IP</button>` : '' }
                    <a href="https://www.virustotal.com/gui/ip-address/${ encodeURIComponent( ip ) }" target="_blank" rel="noopener" class="aswp-btn aswp-btn--sm aswp-btn--ghost">🛡️ VirusTotal Lookup</a>
                    <a href="${ aswp.admin_url }admin.php?page=aswp-security-visitor-log&ip=${ encodeURIComponent( ip ) }" class="aswp-btn aswp-btn--sm aswp-btn--ghost">📋 View All Logs</a>
                </div>
                <div class="aswp-modal-recent">
                    <h4>Recent Requests (last 20)</h4>
                    <table class="aswp-modal-recent-table">
                        <thead><tr><th>Time</th><th>Method</th><th>Page / URL</th><th>Status</th><th>Browser</th></tr></thead>
                        <tbody>${ recentRows || '<tr><td colspan="5" class="aswp-empty-cell">No requests found.</td></tr>' }</tbody>
                    </table>
                </div>
            ` );
        } ).catch( () => {
            $( '#aswp-modal-body' ).html( '<div class="aswp-notice aswp-notice--error">Failed to load IP details.</div>' );
        } );
    }

    $( document ).on( 'click', '#aswp-modal-close', () => modalClosed( $( '#aswp-ip-modal' ) ) );
    $( document ).on( 'click', '#aswp-ip-modal', function ( e ) {
        if ( $( e.target ).is( '#aswp-ip-modal' ) ) modalClosed( $( this ) );
    } );

    // Block / unblock from IP detail modal
    $( document ).on( 'click', '.aswp-block-modal-action-btn', function () {
        const ip = $( this ).data( 'ip' );
        openBlockModal( ip, function ( reason, duration ) {
            blockIP( ip, reason, duration ).then( () => {
                openIPModal( ip ); // reload modal
                showToast( `🚫 ${ ip } blocked.`, 'danger' );
            } ).catch( e => showToast( e.message, 'error' ) );
        } );
    } );
    $( document ).on( 'click', '.aswp-unblock-modal-btn', function () {
        const ip = $( this ).data( 'ip' );
        if ( ! confirm( aswp.strings.confirm_unblock ) ) return;
        unblockIP( ip ).then( () => {
            openIPModal( ip );
            showToast( `✓ ${ ip } unblocked.`, 'success' );
        } ).catch( e => showToast( e.message, 'error' ) );
    } );
    // Inline block button (from Top IPs widget)
    $( document ).on( 'click', '.aswp-inline-block-btn', function () {
        const ip = $( this ).data( 'ip' );
        openBlockModal( ip, function ( reason, duration ) {
            blockIP( ip, reason, duration ).then( () => {
                showToast( '🚫 ' + ip + ' blocked.', 'danger' );
                if ( typeof loadDashboard === 'function' ) loadDashboard();
            } ).catch( function ( e ) { showToast( e.message, 'error' ); } );
        } );
    } );
    // Whitelisting is the one action here that REMOVES protection, for good,
    // from an address that is usually on screen because it misbehaved. Every
    // entry point asks first and says what it means.
    window.aswpConfirmWhitelist = function ( ip ) {
        return confirm(
            'Whitelist ' + ip + '?\n\n' +
            'A whitelisted address bypasses the firewall, rate limits, login lockouts, bot detection and the block list - permanently, until you remove it on the IP Whitelist page.\n\n' +
            'To end a login lockout without that, use Unlock on the Login Security page instead.'
        );
    };
    $( document ).on( 'click', '.aswp-whitelist-modal-btn', function () {
        const ip = $( this ).data( 'ip' );
        if ( ! window.aswpConfirmWhitelist( ip ) ) return;
        ajax( 'aswp_whitelist_ip', { ip, label: 'Manually whitelisted' }, 'POST' ).then( () => {
            openIPModal( ip );
            showToast( `✓ ${ ip } whitelisted.`, 'success' );
        } ).catch( e => showToast( e.message, 'error' ) );
    } );

    // ── LIVE VISITORS (Dashboard) ─────────────────────────────────────────────
    function renderLiveVisitors( visitors ) {
        const tbody = $( '#live-visitors-tbody' );
        $( '#live-count-badge' ).text( visitors.length );

        if ( ! visitors.length ) {
            tbody.html( '<tr><td colspan="7" class="aswp-empty-cell">No visitors in the last 5 minutes.</td></tr>' );
            return;
        }

        const rows = visitors.map( v => {
            const blocked     = v.is_blocked_now;
            const whitelisted = v.is_whitelisted;
            const isBot       = +v.is_bot;

            return `<tr class="${ blocked ? 'aswp-row--blocked' : '' }" data-ip="${ escAttr( v.ip ) }">
                <td>
                    <code class="aswp-ip-code">${ escHtml( v.ip ) }</code>
                    ${ v.ip === aswp.my_ip ? '<span class="aswp-badge aswp-badge--blue" style="margin-left:4px">You</span>' : '' }
                </td>
                <td>${ countryFlag( v.country ) }</td>
                <td>
                    <span class="aswp-nowrap">${ escHtml( v.ua_family || '?' ) } / ${ escHtml( v.os_family || '?' ) }</span>
                </td>
                <td>
                    <span class="aswp-truncate" title="${ escAttr( v.url ) }">${ v.page_title ? decodeEntities( v.page_title ) : escHtml( truncateUrl( v.url ) ) }</span>
                    <div style="font-size:.72rem;color:#718096;">${ escHtml( v.request_count ) } req · ${ timeSince( v.last_seen ) }</div>
                </td>
                <td>${ fmtTime( v.last_seen ) }</td>
                <td>
                    ${ isBot ? '<span class="aswp-badge aswp-badge--orange">🤖 Bot</span>' :
                               '<span class="aswp-badge aswp-badge--blue">👤 Human</span>' }
                    ${ blocked ? '<span class="aswp-badge aswp-badge--red">Blocked</span>' : '' }
                </td>
                <td class="aswp-actions-cell">
                    ${ makeDetailBtn( v.ip ) }
                    ${ makeVTBtn( v.ip ) }
                    ${ makeBlockBtn( v.ip, blocked, whitelisted ) }
                </td>
            </tr>`;
        } );

        tbody.html( rows.join( '' ) );
    }

    function fetchLiveVisitors() {
        ajax( 'aswp_live_visitors' ).then( data => {
            renderLiveVisitors( data.visitors || [] );
            $( '#aswp-last-update-time' ).text( fmtTime( data.timestamp ) );
        } ).catch( function ( e ) { console.error( 'ASWP fetchLiveVisitors error:', e ); } );
    }

    // ── VISITOR LOG TABLE ─────────────────────────────────────────────────────
    function renderLogTable( rows ) {
        const tbody = $( '#visitor-log-tbody' );
        if ( ! rows || ! rows.length ) {
            tbody.html( '<tr><td colspan="9" class="aswp-empty-cell">No records found for the selected filters.</td></tr>' );
            return;
        }

        const html = rows.map( r => {
            const blockedNow  = r.is_blocked_now;
            const wasBlocked  = +r.is_blocked;
            const whitelisted = r.is_whitelisted;
            const isBot       = +r.is_bot;

            return `<tr class="${ wasBlocked ? 'aswp-row--blocked' : '' }" data-ip="${ escAttr( r.ip ) }">
                <td class="aswp-nowrap aswp-date-text">${ fmtDateTime( r.created_at ) }</td>
                <td>
                    <code class="aswp-ip-code">${ escHtml( r.ip ) }</code>
                    ${ r.ip === aswp.my_ip ? '<span class="aswp-badge aswp-badge--blue" style="margin-left:4px">You</span>' : '' }
                </td>
                <td>${ countryFlag( r.country ) }</td>
                <td>${ methodBadge( r.method ) }</td>
                <td>
                    <span class="aswp-truncate" title="${ escAttr( r.url ) }">${ r.page_title ? decodeEntities( r.page_title ) : escHtml( truncateUrl( r.url ) ) }</span>
                    ${ r.page_title ? `<div style="font-size:.7rem;color:var(--c-text-3)">${ escHtml( truncateUrl( r.url, 40 ) ) }</div>` : '' }
                </td>
                <td>
                    <span class="aswp-nowrap">${ escHtml( r.ua_family || '?' ) }${ r.os_family ? ' / ' + escHtml( r.os_family ) : '' }</span>
                    ${ isBot ? '<span class="aswp-badge aswp-badge--orange" style="margin-left:4px">Bot</span>' : '' }
                </td>
                <td>${ r.username ? `<a href="${ escAttr( aswp.admin_url ) }user-edit.php?user_id=${ encodeURIComponent( r.user_id ) }">${ escHtml( r.username ) }</a>` : '<span style="color:var(--c-text-3)">-</span>' }</td>
                <td>
                    ${ statusBadge( r.status_code ) }
                    ${ r.block_reason ? `<div style="font-size:.7rem;color:${ wasBlocked ? '#e74c3c' : '#b45309' };margin-top:2px" title="${ escAttr( r.block_reason ) }">${ escHtml( r.block_reason.length > 30 ? r.block_reason.substring(0, 30) + '…' : r.block_reason ) }</div>` : '' }
                </td>
                <td class="aswp-actions-cell">
                    ${ makeDetailBtn( r.ip ) }
                    ${ makeVTBtn( r.ip ) }
                    ${ makeBlockBtn( r.ip, blockedNow, whitelisted ) }
                </td>
            </tr>`;
        } );

        tbody.html( html.join( '' ) );
    }

    // Every filter the table and the CSV export share. Built in one place so
    // the export can never drift from what is on screen again.
    function logFilters() {
        const period = $( '#filter-hours' ).val() || '24';
        const f = {
            ip:                $( '#filter-ip' ).val()      || '',
            url:               $( '#filter-url' ).val()     || '',
            bot:               $( '#filter-bot' ).val(),
            blocked:           $( '#filter-blocked' ).val(),
            country:           $( '#filter-country' ).val() || '',
            method:            $( '#filter-method' ).val()  || '',
            status:            $( '#filter-status' ).val()  || '',
            exclude_logged_in: $( '#filter-exclude-logged-in' ).is( ':checked' ) ? 1 : 0,
        };
        if ( period === 'custom' ) {
            f.from = $( '#filter-from' ).val() || '';
            f.to   = $( '#filter-to' ).val()   || '';
        } else {
            f.hours = period;
        }
        return f;
    }

    // A filter changed while a request is in flight is queued, not dropped:
    // otherwise the table quietly kept showing the previous filter's rows.
    function finishLogFetch() {
        state.log.loading = false;
        if ( state.log.queued ) {
            const next = state.log.queued;
            state.log.queued = 0;
            fetchVisitorLog( next );
        }
    }

    function fetchVisitorLog( page ) {
        if ( state.log.loading ) { state.log.queued = page || state.log.page || 1; return; }
        state.log.loading = true;
        state.log.page    = page || state.log.page;

        $( '#visitor-log-tbody' ).html( '<tr><td colspan="9" class="aswp-loading-cell"><div class="aswp-spinner"></div> Loading…</td></tr>' );
        $( '#results-count' ).text( 'Loading…' );

        const params = jQuery.extend( {
            page:     state.log.page,
            per_page: $( '#filter-per-page' ).val() || 50,
            sort:     state.log.sort || 'time',
            dir:      state.log.dir  || 'desc',
        }, logFilters() );

        ajax( 'aswp_visitor_log', params ).then( data => {
            state.log.pages = data.pages;
            state.log.total = data.total;
            state.log.page  = data.page;

            renderLogTable( data.rows );

            $( '#results-count' ).text( fmtNumber( data.total ) + ' records' );
            $( '#log-refresh-time' ).text( fmtTime( data.timestamp ) );
            $( '#pagination-page' ).val( data.page ).attr( 'max', data.pages );
            $( '#pagination-pages' ).text( fmtNumber( data.pages ) );
            $( '#btn-prev-page, #btn-first-page' ).prop( 'disabled', data.page <= 1 );
            $( '#btn-next-page, #btn-last-page' ).prop( 'disabled', data.page >= data.pages );

            finishLogFetch();
        } ).catch( function ( e ) {
            console.error( 'ASWP visitor log error:', e );
            var msg = ( e && e.message ) ? e.message : 'Unknown error';
            var detail = '';
            if ( e && e.httpCode ) detail += ' [HTTP ' + e.httpCode + ']';
            if ( e && e.response ) detail += ' Server: ' + e.response.substring( 0, 200 );
            $( '#visitor-log-tbody' ).html(
                '<tr><td colspan="9" class="aswp-empty-cell" style="text-align:left;font-size:12px;">' +
                '<strong>Error loading log:</strong> ' + escHtml( msg ) +
                ( detail ? '<br><code style="font-size:11px;color:#888;word-break:break-all;">' + escHtml( detail ) + '</code>' : '' ) +
                '</td></tr>'
            );
            finishLogFetch();
        } );
    }

    // ── STATS & CHARTS (Dashboard) ────────────────────────────────────────────
    function fetchStats() {
        ajax( 'aswp_visitor_stats' ).then( data => {
            // Stat cards
            $( '#stat-live-now'   ).text( fmtNumber( data.live_now   ) );
            $( '#stat-total-24h'  ).text( fmtNumber( data.total_24h  ) );
            $( '#stat-unique-ips' ).text( fmtNumber( data.unique_ips  ) + ' unique IPs' );
            $( '#stat-bots-24h'   ).text( fmtNumber( data.bots_24h   ) );
            $( '#stat-bot-pct'    ).text( data.total_24h ? Math.round( data.bots_24h / data.total_24h * 100 ) + '% of traffic' : '-' );
            $( '#stat-blocked-24h').text( fmtNumber( data.blocked_24h ) );
            $( '#stat-total-blocked').text( fmtNumber( data.total_blocked ) + ' IPs on block list' );

            // Traffic chart
            renderTrafficChart( data.hourly || [] );

            // Top IPs
            renderTopIPs( data.top_ips || [] );

            // Top Pages
            renderTopPages( data.top_pages || [] );

            // Browser chart
            renderBrowserChart( data.browsers || [] );
        } ).catch( function ( e ) { console.error( 'ASWP fetchStats error:', e ); } );
    }

    function renderTrafficChart( hourly ) {
        const labels  = hourly.map( h => {
            // h.hour is a site-local wall-clock string. getUTCHours() on
            // the 'Z'-parsed value returns that wall-clock hour directly,
            // with no browser-timezone shift. (getHours() would convert.)
            const d = parseWpLocal( h.hour );
            return d ? d.getUTCHours() + ':00' : '';
        } );
        const total   = hourly.map( h => +h.total );
        const bots    = hourly.map( h => +h.bots );
        const blocked = hourly.map( h => +h.blocked );

        const ctx = document.getElementById( 'traffic-chart' );
        if ( ! ctx ) return;

        if ( state.stats.chart ) state.stats.chart.destroy();

        state.stats.chart = new Chart( ctx, {
            type: 'line',
            data: {
                labels,
                datasets: [
                    { label: 'Total',   data: total,   borderColor: '#2471a3', backgroundColor: 'rgba(36,113,163,.1)', fill: true, tension: .4, pointRadius: 2 },
                    { label: 'Bots',    data: bots,    borderColor: '#e67e22', backgroundColor: 'rgba(230,126,34,.08)', fill: true, tension: .4, pointRadius: 2 },
                    { label: 'Blocked', data: blocked, borderColor: '#c0392b', backgroundColor: 'rgba(192,57,43,.08)', fill: true, tension: .4, pointRadius: 2 },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: { position: 'top', labels: { font: { size: 11 }, boxWidth: 12 } },
                    tooltip: { mode: 'index' },
                },
                scales: {
                    x: { grid: { color: '#f0f2f5' }, ticks: { font: { size: 10 } } },
                    y: { beginAtZero: true, grid: { color: '#f0f2f5' }, ticks: { font: { size: 10 } } },
                },
            },
        } );

        // Chart metric selector
        $( '#chart-metric' ).off( 'change' ).on( 'change', function () {
            const v = $( this ).val();
            state.stats.chart.data.datasets.forEach( ds => {
                ds.hidden = v !== 'total' && ds.label.toLowerCase() !== v;
            } );
            state.stats.chart.update();
        } );
    }

    function renderTopIPs( ips ) {
        const $el = $( '#top-ips-list' );
        if ( ! ips.length ) { $el.html( '<p class="aswp-empty-panel">No data yet.</p>' ); return; }

        const max  = ips[0].hits;
        const myIP = aswp.my_ip || '';
        const html = ips.map( ip => {
            var pct        = Math.round( ip.hits / max * 100 );
            var blockedNow = ip.is_blocked_now;
            var barColor   = blockedNow ? 'var(--c-danger,#c0392b)' : 'var(--c-primary,#1847F0)';
            var badges     = '';
            if ( +ip.is_bot )  badges += '<span class="aswp-badge aswp-badge--orange">Bot</span> ';
            if ( blockedNow )  badges += '<span class="aswp-badge aswp-badge--red">Blocked</span> ';

            var actions = '<a href="https://www.virustotal.com/gui/ip-address/' + encodeURIComponent( ip.ip ) + '" target="_blank" rel="noopener" class="aswp-sidebar-action" title="VirusTotal">🛡️</a>';
            if ( ip.ip !== myIP && ! blockedNow ) {
                actions += '<button class="aswp-sidebar-action aswp-inline-block-btn" data-ip="' + escAttr( ip.ip ) + '" title="Block">🚫</button>';
            }
            actions += '<button class="aswp-sidebar-action aswp-ip-detail-btn" data-ip="' + escAttr( ip.ip ) + '" title="Details">🔍</button>';

            return '<div class="aswp-ip-list__item">' +
                '<div style="flex:1;min-width:0;overflow:hidden">' +
                    '<div style="display:flex;align-items:center;gap:4px;margin-bottom:2px">' +
                        '<code class="aswp-ip-list__ip">' + escHtml( ip.ip ) + '</code> ' +
                        countryFlag( ip.country ) + ' ' + badges +
                    '</div>' +
                    '<div style="display:flex;align-items:center;gap:6px">' +
                        '<div style="flex:1;height:3px;background:var(--c-border,#e2e6ea);border-radius:2px;overflow:hidden">' +
                            '<div style="width:' + pct + '%;height:100%;background:' + barColor + ';border-radius:2px"></div>' +
                        '</div>' +
                        '<span class="aswp-ip-list__count">' + fmtNumber( ip.hits ) + '</span>' +
                    '</div>' +
                '</div>' +
                '<div style="display:flex;gap:1px;margin-left:4px;flex-shrink:0">' + actions + '</div>' +
            '</div>';
        } ).join( '' );

        $el.html( html );
    }

    function renderTopPages( pages ) {
        const $el = $( '#top-pages-list' );
        if ( ! pages.length ) { $el.html( '<p class="aswp-empty-panel">No data yet.</p>' ); return; }

        const html = pages.map( p => `
            <div class="aswp-page-list__item">
                <span class="aswp-page-list__path" title="${ escAttr( p.url ) }">${ p.page_title ? decodeEntities( p.page_title ) : escHtml( truncateUrl( p.url ) ) }</span>
                <span class="aswp-badge aswp-badge--blue">${ fmtNumber( p.hits ) }</span>
            </div>` ).join( '' );

        $el.html( html );
    }

    function renderBrowserChart( browsers ) {
        const ctx = document.getElementById( 'browser-chart' );
        if ( ! ctx ) return;

        const colors = [
            '#2471a3','#27ae60','#e67e22','#8e44ad','#c0392b',
            '#16a085','#d35400','#2c3e50','#7f8c8d',
        ];

        if ( state.stats.browserChart ) state.stats.browserChart.destroy();

        state.stats.browserChart = new Chart( ctx, {
            type: 'doughnut',
            data: {
                labels:   browsers.map( b => b.ua_family ),
                datasets: [ { data: browsers.map( b => +b.cnt ), backgroundColor: colors, borderWidth: 2, borderColor: '#fff' } ],
            },
            options: {
                responsive: true,
                plugins: {
                    legend: { position: 'right', labels: { font: { size: 10 }, boxWidth: 10, padding: 8 } },
                },
            },
        } );
    }

    // ── LOG PAGE: Filter & Pagination ─────────────────────────────────────────
    function initLogPage() {
        if ( ! $( '#visitor-log-table' ).length ) return;

        // Pre-fill IP from URL query string (e.g. clicking "View All Logs" from modal)
        const urlParams = new URLSearchParams( window.location.search );
        if ( urlParams.get( 'ip' ) ) {
            $( '#filter-ip' ).val( urlParams.get( 'ip' ) );
        }

        state.log.sort = 'time';
        state.log.dir  = 'desc';
        fetchVisitorLog( 1 );

        $( '#btn-apply-filters, #btn-refresh-log' ).on( 'click', () => fetchVisitorLog( 1 ) );
        $( '#btn-clear-filters' ).on( 'click', () => {
            $( '#filter-ip, #filter-url' ).val( '' );
            $( '#filter-bot, #filter-blocked' ).val( -1 );
            $( '#filter-hours' ).val( 24 );
            $( '#filter-dates' ).hide();
            $( '#filter-country, #filter-method, #filter-status' ).val( '' );
            $( '#filter-exclude-logged-in' ).prop( 'checked', false );
            fetchVisitorLog( 1 );
        } );

        // "Custom dates…" reveals the two date pickers (applied with the
        // button or Enter); any preset period applies at once.
        $( '#filter-hours' ).on( 'change', function () {
            const custom = $( this ).val() === 'custom';
            $( '#filter-dates' ).toggle( custom );
            if ( custom ) $( '#filter-from' ).trigger( 'focus' );
            else fetchVisitorLog( 1 );
        } );

        // Dropdown filters apply at once; text filters on Enter.
        $( '#filter-bot, #filter-blocked, #filter-country, #filter-method, #filter-status, #filter-exclude-logged-in, #filter-per-page' )
            .on( 'change', () => fetchVisitorLog( 1 ) );
        $( '#filter-ip, #filter-url, #filter-from, #filter-to' ).on( 'keydown', function ( e ) {
            if ( e.key === 'Enter' ) fetchVisitorLog( 1 );
        } );

        // Sortable columns: first click sorts descending, the next ascending.
        $( '#visitor-log-table' ).on( 'click', '.aswp-sortable .aswp-sort-btn', function () {
            const $th = $( this ).closest( 'th' );
            const key = $th.data( 'sort' );
            state.log.dir  = ( state.log.sort === key && state.log.dir === 'desc' ) ? 'asc' : 'desc';
            state.log.sort = key;
            $( '#visitor-log-table .aswp-sortable' ).removeAttr( 'aria-sort' ).find( '.aswp-sort-arrow' ).text( '' );
            $th.attr( 'aria-sort', state.log.dir === 'asc' ? 'ascending' : 'descending' )
               .find( '.aswp-sort-arrow' ).text( state.log.dir === 'asc' ? '▲' : '▼' );
            fetchVisitorLog( 1 );
        } );

        // Pagination
        $( '#btn-first-page' ).on( 'click', () => fetchVisitorLog( 1 ) );
        $( '#btn-prev-page' ).on( 'click', () => {
            if ( state.log.page > 1 ) fetchVisitorLog( state.log.page - 1 );
        } );
        $( '#btn-next-page' ).on( 'click', () => {
            if ( state.log.page < state.log.pages ) fetchVisitorLog( state.log.page + 1 );
        } );
        $( '#btn-last-page' ).on( 'click', () => fetchVisitorLog( state.log.pages ) );
        $( '#pagination-page' ).on( 'change keydown', function ( e ) {
            if ( e.type === 'keydown' && e.key !== 'Enter' ) return;
            const n = Math.min( Math.max( 1, parseInt( $( this ).val(), 10 ) || 1 ), state.log.pages || 1 );
            if ( n !== state.log.page ) fetchVisitorLog( n );
        } );

        // Export CSV
        $( '#btn-export-log' ).on( 'click', exportLogCSV );
    }

    // The file is built server-side from the SAME filters the table uses
    // (aswp_export_visitor_log streams every matching row). The old version
    // asked the table endpoint for 5,000 rows, received its fixed page of
    // 50, and silently exported that.
    function exportLogCSV() {
        const filters = logFilters();
        // Count first, so the admin knows what they are about to download and
        // an empty filter does not produce an empty file.
        ajax( 'aswp_visitor_log', jQuery.extend( { page: 1 }, filters ) ).then( data => {
            if ( ! data.total ) { showToast( 'No rows match these filters.', 'info' ); return; }
            showToast( 'Downloading ' + fmtNumber( data.total ) + ' rows as CSV…', 'success' );
            window.location.href = aswp.ajax_url + '?' + $.param( jQuery.extend( { action: 'aswp_export_visitor_log', nonce: aswp.nonce }, filters ) );
        } ).catch( e => showToast( ( e && e.message ) || 'Export failed.', 'error' ) );
    }

    // ── DASHBOARD ────────────────────────────────────────────────────────────
    function initDashboard() {
        if ( ! $( '#live-visitors-tbody' ).length ) return;

        fetchLiveVisitors();
        fetchStats();

        // Auto-refresh live every 15 seconds
        state.live.timer = setInterval( fetchLiveVisitors, 15000 );

        $( '#btn-refresh-live' ).on( 'click', fetchLiveVisitors );
    }

    // ── IP MANAGEMENT PAGE ────────────────────────────────────────────────────
    function initIPManagement() {
        if ( ! $( '#blocked-ips-table' ).length ) return;

        // Live search in blocked list
        $( '#block-list-search' ).on( 'input', function () {
            const q = $( this ).val().toLowerCase();
            $( '#blocked-ips-table tbody tr' ).each( function () {
                const ip = $( this ).data( 'ip' ) || '';
                $( this ).toggle( ip.includes( q ) );
            } );
        } );

        // Unblock buttons (statically rendered rows)
        $( '.aswp-unblock-btn' ).on( 'click', function () {
            const ip  = $( this ).data( 'ip' );
            const row = $( this ).closest( 'tr' );
            if ( ! confirm( aswp.strings.confirm_unblock ) ) return;
            unblockIP( ip ).then( () => {
                row.fadeOut( 300, () => row.remove() );
                showToast( `✓ ${ ip } unblocked.`, 'success' );
            } ).catch( e => showToast( e.message, 'error' ) );
        } );

        $( '.aswp-whitelist-btn' ).on( 'click', function () {
            const ip  = $( this ).data( 'ip' );
            const row = $( this ).closest( 'tr' );
            if ( ! window.aswpConfirmWhitelist( ip ) ) return;
            ajax( 'aswp_whitelist_ip', { ip }, 'POST' ).then( () => {
                row.fadeOut( 300, () => row.remove() );
                showToast( `✓ ${ ip } whitelisted.`, 'success' );
            } ).catch( e => showToast( e.message, 'error' ) );
        } );

        // Quick block form
        // "+ Block IP" header shortcut: jump to the always-visible quick-block form.
        $( '#btn-open-block-form' ).on( 'click', function () {
            const $ip = $( '#quick-block-ip' );
            if ( ! $ip.length ) return;
            $( 'html, body' ).animate( { scrollTop: $ip.offset().top - 100 }, 250 );
            setTimeout( () => $ip.trigger( 'focus' ), 260 );
        } );

        $( '#quick-block-submit' ).on( 'click', function () {
            const ip       = $( '#quick-block-ip' ).val().trim();
            const reason   = $( '#quick-block-reason' ).val() || 'Manually blocked';
            const duration = parseInt( $( '#quick-block-duration' ).val() ) || 0;

            if ( ! ip ) { showFormResult( '#quick-block-result', 'Enter an IP address.', 'error' ); return; }

            blockIP( ip, reason, duration ).then( () => {
                showFormResult( '#quick-block-result', `✓ ${ ip } blocked.`, 'success' );
                $( '#quick-block-ip' ).val( '' );
                showToast( `🚫 ${ ip } blocked.`, 'danger' );
            } ).catch( e => showFormResult( '#quick-block-result', e.message || 'Error', 'error' ) );
        } );
    }

    // ── SETTINGS PAGE ─────────────────────────────────────────────────────────
    function initSettings() {
        // Bind by CLASS, not id. The Login Security page has TWO save buttons
        // (CAPTCHA + Brute Force) which previously BOTH used id="btn-save-settings".
        // A pure-id jQuery selector only matches the FIRST element, so the
        // second button (Brute Force - which saves "max attempts") had no
        // click handler at all: clicking it did nothing and nothing saved.
        // Delegated class binding makes every save button on every page work,
        // including multiple buttons on the same page.
        $( document ).on( 'click', '.aswp-save-settings-btn', function () {
            const $btn = $( this );
            const settings = {};
            $( '.aswp-setting-input' ).each( function () {
                const name = $( this ).attr( 'name' );
                if ( ! name ) return;
                if ( $( this ).attr( 'type' ) === 'checkbox' ) {
                    settings[ name ] = $( this ).is( ':checked' ) ? '1' : '0';
                } else {
                    settings[ name ] = $( this ).val();
                }
            } );

            $btn.prop( 'disabled', true );
            ajax( 'aswp_save_settings', { settings }, 'POST' ).then( data => {
                $btn.prop( 'disabled', false );
                // Show the saved notice nearest the button that was clicked;
                // fall back to any notice on the page.
                let $notice = $btn.closest( '.aswp-form-body, .aswp-panel' )
                                  .find( '.aswp-form-result, .aswp-notice--success, #settings-saved-notice' ).first();
                if ( ! $notice.length ) $notice = $( '#settings-saved-notice' ).first();
                $notice.text( `✓ Saved ${ data.count } setting(s).` ).show().delay( 3000 ).fadeOut();
                showToast( 'Settings saved!', 'success' );
                // Fields the server cleaned up (the uploads folder list)
                // show the stored form, so what is listed is what applies.
                if ( data && data.values && typeof data.values === 'object' ) {
                    Object.keys( data.values ).forEach( name => {
                        $( '.aswp-setting-input' ).filter( function () { return this.name === name; } ).val( data.values[ name ] );
                    } );
                }
                // A value the server refused (an empty or already-used trap
                // address): say so, the "Saved" toast alone would mislead.
                if ( data && Array.isArray( data.notes ) && data.notes.length ) {
                    showToast( data.notes.join( ' ' ), 'error' );
                }
                // Pages that render a server-side preview of the result
                // (the headers page) reload so the preview is current.
                if ( $btn.data( 'reload' ) ) setTimeout( () => location.reload(), 700 );
            } ).catch( e => {
                $btn.prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Error saving settings.', 'error' );
            } );
        } );

        // Dashboard "run the setup wizard" nudge - per-user dismiss.
        $( document ).on( 'click', '#aswp-dismiss-setup-nudge', function () {
            $( '#aswp-setup-nudge' ).slideUp( 150 );
            ajax( 'aswp_dismiss_setup_notice', {}, 'POST' ).catch( () => {} );
        } );

        // Cron Guard: one-time review of tasks that pre-dated the plugin.
        $( document ).on( 'click', '#aswp-dismiss-cron-baseline', function () {
            const $btn = $( this ).prop( 'disabled', true );
            ajax( 'aswp_dismiss_cron_baseline', {}, 'POST' ).then( () => {
                $( '#aswp-cron-baseline-panel' ).slideUp( 200 );
                showToast( 'Baseline reviewed.', 'success' );
            } ).catch( e => {
                $btn.prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Error.', 'error' );
            } );
        } );
    }

    // ── HARDENING: quick toggle ───────────────────────────────────────────────
    function initHardening() {
        $( '.aswp-toggle-setting' ).on( 'click', function () {
            const opt   = $( this ).data( 'option' );
            const val   = String( $( this ).data( 'value' ) );
            const btn   = $( this );
            const label = btn.text();
            // Settings that change public URLs or can break the site carry
            // their own warning text (HardeningCatalog); Disable always asks.
            const warn = $( this ).data( 'confirm' );
            if ( warn && ! confirm( warn ) ) return;
            btn.text( 'Saving…' ).prop( 'disabled', true );
            const settings = {};
            settings[ opt ] = val;
            ajax( 'aswp_save_settings', { settings }, 'POST' ).then( () => {
                // Vulnerability Audit rows are a saved snapshot of measured
                // results: re-run the audit, so the row shows what the site
                // does now. Until 1.1.46 the row only changed in the browser
                // and came back unchanged on the next page load (HSTS).
                const rerun = document.getElementById( 'aswp-run-vuln-audit' );
                if ( '1' === String( btn.attr( 'data-rerun-audit' ) ) && rerun ) {
                    showToast( 'Setting saved. Re-running the audit…', 'success' );
                    rerun.click();
                    return;
                }
                // Rows whose status is verified server-side (the uploads
                // checks) are only truthful after a reload.
                if ( btn.data( 'reload' ) || val === '0' ) {
                    showToast( val === '0' ? 'Setting disabled. Reloading…' : 'Setting enabled. Verifying…', 'success' );
                    setTimeout( () => location.reload(), 600 );
                    return;
                }
                btn.closest( 'tr' ).find( '.aswp-badge--red' ).replaceWith( '<span class="aswp-badge aswp-badge--green">✓ Secure</span>' );
                btn.closest( 'tr' ).removeClass( 'aswp-row--warning' );
                btn.replaceWith( '<span class="aswp-text-muted">-</span>' );
                showToast( 'Setting enabled.', 'success' );
            } ).catch( e => {
                btn.text( label ).prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Error.', 'error' );
            } );
        } );

        // Uploads folder self-tests: re-run, or create the index file, then
        // reload so the rows show the verified result.
        function uploadsGuardAction( selector, action, busy ) {
            $( selector ).on( 'click', function () {
                const $b = $( this );
                const idle = $b.text();
                $b.text( busy ).prop( 'disabled', true );
                ajax( action, {}, 'POST' ).then( () => {
                    showToast( 'Checked. Reloading…', 'success' );
                    setTimeout( () => location.reload(), 500 );
                } ).catch( e => {
                    $b.text( idle ).prop( 'disabled', false );
                    showToast( ( e && e.message ) || 'Check failed.', 'error' );
                } );
            } );
        }
        uploadsGuardAction( '#aswp-ug-recheck', 'aswp_uploads_guard_recheck', 'Checking…' );
        uploadsGuardAction( '#aswp-ug-index',   'aswp_uploads_guard_index',   'Creating…' );

        // Settings-page toggles that can break something ask before being
        // switched ON (the warning comes from HardeningCatalog).
        $( document ).on( 'change', '.aswp-setting-input[data-confirm]', function () {
            if ( ! this.checked ) return;
            if ( ! confirm( $( this ).data( 'confirm' ) ) ) {
                this.checked = false;
            }
        } );

        // ── Author URL repair actions ────────────────────────────────────────
        function authorSlugAction( action, btn, busyLabel, idleLabel ) {
            const $res = $( '#aswp-author-slug-result' );
            btn.text( busyLabel ).prop( 'disabled', true );
            $res.removeClass( 'aswp-notice aswp-notice--success aswp-notice--error' ).hide();

            ajax( action, {}, 'POST' ).then( data => {
                btn.text( idleLabel ).prop( 'disabled', false );
                $res.addClass( 'aswp-notice aswp-notice--success' )
                    .text( ( data && data.message ) || 'Done.' ).show();
                showToast( 'Author URLs updated.', 'success' );
                // Reload so the status panel and the per-user lists are rebuilt
                // from the database rather than left showing stale slugs.
                setTimeout( () => location.reload(), 2500 );
            } ).catch( e => {
                btn.text( idleLabel ).prop( 'disabled', false );
                $res.addClass( 'aswp-notice aswp-notice--error' )
                    .text( ( e && e.message ) || 'Action failed.' ).show();
            } );
        }

        $( '#aswp-regen-author-slugs' ).on( 'click', function () {
            if ( ! confirm(
                'Rebuild every author URL from the current display names?\n\n'
                + 'This changes public URLs, including any author slug you set by hand. '
                + 'The previous URLs keep working: each one is redirected to the new address, '
                + 'so links already published will not break.\n\n'
                + 'You can undo this with "Restore original author URLs".'
            ) ) return;
            authorSlugAction( 'aswp_author_slugs_regenerate', $( this ),
                'Rebuilding…', 'Rebuild author URLs from display names' );
        } );

        $( '#aswp-restore-author-slugs' ).on( 'click', function () {
            if ( ! confirm(
                'Restore the author URL each user had before Atlant Security changed it?\n\n'
                + 'Note that if a slug was already meaningless before this plugin touched it, '
                + 'restoring brings that value back. Use "Rebuild" instead to derive clean URLs '
                + 'from display names.'
            ) ) return;
            authorSlugAction( 'aswp_author_slugs_restore', $( this ),
                'Restoring…', 'Restore original author URLs' );
        } );
    }

    // ── Notifications: "Send test" per channel ──────────────────────────────
    // Uses the value in the field, so a channel can be checked before saving.
    $( document ).on( 'click', '.aswp-notify-test', function () {
        const $b      = $( this );
        const channel = $b.data( 'channel' );
        const target  = $( $b.data( 'source' ) ).val() || '';
        const $res    = $( '#aswp-notify-test-' + channel );
        if ( ! target.trim() ) {
            $res.removeClass( 'success' ).addClass( 'error' ).text( 'Fill in the field first.' ).show();
            return;
        }
        $b.prop( 'disabled', true ).text( 'Sending…' );
        ajax( 'aswp_notify_test', { channel, target }, 'POST' ).then( data => {
            $res.removeClass( 'error' ).addClass( 'success' ).text( ( data && data.message ) || 'Sent.' ).show();
        } ).catch( e => {
            $res.removeClass( 'success' ).addClass( 'error' ).text( ( e && e.message ) || 'The test failed.' ).show();
        } ).finally( () => $b.prop( 'disabled', false ).text( 'Send test' ) );
    } );

    // ── Login security: block from attempt table ───────────────────────────────
    function initLoginSecurity() {
        $( document ).on( 'click', '.aswp-block-ip-btn', function () {
            const ip  = $( this ).data( 'ip' );
            const btn = $( this );
            openBlockModal( ip, function ( reason, duration ) {
                btn.text( '…' ).prop( 'disabled', true );
                blockIP( ip, reason, duration ).then( () => {
                    btn.replaceWith( '<span class="aswp-badge aswp-badge--red">Blocked</span>' );
                    showToast( `🚫 ${ ip } blocked.`, 'danger' );
                } ).catch( e => {
                    btn.text( '🚫 Block' ).prop( 'disabled', false );
                    showToast( ( e && e.message ) || 'Error blocking IP', 'error' );
                } );
            } );
        } );
    }

    // ── Init on DOM ready ─────────────────────────────────────────────────────
    $( function () {
        initDashboard();
        initLogPage();
        initIPManagement();
        initSettings();
        initHardening();
        initLoginSecurity();
    } );

} )( jQuery );

// ── WHITELIST PAGE ────────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initWhitelistPage() {
        if ( ! $( '#whitelist-table' ).length ) return;

        // ── Live search ──────────────────────────────────────────────────────
        $( '#wl-search' ).on( 'input', function () {
            const q = $( this ).val().toLowerCase();
            $( '.wl-row' ).each( function () {
                const ip    = ( $( this ).data( 'ip' )    || '' ).toLowerCase();
                const label = ( $( this ).data( 'label' ) || '' ).toLowerCase();
                $( this ).toggle( ! q || ip.includes( q ) || label.includes( q ) );
            } );
        } );

        // ── Add IP ───────────────────────────────────────────────────────────
        function addToWhitelist( ip, label, $resultEl ) {
            if ( ! ip ) { showWlResult( $resultEl, 'Enter an IP address or a range.', 'error' ); return; }
            $.ajax( {
                url:    aswp.ajax_url,
                method: 'POST',
                data:   { action: 'aswp_add_whitelist', nonce: aswp.nonce, ip, label },
                success( res ) {
                    if ( res.success ) {
                        showWlResult( $resultEl, '✅ ' + res.data.message, 'success' );
                        renderWhitelistTable( res.data.whitelist );
                        $( '#wl-add-ip' ).val( '' );
                        $( '#wl-add-label' ).val( '' );
                        showToast( '✅ ' + ( res.data.entry || ip ) + ' whitelisted.', 'success' );
                    } else {
                        showWlResult( $resultEl, res.data.message || 'Error.', 'error' );
                    }
                },
                error() { showWlResult( $resultEl, 'Request failed.', 'error' ); },
            } );
        }

        $( '#btn-add-to-whitelist' ).on( 'click', function () {
            addToWhitelist(
                $( '#wl-add-ip' ).val().trim(),
                $( '#wl-add-label' ).val().trim(),
                $( '#wl-add-result' )
            );
        } );

        $( '#wl-add-ip' ).on( 'keydown', function ( e ) {
            if ( e.key === 'Enter' ) $( '#btn-add-to-whitelist' ).trigger( 'click' );
        } );

        // ── Whitelist my IP (banner button) ──────────────────────────────────
        $( '#btn-whitelist-my-ip, #btn-quick-whitelist-my-ip' ).on( 'click', function () {
            const btn  = $( this );
            const idle = btn.text();
            btn.prop( 'disabled', true ).text( 'Adding…' );
            // A failure used to leave the button stuck on "Adding…" with no
            // message - on the one control meant to prevent lockouts.
            ajax( 'aswp_whitelist_my_ip', { label: 'My admin IP' }, 'POST' ).then( data => {
                renderWhitelistTable( data.whitelist || [] );
                showToast( data.message || 'Whitelisted.', 'success' );
                // Reload to update the banner state
                setTimeout( () => location.reload(), 1200 );
            } ).catch( e => {
                btn.prop( 'disabled', false ).text( idle );
                showToast( ( e && e.message ) || 'Could not whitelist your IP.', 'error' );
            } );
        } );

        // ── Remove IP ────────────────────────────────────────────────────────
        $( document ).on( 'click', '.aswp-remove-wl-btn', function () {
            const id  = $( this ).data( 'id' );
            const ip  = $( this ).attr( 'data-ip' );
            // data-me: the entry is your address, or a range that holds it.
            const isMe = $( this ).attr( 'data-me' ) === '1' || ip === aswp.my_ip;
            const msg  = isMe
                ? '⚠️ This entry covers YOUR IP! Removing it could lock you out of wp-admin. Are you sure?'
                : 'Remove ' + ip + ' from the whitelist?';
            if ( ! confirm( msg ) ) return;

            const $row = $( this ).closest( 'tr' );
            const $btn = $( this ).prop( 'disabled', true );
            ajax( 'aswp_remove_whitelist', { id }, 'POST' ).then( data => {
                $row.fadeOut( 250, () => {
                    $row.remove();
                    renderWhitelistTable( data.whitelist || [] );
                } );
                showToast( ip + ' removed from whitelist.', 'info' );
            } ).catch( e => {
                $btn.prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Could not remove ' + ip + '.', 'error' );
            } );
        } );
    }

    // ── Render whitelist table ────────────────────────────────────────────────
    function renderWhitelistTable( items ) {
        const $tbody = $( '#whitelist-tbody' );
        if ( ! $tbody.length ) return;

        $( '#wl-count-badge' ).text( items.length );

        if ( ! items.length ) {
            $tbody.html( '<tr id="wl-empty-row"><td colspan="5" class="aswp-empty-cell">No whitelisted IPs.</td></tr>' );
            return;
        }

        const rows = items.map( w => {
            const isMe = !! w.covers_me || w.value === aswp.my_ip;
            const label = w.label ? escHtml( w.label ) : '<em style="color:var(--c-text-3)">No label</em>';
            const removeStyle = isMe ? 'style="border-color:#c0392b;color:#c0392b"' : '';
            const removeText  = isMe ? '⚠ Remove (locks you out!)' : '✕ Remove';
            return `<tr class="wl-row" data-ip="${ escAttr( w.value ) }" data-label="${ escAttr( ( w.label || '' ).toLowerCase() ) }">
                <td>
                    <code class="aswp-ip-code">${ escHtml( w.value ) }</code>
                    ${ isMe ? '<span class="aswp-badge aswp-badge--blue" style="margin-left:6px">You</span>' : '' }
                </td>
                <td><span class="wl-label-text" data-id="${ escAttr( w.id ) }">${ label }</span></td>
                <td class="aswp-date-text">${ w.created_at || '-' }</td>
                <td><em style="color:var(--c-text-3)">-</em></td>
                <td>
                    <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-remove-wl-btn"
                            data-id="${ escAttr( w.id ) }" data-ip="${ escAttr( w.value ) }" ${ isMe ? 'data-me="1"' : '' } ${ removeStyle }>
                        ${ removeText }
                    </button>
                </td>
            </tr>`;
        } );

        $tbody.html( rows.join( '' ) );
    }

    function showWlResult( $el, msg, type ) {
        $el.removeClass( 'aswp-notice--success aswp-notice--error aswp-notice--info' )
           .addClass( 'aswp-notice aswp-notice--' + type )
           .text( msg ).show();
    }

    // Wire up the whitelist AJAX call on the IP detail modal "Whitelist" button
    // (already handled above in main JS via aswp_whitelist_ip action on IPManager)

    $( function () { initWhitelistPage(); } );

} )( jQuery );

// ── CUSTOM LOGIN URL ──────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initCustomLoginURL() {
        if ( ! $( '#clurl-slug' ).length ) return;

        // ── Whitelist my IP from the safety checklist ─────────────────────────
        $( '#btn-clurl-whitelist-me' ).on( 'click', function () {
            const btn = $( this ).prop( 'disabled', true ).text( 'Adding…' );
            ajax( 'aswp_whitelist_my_ip', { label: 'My admin IP' }, 'POST' ).then( data => {
                showToast( ( data && data.message ) || 'Whitelisted.', 'success' );
                $( '#aswp-clurl-safety' ).attr( 'data-my-ip-whitelisted', '1' );
                btn.replaceWith( '<span class="aswp-badge aswp-badge--green">Done</span>' );
                btn.prev( '.aswp-badge--orange' ).remove();
            } ).catch( e => {
                btn.prop( 'disabled', false ).text( 'Whitelist my IP' );
                showToast( ( e && e.message ) || 'Could not whitelist.', 'error' );
            } );
        } );

        // ── Save ─────────────────────────────────────────────────────────────
        function saveLoginUrl( btn, extra ) {
            const enabled      = $( '#clurl-enabled' ).is( ':checked' ) ? '1' : '0';
            const slug         = $( '#clurl-slug' ).val().trim();
            const block_admin  = $( '#clurl-block-wpadmin' ).is( ':checked' ) ? '1' : '0';

            if ( enabled === '1' && ! slug ) {
                showClurlResult( 'Enter a slug first.', 'error' );
                return;
            }

            btn.text( 'Saving…' ).prop( 'disabled', true );

            $.ajax( {
                url:    aswp.ajax_url,
                method: 'POST',
                data:   jQuery.extend( {
                    action:        'aswp_save_login_url',
                    nonce:         aswp.nonce,
                    enabled,
                    slug,
                    block_wpadmin: block_admin,
                }, extra || {} ),
                success( res ) {
                    btn.text( '💾 Save' ).prop( 'disabled', false );
                    if ( res.success ) {
                        showClurlResult( '✅ ' + res.data.message, 'success' );
                        // Update the displayed URL
                        $( '#clurl-link' ).attr( 'href', res.data.login_url ).text( res.data.login_url );
                        $( '#clurl-slug' ).val( res.data.slug );
                        // Update status badge
                        const badge = $( '#clurl-status-badge' );
                        if ( enabled === '1' ) {
                            badge.text( 'Active' ).removeClass( 'aswp-badge--gray' ).addClass( 'aswp-badge--green' );
                        } else {
                            badge.text( 'Disabled' ).removeClass( 'aswp-badge--green' ).addClass( 'aswp-badge--gray' );
                        }
                        if ( res.data.whitelisted_ip ) {
                            $( '#aswp-clurl-safety' ).attr( 'data-my-ip-whitelisted', '1' );
                            $( '#btn-clurl-whitelist-me' ).replaceWith( '<span class="aswp-badge aswp-badge--green">Done</span>' );
                        }
                        showToast( enabled === '1' ? '🔗 Custom login URL active!' : 'Custom login URL disabled.', 'success' );
                        // The recovery link is only sent once, when the feature
                        // is first switched on. It used to be dropped here.
                        if ( res.data.recovery_url ) showRecoveryUrl( res.data.recovery_url );
                        $( '#clurl-recovery-new' ).toggle( enabled === '1' );
                        if ( enabled !== '1' ) $( '#clurl-recovery' ).hide();
                        return;
                    }
                    // The server refuses to enable the feature while the
                    // admin's own IP is not whitelisted, unless told to add it.
                    if ( res.data && res.data.code === 'needs_whitelist' ) {
                        const ok = confirm(
                            res.data.message + '\n\n' +
                            'OK = whitelist ' + res.data.ip + ' and enable the custom login URL.\n' +
                            'Cancel = do nothing.'
                        );
                        if ( ok ) saveLoginUrl( btn, { whitelist_me: '1' } );
                        else showClurlResult( 'Not enabled. Whitelist your IP first, or confirm next time.', 'info' );
                        return;
                    }
                    showClurlResult( '❌ ' + ( res.data.message || 'Error saving.' ), 'error' );
                },
                error() {
                    btn.text( '💾 Save' ).prop( 'disabled', false );
                    showClurlResult( 'Request failed.', 'error' );
                },
            } );
        }
        $( '#btn-save-login-url' ).on( 'click', function () { saveLoginUrl( $( this ) ); } );

        // ── Emergency recovery link (shown once) ──────────────────────────────
        function showRecoveryUrl( url ) {
            $( '#clurl-recovery-url' ).text( url );
            $( '#clurl-recovery' ).show();
        }
        $( '#btn-new-recovery-url' ).on( 'click', function () {
            const btn = $( this );
            if ( ! confirm( 'Create a new recovery link? The previous link stops working.' ) ) return;
            btn.prop( 'disabled', true );
            ajax( 'aswp_regenerate_recovery_url', {}, 'POST' ).then( data => {
                btn.prop( 'disabled', false );
                showRecoveryUrl( data.recovery_url );
                showToast( 'New recovery link created. Copy it now.', 'success' );
            } ).catch( e => {
                btn.prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Could not create a recovery link.', 'error' );
            } );
        } );
        $( '#btn-copy-recovery-url' ).on( 'click', function () {
            const btn = $( this );
            const url = $( '#clurl-recovery-url' ).text();
            if ( ! url || ! navigator.clipboard ) return;
            navigator.clipboard.writeText( url ).then( () => {
                btn.text( 'Copied' );
                setTimeout( () => btn.text( 'Copy link' ), 2000 );
            } );
        } );

        // ── Generate new random slug ──────────────────────────────────────────
        $( '#btn-regenerate-slug' ).on( 'click', function () {
            const btn = $( this );
            if ( ! confirm( 'Suggest a new random slug? It is put in the field; your login URL only changes when you click Save.' ) ) return;
            btn.text( '…' ).prop( 'disabled', true );
            $.ajax( {
                url:    aswp.ajax_url,
                method: 'POST',
                data:   { action: 'aswp_regenerate_login_url', nonce: aswp.nonce },
                success( res ) {
                    btn.text( '🔀 Generate New Slug' ).prop( 'disabled', false );
                    if ( res.success ) {
                        // Only the field changes. The address shown above stays
                        // the one that works until Save is clicked.
                        $( '#clurl-slug' ).val( res.data.slug ).addClass( 'aswp-input--highlight' );
                        setTimeout( () => $( '#clurl-slug' ).removeClass( 'aswp-input--highlight' ), 2000 );
                        showClurlResult( '🔀 New slug generated - click Save to apply.', 'info' );
                        showToast( 'New slug ready - remember to save!', 'info' );
                    }
                },
                error() { btn.text( '🔀 Generate New Slug' ).prop( 'disabled', false ); },
            } );
        } );

        // ── Copy URL to clipboard ─────────────────────────────────────────────
        $( '#btn-copy-login-url' ).on( 'click', function () {
            const url = $( '#clurl-link' ).attr( 'href' ) || $( '#clurl-link' ).text();
            if ( ! url ) return;
            navigator.clipboard.writeText( url ).then( () => {
                const btn = $( this );
                btn.text( '✅ Copied!' );
                setTimeout( () => btn.text( '📋 Copy' ), 2000 );
            } ).catch( () => {
                // Fallback for older browsers
                const el = document.createElement( 'textarea' );
                el.value = url;
                document.body.appendChild( el );
                el.select();
                document.execCommand( 'copy' );
                document.body.removeChild( el );
                $( this ).text( '✅ Copied!' );
                setTimeout( () => $( this ).text( '📋 Copy' ), 2000 );
            } );
        } );

        // ── Live slug preview ─────────────────────────────────────────────────
        $( '#clurl-slug' ).on( 'input', function () {
            // Strip characters that aren't URL-safe
            const clean = $( this ).val().replace( /[^a-zA-Z0-9\-]/g, '' ).toLowerCase();
            if ( clean !== $( this ).val() ) $( this ).val( clean );
        } );

        // ── Unlock one IP / clear every lockout ──────────────────────────────
        $( document ).on( 'click', '.aswp-unlock-ip-btn', function () {
            const ip  = $( this ).data( 'ip' );
            const btn = $( this );
            const row = btn.closest( 'tr' );
            btn.text( '…' ).prop( 'disabled', true );
            ajax( 'aswp_unlock_ip', { ip }, 'POST' ).then( data => {
                showToast( ( data && data.message ) || ip + ' unlocked.', 'success' );
                row.fadeOut( 250, () => row.remove() );
            } ).catch( e => {
                btn.text( '🔓 Unlock' ).prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Could not unlock.', 'error' );
            } );
        } );
        $( '#btn-clear-lockouts' ).on( 'click', function () {
            if ( ! confirm( 'Lift every login lockout and reset every failed-attempt count?\n\nAttackers get a fresh start too; use this after a password change or a false alarm, not during an attack.' ) ) return;
            const btn = $( this ).prop( 'disabled', true );
            ajax( 'aswp_clear_lockouts', {}, 'POST' ).then( data => {
                showToast( ( data && data.message ) || 'Lockouts cleared.', 'success' );
                setTimeout( () => location.reload(), 800 );
            } ).catch( e => {
                btn.prop( 'disabled', false );
                showToast( ( e && e.message ) || 'Failed.', 'error' );
            } );
        } );

        // ── Quick-whitelist from login attempts table ──────────────────────────
        $( document ).on( 'click', '.aswp-whitelist-ip-quick-btn', function () {
            const ip  = $( this ).data( 'ip' );
            const btn = $( this );
            if ( ! window.aswpConfirmWhitelist( ip ) ) return;
            btn.text( '…' ).prop( 'disabled', true );
            $.ajax( {
                url:    aswp.ajax_url,
                method: 'POST',
                data:   { action: 'aswp_add_whitelist', nonce: aswp.nonce, ip, label: 'Whitelisted from login monitor' },
                success( res ) {
                    if ( res.success ) {
                        btn.replaceWith( '<span class="aswp-badge aswp-badge--green">✅ Whitelisted</span>' );
                        showToast( '✅ ' + ip + ' whitelisted.', 'success' );
                    } else {
                        btn.text( '✅ Whitelist' ).prop( 'disabled', false );
                        showToast( res.data.message || 'Error', 'error' );
                    }
                },
                error() { btn.text( '✅ Whitelist' ).prop( 'disabled', false ); },
            } );
        } );
    }

    function showClurlResult( msg, type ) {
        const $el = $( '#clurl-result' );
        $el.removeClass( 'aswp-notice--success aswp-notice--error aswp-notice--info' )
           .addClass( 'aswp-notice aswp-notice--' + type )
           .text( msg ).show();
    }

    $( function () { initCustomLoginURL(); } );

} )( jQuery );

// ── POST-BREACH RECOVERY ──────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initPostBreach() {
        if ( ! $( '.aswp-breach-grid' ).length ) return;

        // ── Action buttons ────────────────────────────────────────────────────
        $( document ).on( 'click', '.aswp-breach-action-btn', function () {
            const btn    = $( this );
            const action = btn.data( 'action' );
            const confirmMsg = btn.data( 'confirm' );

            if ( confirmMsg && ! confirm( confirmMsg ) ) return;

            const card   = btn.closest( '.aswp-breach-card' );
            const result = $( '#result-' + action );

            btn.prop( 'disabled', true ).text( '⏳ Running…' );
            result.removeClass( 'aswp-breach-card__result--success aswp-breach-card__result--error' )
                  .addClass( 'aswp-breach-card__result aswp-breach-card__result--loading' )
                  .text( 'Working…' ).show();

            $.ajax( {
                url:     aswp.ajax_url,
                method:  'POST',
                timeout: 120000, // 2 min - reinstalls take time
                data: { action: 'aswp_breach_action', nonce: aswp.nonce, breach_action: action },
                success( res ) {
                    btn.prop( 'disabled', false );
                    const ok = res.success;
                    const msg = res.data?.message || ( ok ? 'Done.' : 'An error occurred.' );

                    result.removeClass( 'aswp-breach-card__result--loading' )
                          .addClass( ok ? 'aswp-breach-card__result--success' : 'aswp-breach-card__result--error' )
                          .text( ok ? '✅ ' + msg : '❌ ' + msg );

                    showGlobalResult( msg, ok ? 'success' : 'error' );

                    if ( ok ) {
                        card.addClass( 'aswp-card--done' );
                        btn.text( '✅ Done' );

                        // Show detail panels per action
                        handleActionResult( action, res.data );

                        // The "Cancel Forced Reset" strip is drawn by the
                        // server; the administrator stays logged in now.
                        if ( action === 'force_password_reset' ) {
                            setTimeout( () => location.reload(), 6000 );
                        }

                        // Terminate Sessions, Force Password Reset and Rotate
                        // Keys end the admin's own session too. Every request
                        // after this one would fail with "session expired",
                        // so say so and go to the login page - unless keys
                        // still have to be copied by hand first.
                        if ( res.data && res.data.reload_required ) {
                            handleLoggedOut( res.data );
                        }
                    } else {
                        btn.text( btn.attr( 'data-original-text' ) || 'Retry' );
                    }
                },
                error( _, status ) {
                    const msg = status === 'timeout' ? 'Request timed out (the operation may still be running - refresh to check).' : 'Request failed.';
                    result.removeClass( 'aswp-breach-card__result--loading' )
                          .addClass( 'aswp-breach-card__result--error' )
                          .text( '❌ ' + msg );
                    btn.prop( 'disabled', false );
                    showGlobalResult( msg, 'error' );
                },
            } );
        } );

        // Store original button text
        $( '.aswp-breach-action-btn' ).each( function () {
            $( this ).attr( 'data-original-text', $( this ).text() );
        } );

        // ── Lift lockdown / cancel forced reset (top of page) ─────────────────
        // These are the controls an admin reaches for in the middle of an
        // incident; a failure used to leave the button stuck on "…" with no
        // message at all.
        function stripAction( selector, breachAction, question, idleLabel ) {
            $( selector ).on( 'click', function () {
                if ( ! confirm( question ) ) return;
                const $b = $( this ).text( '…' ).prop( 'disabled', true );
                ajax( 'aswp_breach_action', { breach_action: breachAction }, 'POST' ).then( () => {
                    location.reload();
                } ).catch( e => {
                    $b.text( idleLabel ).prop( 'disabled', false );
                    showGlobalResult( ( e && e.message ) || 'The request failed. Reload the page and try again.', 'error' );
                } );
            } );
        }
        stripAction( '#btn-unlock-site', 'unlock_site', 'Lift the site lockdown and restore public access?', '✓ Lift Lockdown Now' );
        stripAction( '#btn-clear-force-reset', 'clear_force_reset', 'Cancel the forced password reset for all users? They will no longer be required to change their password.', '✓ Cancel Forced Reset' );

        // ── Copy keys (fresh result panel and the "not finished" box) ────────
        $( document ).on( 'click', '#btn-copy-keys, .aswp-copy-btn', function () {
            const $b     = $( this );
            const target = $b.data( 'copy-target' ) || '#keys-snippet';
            const $field = $( target );
            const text   = $field.val();
            const done   = () => { const t = $b.text(); $b.text( '✅ Copied!' ); setTimeout( () => $b.text( t ), 2000 ); };
            if ( navigator.clipboard && window.isSecureContext ) {
                navigator.clipboard.writeText( text ).then( done ).catch( () => { $field.trigger( 'select' ); } );
            } else {
                // No clipboard API on plain-http admin screens: select the
                // text so Ctrl+C works.
                $field.trigger( 'select' );
                showToast( 'Text selected - press Ctrl+C (Cmd+C) to copy.', 'info' );
            }
        } );
    }

    // ── After an action that ended the admin's own session ─────────────────
    function handleLoggedOut( data ) {
        const loginUrl = data.redirect || aswp.login_url;
        if ( data.manual && data.snippet ) {
            // Keys still have to be pasted into wp-config.php: do not navigate
            // away from them. They are also kept for 30 minutes and shown on
            // this page again after logging in.
            showGlobalResult( 'You have been logged out by this action. Copy the new keys below into wp-config.php first, then log in again: ' + loginUrl, 'info' );
            $( '#keys-panel' )[0] && $( '#keys-panel' )[0].scrollIntoView( { behavior: 'smooth', block: 'center' } );
            return;
        }
        showGlobalResult( 'This action ended every session, including yours. Taking you to the login page in 5 seconds…', 'info' );
        setTimeout( () => { window.location.href = loginUrl; }, 5000 );
    }

    // ── Per-action result handlers ────────────────────────────────────────────
    function handleActionResult( action, data ) {
        $( '#breach-details-area' ).show();

        switch ( action ) {
            case 'audit_admins':
                renderAdminAudit( data );
                break;
            case 'rotate_secret_keys':
                if ( data.snippet ) {
                    $( '#keys-snippet' ).val( data.snippet );
                    $( '#keys-panel' ).show();
                }
                break;
            case 'reinstall_plugins':
                renderReinstallDetails( data );
                break;
            case 'generate_report':
                $( '#report-panel' ).show();
                break;
            case 'forget_rotated_keys':
                $( '#keys-snippet-pending' ).closest( '.aw-result-panel' ).slideUp( 200 );
                break;
        }
    }

    function renderAdminAudit( data ) {
        const $panel  = $( '#admin-audit-panel' );
        const $body   = $( '#admin-audit-body' );
        const flagged = data.details?.flagged || [];

        $panel.show();

        if ( ! flagged.length ) {
            $body.html( '<p style="padding:16px;color:var(--fw-text-mid)">✅ All ' + ( data.details?.total || 0 ) + ' admin account(s) passed the audit - no suspicious patterns found.</p>' );
            return;
        }

        const html = flagged.map( u => `
            <div class="aswp-admin-flag-card">
                <h4>⚠ <a href="${ escAttr( u.edit_url ) }" target="_blank">${ escHtml( u.login ) }</a> (${ escHtml( u.role ) }) - ${ escHtml( u.email ) }</h4>
                <ul>${ u.flags.map( f => `<li>${ escHtml( f ) }</li>` ).join( '' ) }</ul>
                <a href="${ escAttr( u.edit_url ) }" target="_blank" class="aswp-btn aswp-btn--sm aswp-btn--danger">Review Account →</a>
            </div>
        ` ).join( '' );

        $body.html( '<div style="padding:16px">' + html + '</div>' );
    }

    function renderReinstallDetails( data ) {
        const d     = data.details || {};
        const $body = $( '#reinstall-body' );
        const $panel = $( '#reinstall-panel' );

        const html = `
            <div style="padding:16px;display:flex;gap:24px;flex-wrap:wrap">
                <div><strong style="color:#27ae60">✅ Reinstalled (${ d.reinstalled?.length || 0 })</strong><ul style="margin:6px 0 0 18px;font-size:.82rem">${ ( d.reinstalled || [] ).map( p => `<li>${ escHtml( p ) }</li>` ).join('') || '<li><em>None</em></li>' }</ul></div>
                <div><strong style="color:#718096">⏭ Skipped (${ d.skipped?.length || 0 })</strong><ul style="margin:6px 0 0 18px;font-size:.82rem">${ ( d.skipped || [] ).map( p => `<li>${ escHtml( p ) }</li>` ).join('') || '<li><em>None</em></li>' }</ul></div>
                ${ d.failed?.length ? `<div><strong style="color:#c0392b">❌ Failed (${ d.failed.length })</strong><ul style="margin:6px 0 0 18px;font-size:.82rem">${ d.failed.map( p => `<li>${ escHtml( p ) }</li>` ).join('') }</ul></div>` : '' }
            </div>
        `;
        $body.html( html );
        $panel.show();
    }

    function showGlobalResult( message, type ) {
        const $el = $( '#breach-result-banner' );
        // Text, never HTML: messages carry plugin names, usernames and file
        // paths, all of which an attacker who got in can choose.
        $el.removeClass( 'aswp-breach-result--success aswp-breach-result--error aswp-breach-result--info' )
           .addClass( 'aswp-breach-result aswp-breach-result--' + type )
           .text( message ).show();
        $el[0].scrollIntoView( { behavior: 'smooth', block: 'nearest' } );
        showToast( message, type === 'success' ? 'success' : ( type === 'info' ? 'info' : 'danger' ) );
    }

    // Files the malware scanner quarantined before it was removed (1.1.49):
    // move one back to where it was.
    $( document ).on( 'click', '.aswp-restore-q-btn', function () {
        const $b   = $( this );
        const name = $b.attr( 'data-name' );
        if ( ! name || ! confirm( 'Move this file back to its original location?' ) ) return;
        $b.prop( 'disabled', true ).text( '…' );
        ajax( 'aswp_restore_quarantined', { name: name }, 'POST' ).then( d => {
            showToast( ( d && d.message ) || 'File restored.', 'success' );
            const $row = $b.closest( 'tr' );
            const $tb  = $row.closest( 'tbody' );
            $row.remove();
            if ( ! $tb.children( 'tr' ).length ) $( '#aswp-quarantine-panel' ).slideUp( 200 );
        } ).catch( e => {
            $b.prop( 'disabled', false ).text( 'Restore' );
            showToast( ( e && e.message ) || 'Restore failed.', 'error' );
        } );
    } );

    $( function () { initPostBreach(); } );

} )( jQuery );

// ── AI CRAWLERS ──────────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initAICrawlers() {
        if ( ! $( '#btn-save-crawler-rules' ).length ) return;

        // ── Block All toggle ─────────────────────────────────────────────────
        $( '#aswp-block-all-ai' ).on( 'change', function () {
            const blockAll = $( this ).is( ':checked' );
            $( '.aswp-crawler-toggle' ).each( function () {
                // Link-preview fetchers are not part of "Block all" (the
                // server never blocks them through it either).
                if ( blockAll && $( this ).attr( 'data-link-preview' ) ) {
                    return;
                }
                // Toggle checked = allowed, unchecked = blocked
                $( this ).prop( 'checked', ! blockAll );
                updateRowBadge( $( this ) );
            } );
        } );

        // ── Per-crawler toggle ───────────────────────────────────────────────
        $( document ).on( 'change', '.aswp-crawler-toggle', function () {
            updateRowBadge( $( this ) );
        } );

        function updateRowBadge( $toggle ) {
            // Toggle checked = allowed, unchecked = blocked
            var allowed = $toggle.is( ':checked' );
            var $badge  = $toggle.closest( 'tr' ).find( 'td' ).eq( 3 );
            $badge.html(
                allowed
                    ? '<span class="aswp-badge aswp-badge--green">Allowed</span>'
                    : '<span class="aswp-badge aswp-badge--red">Blocked</span>'
            );
        }

        // ── Save rules ───────────────────────────────────────────────────────
        $( '#btn-save-crawler-rules' ).on( 'click', function () {
            const btn   = $( this );
            const rules = {};
            // Toggle checked = allowed, unchecked = blocked
            $( '.aswp-crawler-toggle' ).each( function () {
                const id = $( this ).data( 'crawler-id' );
                rules[ id ] = $( this ).is( ':checked' ) ? 'allow' : 'block';
            } );
            const blockAll = $( '#aswp-block-all-ai' ).is( ':checked' ) ? 1 : 0;

            btn.text( 'Saving…' ).prop( 'disabled', true );

            ajax( 'aswp_save_ai_crawler_rules', {
                rules: JSON.stringify( rules ),
                block_all: blockAll,
            }, 'POST' ).then( () => {
                btn.text( '💾 Save Rules' ).prop( 'disabled', false );
                showResult( $( '#crawler-rules-result' ), '✅ AI crawler rules saved.', 'success' );
                showToast( 'AI crawler rules saved.', 'success' );
                // Reload to update robots.txt preview
                setTimeout( () => location.reload(), 1500 );
            } ).catch( err => {
                btn.text( '💾 Save Rules' ).prop( 'disabled', false );
                showResult( $( '#crawler-rules-result' ), '❌ ' + ( err.message || 'Error saving.' ), 'error' );
            } );
        } );
    }

    function showResult( $el, msg, type ) {
        $el.removeClass( 'aswp-notice--success aswp-notice--error aswp-notice--info' )
           .addClass( 'aswp-notice aswp-notice--' + type )
           .html( msg ).show();
    }

    $( function () { initAICrawlers(); } );

} )( jQuery );

// ── REST API POLICIES ────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initRestPolicies() {
        const $table = $( '#rest-policies-table' );
        if ( ! $table.length ) return;

        // Source of truth: the FULL policy objects the server rendered, handed
        // to us as JSON on the table. Previously the code scraped the table's
        // DOM data-attributes on save - but the server-rendered rows didn't
        // carry most of those attributes, so saving blanked every default
        // policy's namespace/route/methods, and fields the UI never rendered
        // (bypass_cap, ip_whitelist) were dropped on every save. Working from
        // the real objects makes the round-trip lossless.
        let restPolicies = [];
        try { restPolicies = JSON.parse( $table.attr( 'data-policies' ) || '[]' ); } catch ( e ) {}
        if ( ! Array.isArray( restPolicies ) ) restPolicies = [];

        function persist( okMsg ) {
            const enabled = $( '#rest-policies-enabled' ).is( ':checked' ) ? 1 : 0;
            $( '#btn-save-rest-policies' ).text( 'Saving…' ).prop( 'disabled', true );
            ajax( 'aswp_save_rest_policies', {
                enabled: enabled,
                policies: JSON.stringify( restPolicies ),
            }, 'POST' ).then( () => {
                showToast( okMsg || 'REST API policies saved.', 'success' );
                setTimeout( () => location.reload(), 900 );
            } ).catch( err => {
                $( '#btn-save-rest-policies' ).text( '💾 Save Policies' ).prop( 'disabled', false );
                showToast( ( err && err.message ) || 'Error saving policies.', 'error' );
            } );
        }

        // ── Save all policies ────────────────────────────────────────────────
        $( '#btn-save-rest-policies' ).on( 'click', function () {
            persist( 'REST API policies saved.' );
        } );

        // ── Add / edit policy form ───────────────────────────────────────────
        // Selectors match the ids in admin/views/rest-api.php. This handler
        // used to look for #btn-add-rest-policy and #new-policy-* - ids that
        // exist nowhere in the view - so "Add Policy" did nothing at all, and
        // the "Edit" button had no handler whatsoever.
        const ALL_METHODS = [ 'GET', 'POST', 'PUT', 'DELETE', 'PATCH' ];
        let editingId = null;

        function readPolicyForm() {
            const ns = $( '#policy-namespace' ).val() === '__custom__'
                     ? $( '#policy-namespace-custom' ).val().trim()
                     : $( '#policy-namespace' ).val();
            const methods = [];
            $( '.policy-method-cb:checked' ).each( function () { methods.push( String( $( this ).val() ).toUpperCase() ); } );
            return {
                namespace:     ns || '',
                route_pattern: $( '#policy-route' ).val().trim(),
                auth_required: $( '#policy-auth-required' ).is( ':checked' ),
                methods:       methods.length ? methods : ALL_METHODS.slice(),
                rate_limit:    parseInt( $( '#policy-rate-limit' ).val() ) || 0,
                description:   $( '#policy-description' ).val().trim(),
            };
        }

        function fillPolicyForm( p ) {
            const $ns   = $( '#policy-namespace' );
            const ns    = p.namespace || '';
            const known = $ns.find( 'option' ).filter( function () { return $( this ).val() === ns; } ).length > 0;
            $ns.val( known ? ns : '__custom__' );
            $( '#policy-namespace-custom' ).val( known ? '' : ns ).toggle( ! known );
            $( '#policy-route' ).val( p.route_pattern || '' );
            $( '#policy-auth-required' ).prop( 'checked', !! p.auth_required );
            const methods = Array.isArray( p.methods ) ? p.methods.map( m => String( m ).toUpperCase() ) : [];
            $( '.policy-method-cb' ).each( function () {
                $( this ).prop( 'checked', methods.indexOf( String( $( this ).val() ).toUpperCase() ) !== -1 );
            } );
            $( '#policy-rate-limit' ).val( p.rate_limit || 0 );
            $( '#policy-description' ).val( p.description || '' );
        }

        function setEditing( id ) {
            editingId = id;
            $( '#add-policy-panel .aswp-panel__title' ).text( id ? 'Edit Policy' : 'Add New Policy' );
            $( '#btn-add-policy' ).text( id ? 'Update Policy' : 'Add Policy' );
            $( '#btn-cancel-edit-policy' ).toggle( !! id );
        }

        // Cancel-edit control, created here so the view stays static.
        $( '<button type="button" class="aswp-btn aswp-btn--ghost" id="btn-cancel-edit-policy" style="margin-left:8px;display:none">Cancel</button>' )
            .insertAfter( '#btn-add-policy' )
            .on( 'click', function () {
                fillPolicyForm( { methods: [], rate_limit: 0 } );
                setEditing( null );
            } );

        $( '#btn-add-policy' ).on( 'click', function () {
            const form = readPolicyForm();
            if ( ! form.namespace && ! form.route_pattern
                 && ! confirm( 'No namespace and no route pattern: this policy will apply to EVERY REST API request. Continue?' ) ) {
                return;
            }

            if ( editingId ) {
                restPolicies = restPolicies.map( p => String( p.id ) === String( editingId ) ? Object.assign( {}, p, form ) : p );
                persist( 'Policy updated.' );
                return;
            }

            restPolicies.push( Object.assign( {
                id:           'custom_' + Date.now(),
                ip_whitelist: [],
                bypass_cap:   '',
                disabled:     false,
            }, form ) );

            // Save right away so the rule actually persists (and the reload
            // re-renders it). Adding a row without saving was why new rules
            // "never showed up" after a refresh.
            persist( 'Policy added.' );
        } );

        $( document ).on( 'click', '.aswp-edit-policy-btn', function () {
            const id = String( $( this ).data( 'policy-id' ) );
            const p  = restPolicies.find( x => String( x.id ) === id );
            if ( ! p ) { showToast( 'Policy not found - reload the page.', 'error' ); return; }
            fillPolicyForm( p );
            setEditing( id );
            $( 'html, body' ).animate( { scrollTop: $( '#add-policy-panel' ).offset().top - 60 }, 250 );
        } );

        // ── Delete policy (persists immediately) ─────────────────────────────
        $( document ).on( 'click', '.aswp-delete-policy-btn', function () {
            if ( ! confirm( 'Remove this policy?' ) ) return;
            const id = String( $( this ).data( 'policy-id' ) );
            restPolicies = restPolicies.filter( function ( p ) { return String( p.id ) !== id; } );
            persist( 'Policy removed.' );
        } );

        // ── Namespace custom input toggle ────────────────────────────────────
        $( '#policy-namespace' ).on( 'change', function () {
            $( '#policy-namespace-custom' ).toggle( $( this ).val() === '__custom__' );
        } );
    }

    $( function () { initRestPolicies(); } );

} )( jQuery );

// ── SESSION SECURITY ─────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    const fmtNumber   = n => window.aswpFmt.number( n );
    const fmtDateTime = d => window.aswpFmt.dateTime( d );

    // ── Who is logged in ─────────────────────────────────────────────────
    function loadSessions() {
        const $body = $( '#aswp-sessions-body' );
        ajax( 'aswp_list_sessions', {}, 'POST' ).then( data => {
            const users = data.users || [];
            $( '#aswp-sessions-summary' ).text(
                fmtCount( data.total, 'session' ) + ' · ' + fmtCount( data.total_users, 'account' ) +
                ( data.truncated ? ' (most recent only)' : '' ) +
                ( users.length < data.total_users ? ' · showing ' + users.length : '' )
            );
            if ( ! users.length ) {
                $body.html( '<tr><td colspan="6" class="aswp-empty-cell">' + ( data.custom_store
                    ? 'No sessions found in the database. Another plugin stores login sessions elsewhere on this site, so they cannot be listed here.'
                    : 'Nobody is logged in.' ) + '</td></tr>' );
                return;
            }
            $body.html( users.map( u => {
                const ips = ( u.ips || [] ).map( ip => '<code class="aswp-ip-code">' + escHtml( ip ) + '</code>' ).join( ' ' );
                return '<tr>' +
                    '<td><a href="' + escAttr( u.edit_url ) + '">' + escHtml( u.login ) + '</a>' +
                        ( u.is_me ? ' <span class="aswp-badge aswp-badge--blue">You</span>' : '' ) +
                        ( u.name && u.name !== u.login ? '<div class="aswp-text-muted" style="font-size:11px">' + escHtml( u.name ) + '</div>' : '' ) + '</td>' +
                    '<td>' + escHtml( ( u.roles || [] ).join( ', ' ) ) + '</td>' +
                    '<td>' + escHtml( String( u.sessions ) ) + '</td>' +
                    '<td class="aswp-nowrap">' + escHtml( fmtDateTime( u.last_login ) ) + '</td>' +
                    '<td>' + ( ips || '-' ) + ( u.last_ua ? '<div class="aswp-text-muted" style="font-size:11px" title="' + escAttr( u.last_ua ) + '">' + escHtml( uaLabel( u.last_ua ) ) + '</div>' : '' ) + '</td>' +
                    '<td><button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-end-sessions-btn" data-user="' + escAttr( String( u.user_id ) ) + '" data-login="' + escAttr( u.login ) + '" data-me="' + ( u.is_me ? '1' : '0' ) + '">' + ( u.is_me ? 'Log out my other sessions' : 'Log out everywhere' ) + '</button></td>' +
                    '</tr>';
            } ).join( '' ) );
        } ).catch( e => {
            $body.html( '<tr><td colspan="6" class="aswp-empty-cell">Could not load sessions: ' + escHtml( ( e && e.message ) || 'request failed' ) + '</td></tr>' );
        } );
    }
    function fmtCount( n, word ) { n = Number( n ) || 0; return fmtNumber( n ) + ' ' + word + ( n === 1 ? '' : 's' ); }

    // "Chrome on Windows" from a user agent, tested in the same order as
    // RequestLogger::analyze_ua(); the full string stays in the tooltip.
    function uaLabel( ua ) {
        const s = String( ua ).toLowerCase();
        const has = re => re.test( s );
        const browser = has( /edg(e|a|ios)?\// ) ? 'Edge' : has( /opr\/|opera/ ) ? 'Opera'
            : has( /chrome|crios\// ) ? 'Chrome' : has( /firefox|fxios\// ) ? 'Firefox'
            : has( /safari/ ) ? 'Safari' : has( /msie|trident/ ) ? 'Internet Explorer' : '';
        const os = has( /windows/ ) ? 'Windows' : has( /android/ ) ? 'Android'
            : has( /iphone|ipad|ipod/ ) ? 'iOS' : has( /macintosh/ ) ? 'macOS'
            : has( /cros / ) ? 'ChromeOS' : has( /linux/ ) ? 'Linux' : '';
        if ( ! browser && ! os ) return ua.length > 40 ? ua.substring( 0, 40 ) + '…' : ua;
        return ( browser || 'Unknown browser' ) + ( os ? ' on ' + os : '' );
    }

    $( document ).on( 'click', '.aswp-end-sessions-btn', function () {
        const $b    = $( this );
        const me    = $b.data( 'me' ) === 1 || $b.data( 'me' ) === '1';
        const login = $b.data( 'login' );
        if ( ! confirm( me
            ? 'End all your other sessions (other browsers and devices)? This one stays signed in.'
            : 'Log ' + login + ' out of every browser and device? They will have to log in again.' ) ) return;
        $b.prop( 'disabled', true ).text( '…' );
        ajax( 'aswp_destroy_user_sessions', { user_id: $b.data( 'user' ) }, 'POST' ).then( data => {
            showToast( ( data && data.message ) || 'Done.', 'success' );
            loadSessions();
        } ).catch( e => {
            $b.prop( 'disabled', false ).text( me ? 'Log out my other sessions' : 'Log out everywhere' );
            showToast( ( e && e.message ) || 'Failed.', 'error' );
        } );
    } );

    function initSessionSecurity() {
        if ( ! $( '#btn-save-session-settings' ).length ) return;

        loadSessions();
        $( '#btn-refresh-sessions' ).on( 'click', loadSessions );

        $( '#btn-save-session-settings' ).on( 'click', function () {
            const btn = $( this );
            const settings = {};

            $( '.aswp-setting-input' ).each( function () {
                const name = $( this ).attr( 'name' );
                if ( ! name ) return;
                if ( $( this ).is( ':checkbox' ) ) {
                    settings[ name ] = $( this ).is( ':checked' ) ? '1' : '0';
                } else {
                    settings[ name ] = $( this ).val();
                }
            } );

            btn.text( 'Saving…' ).prop( 'disabled', true );

            ajax( 'aswp_save_settings', { settings }, 'POST' ).then( () => {
                btn.text( '💾 Save Settings' ).prop( 'disabled', false );
                $( '#session-settings-result' ).addClass( 'aswp-notice aswp-notice--success' ).text( '✅ Session settings saved.' ).show();
                showToast( 'Session settings saved.', 'success' );
            } ).catch( () => {
                btn.text( '💾 Save Settings' ).prop( 'disabled', false );
                $( '#session-settings-result' ).addClass( 'aswp-notice aswp-notice--error' ).text( '❌ Error saving.' ).show();
            } );
        } );
    }

    $( function () { initSessionSecurity(); } );

} )( jQuery );

// ── OUTBOUND MONITOR ─────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initOutboundMonitor() {
        if ( ! $( '#outbound-log-table' ).length ) return;

        // ── Load outbound log ────────────────────────────────────────────────
        loadOutboundLog();

        // ── Save allowlist ───────────────────────────────────────────────────
        // (#btn-save-allowlist / #allowlist-result are the ids the view
        // renders; the old selectors matched nothing, so the whole Outbound
        // Monitor page had no working save control.)
        $( '#btn-save-allowlist' ).on( 'click', function () {
            const btn     = $( this );
            // The server reads a JSON array named "allowlist"; this used to
            // send the textarea as "domains", and every save was refused.
            const domains = $( '#outbound-allowlist' ).val().split( /[\r\n]+/ ).map( d => d.trim() ).filter( Boolean );
            const mode    = $( '[name="aswp_outbound_mode"]' ).val();
            const enabled = $( '[name="aswp_outbound_monitor_enabled"]' ).is( ':checked' ) ? 1 : 0;
            const blockPrivate = $( '[name="aswp_outbound_block_private"]' ).is( ':checked' ) ? 1 : 0;

            btn.text( 'Saving…' ).prop( 'disabled', true );
            $( '#allowlist-result' ).removeClass( 'aswp-notice aswp-notice--success aswp-notice--error' ).hide();

            ajax( 'aswp_save_outbound_allowlist', {
                allowlist: JSON.stringify( domains ), mode, enabled, block_private: blockPrivate,
            }, 'POST' ).then( data => {
                btn.text( '💾 Save Allowlist' ).prop( 'disabled', false );
                // Show the list as stored: entries the plugin always allows are
                // merged in, duplicates and blank lines dropped.
                if ( data && Array.isArray( data.allowlist ) ) {
                    $( '#outbound-allowlist' ).val( data.allowlist.join( '\n' ) );
                    btn.closest( '.aswp-panel' ).find( '.aswp-panel__header .aswp-badge' ).text( data.allowlist.length + ' domains' );
                }
                if ( data && typeof data.enabled === 'boolean' ) {
                    $( '[name="aswp_outbound_monitor_enabled"]' ).closest( '.aswp-panel' ).find( '.aswp-panel__header .aswp-badge' )
                        .toggleClass( 'aswp-badge--green', data.enabled ).toggleClass( 'aswp-badge--gray', ! data.enabled )
                        .text( data.enabled ? 'Active' : 'Disabled' );
                }
                $( '#allowlist-result' ).addClass( 'aswp-notice aswp-notice--success' ).text( '✅ Outbound settings saved.' ).show();
                showToast( 'Outbound monitor settings saved.', 'success' );
            } ).catch( err => {
                btn.text( '💾 Save Allowlist' ).prop( 'disabled', false );
                $( '#allowlist-result' ).addClass( 'aswp-notice aswp-notice--error' ).text( '❌ ' + ( err.message || 'Error.' ) ).show();
            } );
        } );
    }

    function loadOutboundLog() {
        ajax( 'aswp_get_outbound_log' ).then( data => {
            const log = data.log || [];
            const $tbody = $( '#outbound-log-table tbody' );

            // The totals come with the log. Quick Stats used to wait for a
            // "stats" object this response never had, so it showed "--".
            $( '#outbound-stat-total' ).text( window.aswpFmt.number( data.total || 0 ) );
            $( '#outbound-stat-blocked' ).text( window.aswpFmt.number( data.blocked || 0 ) );

            if ( ! log.length ) {
                $tbody.html( '<tr><td colspan="6" class="aswp-empty-cell">No outbound requests logged yet.</td></tr>' );
                return;
            }

            const rows = log.slice( 0, 50 ).map( r => {
                const statusClass = r.status === 'blocked' ? 'red' : ( r.status === 'logged' ? 'orange' : 'green' );
                const statusLabel = r.status.charAt(0).toUpperCase() + r.status.slice(1);
                const shortUrl = r.url.length > 60 ? r.url.substring( 0, 57 ) + '…' : r.url;
                return `<tr>
                    <td><code>${ escHtml( r.domain || '-' ) }</code></td>
                    <td title="${ escAttr( r.url ) }" style="max-width:250px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${ escHtml( shortUrl ) }</td>
                    <td>${ escHtml( r.method || 'GET' ) }</td>
                    <td><small>${ escHtml( r.caller || 'unknown' ) }</small></td>
                    <td><span class="aswp-badge aswp-badge--${ statusClass }">${ escHtml( statusLabel ) }</span></td>
                    <td class="aswp-date-text">${ escHtml( window.aswpFmt.dateTime( r.created_at ) ) }</td>
                </tr>`;
            } );

            $tbody.html( rows.join( '' ) );
        } ).catch( () => {
            $( '#outbound-log-table tbody' ).html(
                '<tr><td colspan="6" class="aswp-empty-cell">Failed to load outbound log.</td></tr>'
            );
        } );
    }

    $( function () { initOutboundMonitor(); } );

} )( jQuery );

// ── CRON GUARD ───────────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initCronGuard() {
        if ( ! $( '#btn-save-cron-settings' ).length ) return;

        // ── Save settings ────────────────────────────────────────────────────
        $( '#btn-save-cron-settings' ).on( 'click', function () {
            const btn = $( this );
            const enabled   = $( '[name="aswp_cron_guard_enabled"]' ).is( ':checked' ) ? 1 : 0;
            const rateLimit = parseInt( $( '[name="aswp_cron_rate_limit"]' ).val() ) || 60;

            btn.text( 'Saving…' ).prop( 'disabled', true );

            ajax( 'aswp_save_cron_settings', {
                enabled, rate_limit: rateLimit,
            }, 'POST' ).then( () => {
                btn.text( '💾 Save Settings' ).prop( 'disabled', false );
                $( '#cron-settings-result' ).addClass( 'aswp-notice aswp-notice--success' ).text( '✅ Cron Guard settings saved.' ).show();
                showToast( 'Cron Guard settings saved.', 'success' );
            } ).catch( () => {
                btn.text( '💾 Save Settings' ).prop( 'disabled', false );
                $( '#cron-settings-result' ).addClass( 'aswp-notice aswp-notice--error' ).text( '❌ Error saving.' ).show();
            } );
        } );

        // ── Approve cron hook ────────────────────────────────────────────────
        $( document ).on( 'click', '.aswp-cron-approve-btn', function () {
            const btn  = $( this );
            // .attr(), not .data(): jQuery turns "123", "true" or a name
            // that looks like JSON into a number, a boolean or an object.
            const hook = btn.attr( 'data-hook' );
            btn.text( '…' ).prop( 'disabled', true );

            ajax( 'aswp_approve_cron_hook', { hook }, 'POST' ).then( () => {
                btn.closest( '.aswp-notice, tr' ).fadeOut( 300 );
                showToast( hook + ' approved.', 'success' );
            } ).catch( err => {
                btn.text( '✅ Approve' ).prop( 'disabled', false );
                showToast( err.message || 'Error approving hook.', 'error' );
            } );
        } );

        // ── Remove cron hook ─────────────────────────────────────────────────
        $( document ).on( 'click', '.aswp-cron-remove-btn', function () {
            const btn  = $( this );
            // .attr(), not .data(): jQuery turns "123", "true" or a name
            // that looks like JSON into a number, a boolean or an object.
            const hook = btn.attr( 'data-hook' );
            if ( ! confirm( 'Remove the cron hook "' + hook + '"? This will unschedule all its events.' ) ) return;

            btn.text( '…' ).prop( 'disabled', true );

            ajax( 'aswp_remove_cron_hook', { hook, confirm: '1' }, 'POST' ).then( () => {
                btn.closest( 'tr, .aswp-notice' ).fadeOut( 300 );
                showToast( hook + ' removed.', 'success' );
            } ).catch( err => {
                btn.text( '🗑 Remove' ).prop( 'disabled', false );
                showToast( err.message || 'Error removing hook.', 'error' );
            } );
        } );

        // ── Copy buttons ─────────────────────────────────────────────────────
        $( document ).on( 'click', '.aswp-copy-btn', function () {
            const target = $( this ).data( 'target' );
            const text   = $( '#' + target ).text();
            navigator.clipboard.writeText( text ).then( () => {
                const orig = $( this ).text();
                $( this ).text( '✅ Copied!' );
                setTimeout( () => $( this ).text( orig ), 2000 );
            } );
        } );
    }

    $( function () { initCronGuard(); } );

} )( jQuery );

// ── VULNERABILITY AUDIT ──────────────────────────────────────────────────────
( function () {
    'use strict';
    var btn = document.getElementById( 'aswp-run-vuln-audit' );
    if ( ! btn ) return;
    var label = btn.querySelector( '.aswp-btn__label' );
    var spin  = btn.querySelector( '.aswp-btn__spinner' );
    btn.addEventListener( 'click', function () {
        btn.disabled = true;
        label.style.display = 'none';
        spin.style.display  = 'inline';
        var fd = new FormData();
        fd.append( 'action', 'aswp_run_vuln_audit' );
        fd.append( 'nonce', typeof aswp !== 'undefined' ? aswp.nonce : '' );
        fetch( ajaxurl, { method: 'POST', body: fd, credentials: 'same-origin' } )
            .then( function ( r ) { return r.json(); } )
            .then( function ( d ) {
                if ( d.success ) { location.reload(); }
                else {
                    showToast( d.data && d.data.message ? d.data.message : 'Audit failed.', 'error' );
                    btn.disabled = false; label.style.display = ''; spin.style.display = 'none';
                }
            } )
            .catch( function () {
                showToast( 'Network error - try again.', 'error' );
                btn.disabled = false; label.style.display = ''; spin.style.display = 'none';
            } );
    } );
} )();

// ── TWO-FACTOR ROLE SYNC ────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';
    $( function () {
        function syncRoles() {
            var roles = [];
            $( '.aswp-2fa-role-checkbox:checked' ).each( function () {
                roles.push( $( this ).val() );
            } );
            $( '#aswp-2fa-roles-value' ).val( roles.join( ',' ) );
        }
        $( document ).on( 'change', '.aswp-2fa-role-checkbox', syncRoles );
    } );
} )( jQuery );

// ── SETUP WIZARD ─────────────────────────────────────────────────────────────
// Wizard logic lives in a separate enqueued script (setup-wizard.php uses wp_add_inline_script).

/* ── Column Resizer ──────────────────────────────────────────────────────── */
( function () {
    'use strict';

    function initResizableTables() {
        document.querySelectorAll( '.aswp-wrap .aswp-table' ).forEach( initTable );
    }

    function initTable( table ) {
        var cols = table.querySelectorAll( 'thead th' );
        if ( ! cols.length ) return;
        // A table still showing its "Loading" row is filled by AJAX later.
        // Without .col-* widths, locking the columns now would size them for
        // that placeholder (the session list's button column came out 54px
        // wide and its "Log out everywhere" buttons were cut off), so it
        // keeps the automatic layout.
        if ( table.querySelector( 'tbody .aswp-loading-cell' ) && ! table.querySelector( 'thead th[class*="col-"]' ) ) return;

        // Columns with a .col-* CSS class already have widths defined in the
        // stylesheet - never override those with inline styles.  For columns
        // WITHOUT a .col-* class, capture the auto-layout width so we can
        // lock it in before switching to table-layout:fixed.
        cols.forEach( function ( th ) {
            if ( ! /\bcol-/.test( th.className || '' ) ) {
                th.style.width = th.offsetWidth + 'px';
            }
        } );

        // Switch to fixed layout - CSS .col-* widths + captured widths apply
        table.style.tableLayout = 'fixed';

        cols.forEach( function ( th ) {
            // Skip if resize handle already attached
            if ( th.querySelector( '.aswp-col-resizer' ) ) return;

            var handle = document.createElement( 'div' );
            handle.className = 'aswp-col-resizer';
            th.appendChild( handle );

            var startX, startW;

            handle.addEventListener( 'mousedown', function ( e ) {
                startX = e.pageX;
                startW = th.offsetWidth;
                handle.classList.add( 'aswp-col-resizer--dragging' );
                document.body.classList.add( 'aswp-resizing' );

                function onMouseMove( e ) {
                    var newW = Math.max( 60, startW + ( e.pageX - startX ) );
                    th.style.width = newW + 'px';
                }

                function onMouseUp() {
                    handle.classList.remove( 'aswp-col-resizer--dragging' );
                    document.body.classList.remove( 'aswp-resizing' );
                    document.removeEventListener( 'mousemove', onMouseMove );
                    document.removeEventListener( 'mouseup', onMouseUp );
                }

                document.addEventListener( 'mousemove', onMouseMove );
                document.addEventListener( 'mouseup', onMouseUp );
                e.preventDefault();
            } );
        } );
    }

    // Init on DOM ready, and again after any AJAX that re-renders tables
    if ( document.readyState === 'loading' ) {
        document.addEventListener( 'DOMContentLoaded', initResizableTables );
    } else {
        initResizableTables();
    }

    // Re-init after live visitor table refreshes
    var origInit = window.aswpTablesInited;
    document.addEventListener( 'aswp:table-rendered', initResizableTables );

} )();

// ══════════════════════════════════════════════════════════════════════════════
// PASSWORD POLICY - Passphrase generator (admin page)
// ══════════════════════════════════════════════════════════════════════════════
( function ( $ ) {
    'use strict';

    function initPasswordPolicy() {
        var $genBtn = $( '#aswp-generate-passphrase' );
        if ( ! $genBtn.length ) return;

        $genBtn.on( 'click', function () {
            var btn = $( this );
            btn.prop( 'disabled', true ).text( 'Generating\u2026' );

            var words     = $( '#aswp-pp-words' ).val() || 4;
            var separator = $( '#aswp-pp-separator' ).val() || '-';

            $.post( aswp.ajax_url, {
                action:    'aswp_generate_passphrase',
                nonce:     aswp.nonce,
                words:     words,
                separator: separator
            }, function ( res ) {
                btn.prop( 'disabled', false ).html( '&#127922; Generate Passphrase' );
                if ( res.success && res.data ) {
                    $( '#aswp-passphrase-output' ).show();
                    $( '#aswp-passphrase-value' ).val( res.data.passphrase );
                    $( '#aswp-passphrase-entropy' ).text(
                        '\u2248' + escHtml( String( res.data.entropy ) ) + ' bits of entropy (' +
                        escHtml( String( res.data.words ) ) + ' words)'
                    );
                }
            } ).fail( function () {
                btn.prop( 'disabled', false ).html( '&#127922; Generate Passphrase' );
                if ( typeof showToast === 'function' ) showToast( 'Error generating passphrase.', 'error' );
            } );
        } );

        // Copy button
        $( '#aswp-copy-passphrase' ).on( 'click', function () {
            var val = $( '#aswp-passphrase-value' ).val();
            if ( ! val ) return;
            if ( navigator.clipboard && navigator.clipboard.writeText ) {
                navigator.clipboard.writeText( val ).then( function () {
                    if ( typeof showToast === 'function' ) showToast( 'Copied to clipboard!', 'success' );
                } );
            } else {
                // Fallback
                $( '#aswp-passphrase-value' )[ 0 ].select();
                document.execCommand( 'copy' );
                if ( typeof showToast === 'function' ) showToast( 'Copied to clipboard!', 'success' );
            }
        } );
    }

    $( function () { initPasswordPolicy(); } );

} )( jQuery );

// ── GEOIP DATABASE ──────────────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initGeoIP() {
        if ( ! $( '#aswp-download-geoip' ).length ) return;

        // Flag emoji helper (same as countryFlag used elsewhere)
        function geoFlag( code ) {
            if ( ! code || code.length !== 2 ) return '';
            return code.toUpperCase().split( '' ).map( function ( c ) {
                return String.fromCodePoint( c.charCodeAt( 0 ) + 127397 );
            } ).join( '' );
        }

        // ── Live-enable Download button as the key is typed/pasted ───────────
        // Without this the button stays disabled until the separate "Save GeoIP
        // Settings" button is clicked, which the on-screen instructions never
        // mention — users paste a key and hit a dead button.
        $( '#aswp-maxmind-key' ).on( 'input', function () {
            var hasKey = $( this ).val().trim().length > 0;
            $( '#aswp-download-geoip' ).prop( 'disabled', ! hasKey );
        } );

        // ── Download / Update button ────────────────────────────────────────
        $( '#aswp-download-geoip' ).on( 'click', function () {
            var btn    = $( this );
            var result = $( '#aswp-geoip-download-result' );
            var key    = $( '#aswp-maxmind-key' ).val().trim();

            if ( ! key ) {
                $( '#aswp-maxmind-key' ).focus();
                result.addClass( 'aswp-notice aswp-notice--error' )
                      .text( '❌ Enter your MaxMind license key first.' ).show();
                return;
            }

            btn.text( 'Downloading…' ).prop( 'disabled', true );
            result.removeClass( 'aswp-notice--success aswp-notice--error' ).text( '' ).hide();

            // Send the key with the request so it is saved server-side before the
            // download — no separate "Save Settings" step required.
            ajax( 'aswp_download_geoip', { license_key: key }, 'POST' ).then( function ( data ) {
                btn.text( '🔄 Update Database' ).prop( 'disabled', false );
                result.addClass( 'aswp-notice aswp-notice--success' )
                      .text( '✅ ' + escHtml( data.message ) ).show();
                showToast( 'GeoIP database installed.', 'success' );

                // Enable controls that were disabled without DB
                $( '#aswp-geoip-test-ip, #aswp-geoip-test-btn' ).prop( 'disabled', false );
                $( '[name="aswp_geoip_enabled"]' ).prop( 'disabled', false );

                // Reload page after 2s to refresh status panel
                setTimeout( function () { location.reload(); }, 2000 );
            } ).catch( function ( err ) {
                btn.text( '⬇️ Download Database' ).prop( 'disabled', false );
                var msg = err && err.message ? err.message : 'Download failed.';
                result.addClass( 'aswp-notice aswp-notice--error' )
                      .text( '❌ ' + escHtml( msg ) ).show();
                showToast( msg, 'error' );
            } );
        } );

        // ── Test Lookup ─────────────────────────────────────────────────────
        $( '#aswp-geoip-test-btn' ).on( 'click', function () {
            var ip     = $( '#aswp-geoip-test-ip' ).val().trim();
            var result = $( '#aswp-geoip-test-result' );

            if ( ! ip ) {
                $( '#aswp-geoip-test-ip' ).focus();
                return;
            }

            $( this ).text( '🔍 Looking up…' ).prop( 'disabled', true );
            result.hide();

            ajax( 'aswp_test_geoip', { ip: ip }, 'POST' ).then( function ( data ) {
                $( '#aswp-geoip-test-btn' ).text( '🔍 Lookup' ).prop( 'disabled', false );
                var code = data.country || '';
                $( '#aswp-geoip-test-flag' ).text( geoFlag( code ) || '-' );
                $( '#aswp-geoip-test-code' ).text( code || '(not found)' );
                result.show();
            } ).catch( function ( err ) {
                $( '#aswp-geoip-test-btn' ).text( '🔍 Lookup' ).prop( 'disabled', false );
                var msg = err && err.message ? err.message : 'Lookup failed.';
                $( '#aswp-geoip-test-flag' ).text( '❌' );
                $( '#aswp-geoip-test-code' ).text( escHtml( msg ) );
                result.show();
            } );
        } );

        // Enter key in test IP field triggers lookup
        $( '#aswp-geoip-test-ip' ).on( 'keypress', function ( e ) {
            if ( e.which === 13 ) {
                e.preventDefault();
                $( '#aswp-geoip-test-btn' ).trigger( 'click' );
            }
        } );

        // ── Toggle license key visibility ───────────────────────────────────
        $( '#aswp-toggle-key-vis' ).on( 'click', function () {
            var input = $( '#aswp-maxmind-key' );
            var type  = input.attr( 'type' ) === 'password' ? 'text' : 'password';
            input.attr( 'type', type );
            $( this ).text( type === 'password' ? '👁️' : '🙈' );
        } );

        // ── Save Settings ───────────────────────────────────────────────────
        $( '#btn-save-geoip-settings' ).on( 'click', function () {
            var btn      = $( this );
            var settings = {};

            $( '.aswp-setting-input' ).each( function () {
                var name = $( this ).attr( 'name' );
                if ( ! name ) return;
                if ( $( this ).is( ':checkbox' ) ) {
                    settings[ name ] = $( this ).is( ':checked' ) ? '1' : '0';
                } else {
                    settings[ name ] = $( this ).val();
                }
            } );

            btn.text( 'Saving…' ).prop( 'disabled', true );

            ajax( 'aswp_save_settings', { settings: settings }, 'POST' ).then( function () {
                btn.text( '💾 Save GeoIP Settings' ).prop( 'disabled', false );
                $( '#geoip-settings-result' ).addClass( 'aswp-notice aswp-notice--success' )
                    .text( '✅ GeoIP settings saved.' ).show();
                showToast( 'GeoIP settings saved.', 'success' );

                // Enable/disable download button based on whether key is now populated
                var hasKey = $( '#aswp-maxmind-key' ).val().trim().length > 0;
                $( '#aswp-download-geoip' ).prop( 'disabled', ! hasKey );
            } ).catch( function () {
                btn.text( '💾 Save GeoIP Settings' ).prop( 'disabled', false );
                $( '#geoip-settings-result' ).addClass( 'aswp-notice aswp-notice--error' )
                    .text( '❌ Error saving settings.' ).show();
            } );
        } );
    }

    $( function () { initGeoIP(); } );

} )( jQuery );

// ── WAF Configuration Page ───────────────────────────────────────────────────
( function ( $ ) {
    'use strict';

    function initWAF() {
        if ( ! $( '#waf-rules-panel' ).length ) return;

        // ── Category accordion ──────────────────────────────────────────────
        $( '.aswp-waf-category__header' ).on( 'click', function () {
            var $header = $( this );
            var $body   = $header.next( '.aswp-waf-category__body' );
            var isOpen  = $header.attr( 'aria-expanded' ) === 'true';

            $header.attr( 'aria-expanded', isOpen ? 'false' : 'true' );
            $body.slideToggle( 200 );
        } );

        // Expand all
        $( '#btn-waf-expand-all' ).on( 'click', function () {
            $( '.aswp-waf-category__header' ).attr( 'aria-expanded', 'true' );
            $( '.aswp-waf-category__body' ).slideDown( 200 );
        } );

        // Collapse all
        $( '#btn-waf-collapse-all' ).on( 'click', function () {
            $( '.aswp-waf-category__header' ).attr( 'aria-expanded', 'false' );
            $( '.aswp-waf-category__body' ).slideUp( 200 );
        } );

        // ── Rule toggle ─────────────────────────────────────────────────────
        $( '.aswp-waf-rule-toggle' ).on( 'change', function () {
            var $cb     = $( this );
            var ruleId  = $cb.data( 'rule' );
            var enabled = $cb.is( ':checked' );
            var $row    = $cb.closest( 'tr' );

            $row.toggleClass( 'aswp-waf-rule--disabled', ! enabled );

            ajax( 'aswp_waf_toggle_rule', { rule_id: ruleId, enabled: enabled ? '1' : '0' }, 'POST' )
                .then( function () {
                    showToast( enabled ? 'Rule enabled' : 'Rule disabled', 'success' );
                } )
                .catch( function () {
                    // Revert on failure
                    $cb.prop( 'checked', ! enabled );
                    $row.toggleClass( 'aswp-waf-rule--disabled', enabled );
                    showToast( 'Failed to update rule', 'error' );
                } );
        } );

        // ── Save WAF settings ───────────────────────────────────────────────
        $( '#btn-rl-defaults' ).on( 'click', function () {
            $( '.aswp-rl-input' ).each( function () { $( this ).val( $( this ).data( 'default' ) ); } );
            showToast( 'Defaults restored in the form - click Save WAF Settings to apply.', 'info' );
        } );

        $( '#btn-save-waf-settings' ).on( 'click', function () {
            var btn      = $( this );
            var settings = {};

            $( '.aswp-setting-input' ).each( function () {
                var name = $( this ).attr( 'name' );
                if ( ! name ) return;
                if ( $( this ).is( ':checkbox' ) ) {
                    settings[ name ] = $( this ).is( ':checked' ) ? '1' : '0';
                } else {
                    settings[ name ] = $( this ).val();
                }
            } );

            btn.text( 'Saving…' ).prop( 'disabled', true );

            ajax( 'aswp_save_settings', { settings: settings }, 'POST' ).then( function () {
                btn.text( '💾 Save WAF Settings' ).prop( 'disabled', false );
                $( '#waf-settings-result' ).addClass( 'aswp-notice aswp-notice--success' )
                    .text( '✅ WAF settings saved.' ).show();
                showToast( 'WAF settings saved.', 'success' );
            } ).catch( function () {
                btn.text( '💾 Save WAF Settings' ).prop( 'disabled', false );
                $( '#waf-settings-result' ).addClass( 'aswp-notice aswp-notice--error' )
                    .text( '❌ Error saving settings.' ).show();
            } );
        } );
    }

    $( function () { initWAF(); } );

} )( jQuery );

// ── EVERY PAGE: settings search, small-screen menu, accessible names, unsaved changes ──
( function ( $ ) {
    'use strict';
    if ( typeof aswp === 'undefined' ) return;

    const currentPage = new URLSearchParams( window.location.search ).get( 'page' ) || '';

    // ── Settings search ──────────────────────────────────────────────────────
    // The index (every panel, toggle and field on every plugin page) comes
    // from SettingsSearch.php, built from the page templates, and is cached
    // for the browser session.
    const $input = $( '#aswp-settings-search' );
    const $list  = $( '#aswp-search-results' );
    let index    = null;
    let loading  = null;
    let results  = [];
    let active   = -1;

    function norm( s ) {
        return String( s || '' ).toLowerCase().normalize( 'NFKD' ).replace( /[̀-ͯ]/g, '' ).replace( /[^a-z0-9]+/g, ' ' ).trim();
    }

    function prepare( items ) {
        return items.map( it => Object.assign( {}, it, {
            nl: norm( it.label ), np: norm( it.panel ), ng: norm( it.page ), nd: norm( it.desc ), nw: norm( it.words ),
            // "xmlrpc" should find "XML-RPC", "wpcron" "WP-Cron".
            sl: norm( it.label ).replace( / /g, '' ),
        } ) );
    }

    function loadIndex() {
        if ( index ) return Promise.resolve( index );
        if ( loading ) return loading;
        const key = 'aswpSearchIndex:' + aswp.version;
        try {
            const cached = JSON.parse( sessionStorage.getItem( key ) || 'null' );
            if ( Array.isArray( cached ) ) { index = prepare( cached ); return Promise.resolve( index ); }
        } catch ( e ) {}
        loading = ajax( 'aswp_settings_index', {}, 'POST' ).then( d => {
            const items = ( d && d.items ) || [];
            try { sessionStorage.setItem( key, JSON.stringify( items ) ); } catch ( e ) {}
            index = prepare( items );
            return index;
        } ).finally( () => { loading = null; } );
        return loading;
    }

    function score( it, q, tokens ) {
        let s = 0;
        for ( const t of tokens ) {
            const inLabel = it.nl.includes( t ) || it.sl.includes( t );
            if ( ! inLabel && ! it.nw.includes( t ) && ! it.np.includes( t ) && ! it.ng.includes( t ) && ! it.nd.includes( t ) ) return -1;
            if ( inLabel ) s += ( ' ' + it.nl ).includes( ' ' + t ) || it.sl.startsWith( t ) ? 30 : 20;
            if ( it.nw.includes( t ) ) s += 12;
            if ( it.np.includes( t ) ) s += 8;
            if ( it.ng.includes( t ) ) s += 6;
            if ( it.nd.includes( t ) ) s += 3;
        }
        if ( it.nl === q ) s += 100;
        else if ( it.nl.startsWith( q ) ) s += 50;
        if ( it.kind === 'setting' ) s += 4;
        // A whole panel named after the query beats a field that mentions it.
        if ( it.kind === 'section' && it.nl.startsWith( q ) ) s += 8;
        if ( it.kind === 'page' && ( it.nl.includes( q ) || it.nw.includes( q ) ) ) s += 10;
        return s;
    }

    // Escape first, then mark matches, so nothing from the index is ever HTML.
    // Entities (&amp; and friends) are left whole: searching "amp" must not
    // split one. One alternation pass, longest token first, so a later token
    // can never match inside a <mark> tag an earlier one inserted.
    function mark( text, tokens ) {
        const words = tokens.filter( t => t.length > 1 ).sort( ( a, b ) => b.length - a.length )
            .map( t => t.replace( /[.*+?^${}()|[\]\\]/g, '\\$&' ) );
        const html  = escHtml( text );
        if ( ! words.length ) return html;
        const re = new RegExp( '(' + words.join( '|' ) + ')', 'ig' );
        return html.split( /(&[a-z0-9#]+;)/i ).map( part =>
            /^&[a-z0-9#]+;$/i.test( part ) ? part : part.replace( re, '<mark>$1</mark>' )
        ).join( '' );
    }

    function render( q ) {
        const nq     = norm( q );
        const tokens = nq.split( ' ' ).filter( Boolean );
        if ( ! tokens.length ) { close(); return; }
        results = index
            .map( it => ( { it, s: score( it, nq, tokens ) } ) )
            .filter( r => r.s >= 0 )
            .sort( ( a, b ) => b.s - a.s || a.it.label.length - b.it.label.length )
            .slice( 0, 12 )
            .map( r => r.it );
        active = results.length ? 0 : -1;
        if ( ! results.length ) {
            $list.html( '<div class="aswp-search-empty">No setting matches "' + escHtml( q ) + '".</div>' );
        } else {
            $list.html( results.map( ( it, i ) => {
                const where = it.kind === 'page' ? 'Page' : it.page + ( it.panel ? ' › ' + it.panel : '' );
                const desc  = it.desc ? '<span class="aswp-search-result__desc">' + mark( it.desc.length > 110 ? it.desc.slice( 0, 110 ) + '…' : it.desc, tokens ) + '</span>' : '';
                return '<div class="aswp-search-result' + ( i === active ? ' is-active' : '' ) + '" role="option" id="aswp-sr-' + i + '" data-i="' + i + '" aria-selected="' + ( i === active ? 'true' : 'false' ) + '">' +
                    '<span class="aswp-search-result__label">' + mark( it.label, tokens ) + '</span>' +
                    '<span class="aswp-search-result__where">' + escHtml( where ) + '</span>' + desc + '</div>';
            } ).join( '' ) );
        }
        $list.prop( 'hidden', false );
        place();
        $input.attr( { 'aria-expanded': 'true', 'aria-activedescendant': active >= 0 ? 'aswp-sr-' + active : '' } );
    }

    // The sidebar scrolls, and a scrolling box clips whatever is positioned
    // inside it (the list was cut to the sidebar's 200px), so the list is
    // fixed to the window just under the search box instead.
    function place() {
        const r = $input[0].getBoundingClientRect();
        $list.css( {
            left:      Math.round( r.left ) + 'px',
            top:       Math.round( r.bottom + 4 ) + 'px',
            maxHeight: Math.max( 160, window.innerHeight - r.bottom - 16 ) + 'px',
        } );
    }
    const replace = () => { if ( $input.length && $list.length && false === $list.prop( 'hidden' ) ) place(); };
    window.addEventListener( 'resize', replace );
    document.addEventListener( 'scroll', replace, true );

    function setActive( i ) {
        if ( ! results.length ) return;
        active = ( i + results.length ) % results.length;
        $list.children( '.aswp-search-result' ).each( function ( n ) {
            $( this ).toggleClass( 'is-active', n === active ).attr( 'aria-selected', n === active ? 'true' : 'false' );
        } );
        $input.attr( 'aria-activedescendant', 'aswp-sr-' + active );
        const el = document.getElementById( 'aswp-sr-' + active );
        if ( el ) el.scrollIntoView( { block: 'nearest' } );
    }

    function close() {
        $list.prop( 'hidden', true ).empty();
        $input.attr( { 'aria-expanded': 'false', 'aria-activedescendant': '' } );
        results = [];
        active  = -1;
    }

    function go( it ) {
        if ( ! it ) return;
        close();
        if ( it.slug === currentPage && it.kind !== 'page' ) {
            $input.val( '' );
            findOnPage( it.label );
            return;
        }
        window.location.href = aswp.admin_url + 'admin.php?page=' + encodeURIComponent( it.slug ) +
            ( it.kind !== 'page' ? '#aswp-find=' + encodeURIComponent( it.label ) : '' );
    }

    // Scroll to the setting and flash it; focus its control for keyboard users.
    function findOnPage( label ) {
        const want = norm( label );
        let best = null;
        $( '.aswp-layout__main' ).find( 'strong, label, h2, h3, td' ).each( function () {
            // Not inside a notice: the proxy notice at the top of the page
            // names "Site is behind Cloudflare" too (1.1.46).
            if ( $( this ).closest( '.notice' ).length ) return;
            const t = norm( $( this ).clone().children( '.aswp-badge, script, style' ).remove().end().text() );
            if ( t === want ) { best = this; return false; }
            if ( ! best && want.length > 3 && t.startsWith( want ) ) best = this;
        } );
        if ( ! best ) { showToast( 'Could not find "' + label + '" on this page.', 'info' ); return; }
        const $target = $( best ).closest( '.aswp-form-row, tr, .aswp-panel' );
        const el = ( $target[0] || best );
        el.scrollIntoView( { behavior: 'smooth', block: 'center' } );
        $target.addClass( 'aswp-found' );
        setTimeout( () => $target.removeClass( 'aswp-found' ), 2600 );
        const $control = $target.find( 'input:not([type=hidden]), select, textarea, button' ).first();
        if ( $control.length ) setTimeout( () => $control[0].focus( { preventScroll: true } ), 400 );
    }

    if ( $input.length ) {
        $input.on( 'focus', () => { loadIndex().catch( () => {} ); } );
        $input.on( 'input', function () {
            const q = $( this ).val();
            if ( ! q.trim() ) { close(); return; }
            loadIndex().then( () => render( q ) ).catch( e => {
                $list.html( '<div class="aswp-search-empty">Search is unavailable: ' + escHtml( ( e && e.message ) || 'request failed' ) + '</div>' ).prop( 'hidden', false );
                place();
            } );
        } );
        $input.on( 'keydown', function ( e ) {
            if ( e.key === 'ArrowDown' ) { e.preventDefault(); setActive( active + 1 ); }
            else if ( e.key === 'ArrowUp' ) { e.preventDefault(); setActive( active - 1 ); }
            else if ( e.key === 'Enter' ) { e.preventDefault(); go( results[ active >= 0 ? active : 0 ] ); }
            else if ( e.key === 'Escape' ) { if ( $list.prop( 'hidden' ) ) $input.val( '' ).trigger( 'blur' ); else close(); }
        } );
        $list.on( 'mousedown', '.aswp-search-result', function ( e ) {
            e.preventDefault(); // keep focus in the box until the click lands
            go( results[ $( this ).data( 'i' ) ] );
        } );
        $input.on( 'blur', () => setTimeout( close, 150 ) );

        // "/" jumps to the search box from anywhere that is not a text field.
        $( document ).on( 'keydown', function ( e ) {
            if ( e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey ) return;
            const t = e.target;
            if ( t && ( /^(input|textarea|select)$/i.test( t.tagName ) || t.isContentEditable ) ) return;
            e.preventDefault();
            $input.trigger( 'focus' );
        } );
    }

    // Arriving from a search result on another page.
    if ( window.location.hash.indexOf( '#aswp-find=' ) === 0 ) {
        const label = decodeURIComponent( window.location.hash.slice( 11 ) );
        history.replaceState( null, '', window.location.pathname + window.location.search );
        // Give pages that render panels with JavaScript a moment.
        $( window ).on( 'load', () => setTimeout( () => findOnPage( label ), 250 ) );
    }

    // ── Small screens: the page list folds behind a "Menu" button ────────────
    $( '.aswp-sidebar__toggle' ).on( 'click', function () {
        const $side = $( this ).closest( '.aswp-sidebar' );
        const open  = ! $side.hasClass( 'aswp-sidebar--open' );
        $side.toggleClass( 'aswp-sidebar--open', open );
        $( this ).attr( 'aria-expanded', open ? 'true' : 'false' );
    } );

    // ── Accessible names ─────────────────────────────────────────────────────
    // Each toggle is a checkbox inside a <label> with no text; its name sat
    // in a sibling <strong>. Screen readers announced "checkbox", nothing
    // more, on about ninety settings.
    let uid = 0;
    function nameControls( root ) {
        $( root ).find( '.aswp-toggle input[type=checkbox]' ).each( function () {
            const $cb = $( this );
            if ( $cb.attr( 'aria-label' ) || $cb.attr( 'aria-labelledby' ) ) return;
            const $row   = $cb.closest( '.aswp-form-row' );
            const $title = $row.find( 'strong' ).first();
            if ( $title.length ) {
                const id = $title.attr( 'id' ) || 'aswp-name-' + ( ++uid );
                $title.attr( 'id', id );
                $cb.attr( 'aria-labelledby', id );
                const $desc = $row.find( '.aswp-desc' ).first();
                if ( $desc.length ) {
                    const did = $desc.attr( 'id' ) || 'aswp-desc-' + uid;
                    $desc.attr( 'id', did );
                    $cb.attr( 'aria-describedby', did );
                }
                return;
            }
            // Table rows (WAF rules, AI crawlers): the first cell names it.
            const first = $.trim( $cb.closest( 'tr' ).find( 'td' ).first().text() );
            if ( first ) $cb.attr( 'aria-label', first );
        } );
        // Fields with a visible label that is not tied to them.
        $( root ).find( '.aswp-form-row' ).each( function () {
            const $label = $( this ).children( 'label.aswp-label' ).first();
            const $field = $( this ).find( 'input:not([type=hidden]):not([type=checkbox]), select, textarea' ).first();
            if ( ! $label.length || ! $field.length || $label.attr( 'for' ) || $field.attr( 'aria-label' ) || $field.attr( 'aria-labelledby' ) ) return;
            const id = $label.attr( 'id' ) || 'aswp-name-' + ( ++uid );
            $label.attr( 'id', id );
            $field.attr( 'aria-labelledby', id );
        } );
    }
    nameControls( document );

    // ── Unsaved changes ──────────────────────────────────────────────────────
    // Most pages save with a button (several in a sidebar column), so a change
    // followed by a click on another page was silently thrown away.
    const SAVE_BUTTONS = '.aswp-save-settings-btn, #btn-save-waf-settings, #btn-save-session-settings, #btn-save-geoip-settings, #btn-save-cron-settings, #btn-save-allowlist, #btn-save-crawler-rules, #btn-save-rest-policies';
    const TRACKED      = '.aswp-setting-input, .aswp-crawler-toggle, #outbound-allowlist, #rest-policies-enabled, .aswp-2fa-role-checkbox';
    // Saves that cover the tracked fields. (The custom login URL has its own
    // Save, which does not touch the CAPTCHA and lockout fields beside it.)
    const RESETS       = /(?:^|&)action=aswp_save_(?:settings|outbound_allowlist|cron_settings|ai_crawler_rules|rest_policies)(?:&|$)/;
    // The GeoIP download saves the licence key and nothing else on the page.
    const SAVES_KEY    = /(?:^|&)action=aswp_download_geoip(?:&|$)/;
    const changed      = new Set();
    const fieldOf      = el => el.name || el.id || el.getAttribute( 'data-crawler-id' ) || 'field';
    let dirty = false;

    if ( $( SAVE_BUTTONS ).length ) {
        const $bar = $(
            '<div class="aswp-unsaved-bar" role="status" aria-live="polite" hidden>' +
                '<span>You have unsaved changes on this page.</span>' +
                '<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-unsaved-save">Save now</button>' +
                '<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-unsaved-discard">Discard</button>' +
            '</div>'
        ).appendTo( 'body' );

        $( document ).on( 'input change', TRACKED, function ( e ) {
            if ( e.isTrigger ) return;
            changed.add( fieldOf( this ) );
            dirty = true;
            $bar.prop( 'hidden', false );
        } );
        $bar.on( 'click', '.aswp-unsaved-save', () => $( SAVE_BUTTONS ).first().trigger( 'click' ) );
        $bar.on( 'click', '.aswp-unsaved-discard', () => { changed.clear(); dirty = false; location.reload(); } );

        $( document ).on( 'ajaxSuccess', function ( ev, xhr, settings ) {
            const data = typeof settings.data === 'string' ? settings.data : '';
            const res  = xhr && xhr.responseJSON;
            if ( ! res || ! res.success ) return;
            if ( RESETS.test( data ) ) {
                changed.clear();
            } else if ( SAVES_KEY.test( data ) ) {
                // Only that field is saved: other changes on the page are
                // still unsaved, and leaving must still warn about them.
                changed.delete( 'aswp_maxmind_license_key' );
            } else {
                return;
            }
            dirty = changed.size > 0;
            $bar.prop( 'hidden', ! dirty );
        } );

        window.addEventListener( 'beforeunload', function ( e ) {
            if ( ! dirty ) return;
            e.preventDefault();
            e.returnValue = '';
        } );
    }
} )( jQuery );

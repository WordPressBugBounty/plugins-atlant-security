(function(){
    'use strict';
    var cfg = window.aswp2faCfg || {};
    var btn = document.getElementById( 'aswp-resend-btn' );
    if ( ! btn ) return;

    btn.addEventListener( 'click', function() {
        btn.disabled = true;
        btn.textContent = 'Sending...';

        var fd = new FormData();
        fd.append( 'action', 'aswp_2fa_resend' );
        fd.append( 'token', cfg.token );
        fd.append( 'nonce', cfg.nonce );

        fetch( cfg.ajaxUrl, { method: 'POST', body: fd } )
            .then( function( r ) { return r.json(); } )
            .then( function( d ) {
                btn.textContent = d.success ? 'Code re-sent!' : 'Could not resend.';
                // Show the server's reason (for example the hourly limit on
                // code emails); it used to be dropped.
                if ( ! d.success && d.data && d.data.message ) {
                    var note = document.getElementById( 'aswp-resend-note' );
                    if ( ! note ) {
                        note = document.createElement( 'p' );
                        note.id = 'aswp-resend-note';
                        note.className = 'aswp-2fa-error';
                        btn.parentNode.insertBefore( note, btn.nextSibling );
                    }
                    note.textContent = d.data.message;
                }
                setTimeout( function() { btn.textContent = 'Resend code'; btn.disabled = false; }, 60000 );
            } )
            .catch( function() {
                btn.textContent = 'Error';
                setTimeout( function() { btn.textContent = 'Resend code'; btn.disabled = false; }, 5000 );
            } );
    } );
})();

/**
 * Atlant Security - 2FA Profile Page
 * Handles: TOTP setup, Email OTP setup, disable 2FA, recovery code regeneration
 */
/* global aswp2fa, jQuery */
( function ( $ ) {
    'use strict';

    // ── AJAX helper ──────────────────────────────────────────────────────────
    function ajax( action, data ) {
        data = data || {};
        data.action = action;
        data.nonce  = aswp2fa.nonce;
        return $.post( aswp2fa.ajax_url, data );
    }

    // ── Start Setup Button ───────────────────────────────────────────────────
    $( document ).on( 'click', '#aswp-2fa-start-setup', function () {
        var method = $( '#aswp-2fa-method-select' ).val();
        $( this ).hide();

        if ( method === 'totp' ) {
            $( '#aswp-totp-setup' ).show();
            $( '#aswp-email-setup' ).hide();
            // Auto-generate TOTP secret
            generateTOTP();
        } else {
            $( '#aswp-email-setup' ).show();
            $( '#aswp-totp-setup' ).hide();
        }
    } );

    // ── Method selector change ───────────────────────────────────────────────
    $( document ).on( 'change', '#aswp-2fa-method-select', function () {
        var method = $( this ).val();
        if ( $( '#aswp-totp-setup' ).is( ':visible' ) || $( '#aswp-email-setup' ).is( ':visible' ) ) {
            if ( method === 'totp' ) {
                $( '#aswp-totp-setup' ).show();
                $( '#aswp-email-setup' ).hide();
                // The QR is an inline <svg>, not an <img>, so the old `img`
                // check was always false and switching the method away and
                // back silently minted a NEW secret - invalidating a code the
                // user had already scanned. The secret <code> is present
                // after any successful generation, so test for that.
                if ( ! $( '#aswp-qr-container code' ).length ) generateTOTP();
            } else {
                $( '#aswp-email-setup' ).show();
                $( '#aswp-totp-setup' ).hide();
            }
        }
    } );

    // ── Generate TOTP Secret + QR Code ───────────────────────────────────────
    function generateTOTP() {
        $( '#aswp-qr-container' ).html( '<p>Generating…</p>' );
        ajax( 'aswp_2fa_generate_totp' ).done( function ( res ) {
            if ( res.success ) {
                var qrHtml = res.data.qr_svg
                    ? '<div style="border:4px solid #eee;border-radius:8px;margin-bottom:8px;display:inline-block;padding:4px;background:#fff">' + res.data.qr_svg + '</div>'
                    : '<p style="color:#856404">QR code unavailable. Enter the secret manually below.</p>';
                $( '#aswp-qr-container' ).html(
                    qrHtml + '<br>' +
                    '<code style="font-size:.85rem;word-break:break-all;user-select:all">' + res.data.secret + '</code>' +
                    '<p class="description" style="margin-top:6px">Can\'t scan? Enter this secret manually in your authenticator app.</p>'
                );
            } else {
                $( '#aswp-qr-container' ).html( '<p style="color:#c0392b">Error generating secret. Please try again.</p>' );
            }
        } ).fail( function ( xhr ) {
            var msg = 'Could not generate your setup code.';
            try {
                var r = JSON.parse( xhr.responseText );
                if ( r && r.data && r.data.message ) msg = r.data.message;
            } catch ( e ) {}
            // A left-open profile tab's nonce expires; reloading fixes that.
            $( '#aswp-qr-container' ).empty().append(
                $( '<p>' ).css( 'color', '#c0392b' ).text( msg + ' Reload the page and try again.' )
            );
        } );
    }

    // ── Verify TOTP ──────────────────────────────────────────────────────────
    $( document ).on( 'click', '#aswp-verify-totp', function () {
        var code = $( '#aswp-totp-code' ).val().trim();
        var $btn = $( this );
        if ( ! code || code.length < 6 ) {
            $( '#aswp-totp-result' ).html( '<p style="color:#c0392b">Enter the 6-digit code from your authenticator app.</p>' );
            return;
        }

        $btn.prop( 'disabled', true ).text( 'Verifying…' );
        ajax( 'aswp_2fa_verify_totp', { code: code } ).done( function ( res ) {
            if ( res.success ) {
                // The setup steps are done: replace them, so the buttons cannot
                // be used again now that 2FA is on.
                $( '#aswp-totp-setup' ).html(
                    '<div style="background:#d4edda;color:#155724;padding:12px;border-radius:6px">' +
                    '<strong>✓ ' + res.data.message + '</strong>' +
                    '</div>'
                );
                $( '#aswp-2fa-method-select' ).prop( 'disabled', true );
                // No timed reload here. Until 1.1.43 the page reloaded after 4
                // seconds, and the recovery codes were gone before anyone could
                // save them. It now reloads from the "I have saved these codes"
                // button (see showRecoveryCodes).
                showRecoveryCodes( res.data.recovery_codes );
            } else {
                $( '#aswp-totp-result' ).html( '<p style="color:#c0392b">' + ( res.data.message || 'Verification failed.' ) + '</p>' );
                $btn.prop( 'disabled', false ).text( 'Verify & Enable' );
            }
        } ).fail( function () {
            $( '#aswp-totp-result' ).html( '<p style="color:#c0392b">Request failed.</p>' );
            $btn.prop( 'disabled', false ).text( 'Verify & Enable' );
        } );
    } );

    // ── Send Test Email OTP ──────────────────────────────────────────────────
    $( document ).on( 'click', '#aswp-send-test-otp', function () {
        var $btn = $( this );
        $btn.prop( 'disabled', true ).text( 'Sending…' );
        ajax( 'aswp_2fa_send_email_otp' ).done( function ( res ) {
            if ( res.success ) {
                $btn.text( '✓ Code Sent!' );
                $( '#aswp-email-otp-code' ).show().focus();
                $( '#aswp-verify-email-otp' ).show();
            } else {
                $btn.prop( 'disabled', false ).text( 'Send Test Code' );
            }
        } ).fail( function () {
            $btn.prop( 'disabled', false ).text( 'Send Test Code' );
        } );
    } );

    // ── Verify Email OTP ─────────────────────────────────────────────────────
    $( document ).on( 'click', '#aswp-verify-email-otp', function () {
        var code = $( '#aswp-email-otp-code' ).val().trim();
        var $btn = $( this );
        if ( ! code || code.length < 6 ) {
            alert( 'Enter the 6-digit code from your email.' );
            return;
        }

        $btn.prop( 'disabled', true ).text( 'Verifying…' );
        ajax( 'aswp_2fa_enable_email', { code: code } ).done( function ( res ) {
            if ( res.success ) {
                $( '#aswp-email-setup' ).html(
                    '<div style="background:#d4edda;color:#155724;padding:12px;border-radius:6px">' +
                    '<strong>✓ ' + res.data.message + '</strong>' +
                    '</div>'
                );
                $( '#aswp-2fa-method-select' ).prop( 'disabled', true );
                // No timed reload: see the TOTP handler above.
                showRecoveryCodes( res.data.recovery_codes );
            } else {
                alert( res.data.message || 'Verification failed.' );
                $btn.prop( 'disabled', false ).text( 'Verify & Enable' );
            }
        } ).fail( function () {
            $btn.prop( 'disabled', false ).text( 'Verify & Enable' );
        } );
    } );

    // ── Disable 2FA ──────────────────────────────────────────────────────────
    // The server requires (a) a dedicated nonce and (b) a current 2FA code or
    // recovery code as re-authentication. Sending neither is why this button
    // used to do nothing.
    $( document ).on( 'click', '#aswp-disable-2fa', function () {
        var $btn = $( this );
        var code = ( $( '#aswp-disable-2fa-code' ).val() || '' ).trim();
        if ( ! code ) {
            alert( 'Enter a current code from your authenticator app or email, or one of your recovery codes, to confirm.' );
            $( '#aswp-disable-2fa-code' ).focus();
            return;
        }
        if ( ! confirm( 'Disable two-factor authentication? You will only need your password to log in.' ) ) return;

        $btn.prop( 'disabled', true ).text( 'Disabling…' );
        $.post( aswp2fa.ajax_url, {
            action: 'aswp_2fa_disable',
            nonce:  aswp2fa.disable_nonce,
            code:   code
        } ).done( function ( res ) {
            if ( res.success ) {
                location.reload();
            } else {
                alert( ( res.data && res.data.message ) || 'Error disabling 2FA.' );
                $btn.prop( 'disabled', false ).text( 'Disable 2FA' );
            }
        } ).fail( function ( xhr ) {
            var msg = 'Request failed';
            try {
                var r = JSON.parse( xhr.responseText );
                if ( r && r.data && r.data.message ) msg = r.data.message;
            } catch ( e ) {}
            alert( msg + '. Reload the page and try again.' );
            $btn.prop( 'disabled', false ).text( 'Disable 2FA' );
        } );
    } );

    // ── Regenerate Recovery Codes ─────────────────────────────────────────────
    // Since 1.1.43 the server asks for a current code here, as it does for
    // "Disable 2FA": new recovery codes can turn 2FA off, so the logged-in
    // session alone must not be enough to get them.
    $( document ).on( 'click', '#aswp-regen-codes', function () {
        var $btn = $( this );
        var code = ( $( '#aswp-regen-codes-code' ).val() || '' ).trim();
        if ( ! code ) {
            alert( 'Enter a current code from your authenticator app or email, or one of your recovery codes, to confirm.' );
            $( '#aswp-regen-codes-code' ).focus();
            return;
        }
        if ( ! confirm( 'Generate new recovery codes? Your old codes will stop working.' ) ) return;

        $btn.prop( 'disabled', true ).text( 'Generating…' );
        ajax( 'aswp_2fa_regen_codes', { current_code: code } ).done( function ( res ) {
            if ( res.success ) {
                $( '#aswp-regen-codes-code' ).val( '' );
                showRecoveryCodes( res.data.recovery_codes );
            } else {
                alert( ( res.data && res.data.message ) || 'Error.' );
            }
            $btn.prop( 'disabled', false ).text( 'Regenerate Recovery Codes' );
        } ).fail( function () {
            alert( 'Request failed. Reload the page and try again.' );
            $btn.prop( 'disabled', false ).text( 'Regenerate Recovery Codes' );
        } );
    } );

    // ── Email me a code (email method, 2FA already on) ───────────────────────
    // Codes are otherwise only emailed at login, so an email-code user had no
    // current code to type into the two confirmation fields on this page.
    $( document ).on( 'click', '#aswp-email-current-code', function () {
        var $btn = $( this );
        var $out = $( '#aswp-email-current-code-result' );
        $btn.prop( 'disabled', true );
        ajax( 'aswp_2fa_send_email_otp' ).done( function ( res ) {
            $out.text( res.success
                ? 'Code sent. Check your email; it works for 10 minutes.'
                : ( ( res.data && res.data.message ) || 'The code could not be sent.' ) );
            $btn.prop( 'disabled', false );
        } ).fail( function () {
            $out.text( 'Request failed. Reload the page and try again.' );
            $btn.prop( 'disabled', false );
        } );
    } );

    // ── Approve a changed email address for backup codes (1.1.45) ──────────
    $( document ).on( 'click', '#aswp-approve-backup-email', function () {
        var $btn = $( this );
        var $out = $( '#aswp-approve-backup-email-result' );
        $btn.prop( 'disabled', true );
        ajax( 'aswp_2fa_approve_backup_email', { code: $( '#aswp-approve-backup-email-code' ).val() } ).done( function ( res ) {
            $out.text( ( res.data && res.data.message ) || ( res.success ? 'Approved.' : 'Not approved.' ) );
            $btn.prop( 'disabled', !! res.success );
        } ).fail( function () {
            $out.text( 'Request failed. Reload the page and try again.' );
            $btn.prop( 'disabled', false );
        } );
    } );

    // ── Show Recovery Codes ──────────────────────────────────────────────────
    function showRecoveryCodes( codes ) {
        if ( ! codes || ! codes.length ) return;

        var html = '<div style="background:#fff3cd;color:#856404;padding:16px;border-radius:8px;margin-top:16px;border:1px solid #ffc107">' +
            '<strong>⚠️ Save your recovery codes!</strong>' +
            '<p style="font-size:.85rem;margin:8px 0">Store these in a safe place. Each code can only be used once. You won\'t see them again.</p>' +
            '<div style="background:#fff;padding:12px;border-radius:6px;font-family:monospace;font-size:.9rem;line-height:1.8;columns:2;column-gap:24px;border:1px solid #eee">';

        codes.forEach( function ( code ) {
            html += '<div>' + code + '</div>';
        } );

        html += '</div>' +
            '<button type="button" class="button" id="aswp-copy-codes" style="margin-top:10px">📋 Copy All Codes</button> ' +
            '<button type="button" class="button button-primary" id="aswp-codes-saved" style="margin-top:10px">I have saved these codes</button>' +
            '</div>';

        $( '#aswp-recovery-codes-display' ).html( html ).show();

        // The codes cannot be shown a second time, so ask before the page is
        // left by any other route (a link, "Update Profile") while they are up.
        $( window ).off( 'beforeunload.aswpCodes' ).on( 'beforeunload.aswpCodes', function () {
            return 'Your recovery codes are still on the screen and will not be shown again.';
        } );

        // Copy functionality
        $( '#aswp-copy-codes' ).on( 'click', function () {
            var text = codes.join( '\n' );
            if ( navigator.clipboard ) {
                navigator.clipboard.writeText( text ).then( function () {
                    $( '#aswp-copy-codes' ).text( '✅ Copied!' );
                    setTimeout( function () { $( '#aswp-copy-codes' ).text( '📋 Copy All Codes' ); }, 2000 );
                } );
            } else {
                var el = document.createElement( 'textarea' );
                el.value = text;
                document.body.appendChild( el );
                el.select();
                document.execCommand( 'copy' );
                document.body.removeChild( el );
                $( '#aswp-copy-codes' ).text( '✅ Copied!' );
                setTimeout( function () { $( '#aswp-copy-codes' ).text( '📋 Copy All Codes' ); }, 2000 );
            }
        } );
    }

    // ── "I have saved these codes" ───────────────────────────────────────────
    // The only thing that reloads the page after the codes are shown; the
    // reload also brings the profile section up to date.
    $( document ).on( 'click', '#aswp-codes-saved', function () {
        $( window ).off( 'beforeunload.aswpCodes' );
        location.reload();
    } );

    // ── Allow Enter key on code inputs ───────────────────────────────────────
    // These fields sit inside the profile form: without this, Enter submits
    // the whole profile instead of the code.
    $( document ).on( 'keydown', '#aswp-regen-codes-code', function ( e ) {
        if ( e.key === 'Enter' ) {
            e.preventDefault();
            $( '#aswp-regen-codes' ).trigger( 'click' );
        }
    } );

    $( document ).on( 'keydown', '#aswp-disable-2fa-code', function ( e ) {
        if ( e.key === 'Enter' ) {
            e.preventDefault();
            $( '#aswp-disable-2fa' ).trigger( 'click' );
        }
    } );

    $( document ).on( 'keydown', '#aswp-totp-code', function ( e ) {
        if ( e.key === 'Enter' ) {
            e.preventDefault();
            $( '#aswp-verify-totp' ).trigger( 'click' );
        }
    } );

    $( document ).on( 'keydown', '#aswp-email-otp-code', function ( e ) {
        if ( e.key === 'Enter' ) {
            e.preventDefault();
            $( '#aswp-verify-email-otp' ).trigger( 'click' );
        }
    } );

} )( jQuery );

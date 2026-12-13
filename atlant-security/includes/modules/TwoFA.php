<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Two-Factor Authentication
 * Supports: TOTP (Google Authenticator), Email OTP, Recovery Codes
 */
class TwoFA {

    /** Guard flag to prevent wp_login hook from re-entering after 2FA completion. */
    private static bool $completing_2fa = false;

    /**
     * Session tokens WordPress minted during THIS request, keyed by user ID.
     * Captured as each auth cookie is generated, so on_login() can revoke the
     * exact session a password-only login created. @see revoke_password_session()
     *
     * @var array<int, array<string, true>>
     */
    private static array $minted_tokens = [];

    /**
     * Users WordPress accepted an application password for during THIS
     * request, keyed by user ID. @see block_password_api_logins()
     *
     * @var array<int, true>
     */
    private static array $app_password_users = [];

    /** True when the last send_email_otp() sent nothing because of the hourly limit. */
    private static bool $email_capped = false;

    public static function init(): void {
        // Record every session token as WordPress creates it. wp_signon()
        // mints the session and queues its cookies BEFORE wp_login fires, so
        // this is the only point at which the token is known for certain.
        add_action( 'set_auth_cookie',      [ __CLASS__, 'capture_minted_token' ], 10, 6 );
        add_action( 'set_logged_in_cookie', [ __CLASS__, 'capture_minted_token' ], 10, 6 );

        // Intercept login after the password is verified. Priority 0 so the
        // challenge runs before anything else on wp_login can act on the
        // password-only session - session-limit enforcement evicting the
        // real user's other sessions, or the brute-force counter being reset
        // by someone who has the password but not the second factor.
        add_action( 'wp_login',           [ __CLASS__, 'on_login' ], 0, 2 );

        // XML-RPC never reaches wp_login, so the challenge above cannot run
        // there. Refuse a bare password for 2FA accounts on API logins.
        add_filter( 'authenticate',       [ __CLASS__, 'block_password_api_logins' ], 50, 3 );
        add_action( 'application_password_did_authenticate', [ __CLASS__, 'note_application_password_user' ], 10, 2 );
        add_action( 'login_form_aswp2fa', [ __CLASS__, 'handle_2fa_form' ] );

        // Force 2FA enrollment for users whose role requires it.
        add_action( 'admin_init',        [ __CLASS__, 'enforce_enrollment' ], 0 );
        add_action( 'admin_notices',     [ __CLASS__, 'enrollment_notice' ] );

        // An enrollment-pending user keeps a session (so they can reach
        // profile.php to set up 2FA), but that session must NOT be usable to
        // bypass 2FA via the REST API or XML-RPC until they actually enroll.
        add_filter( 'rest_authentication_errors', [ __CLASS__, 'block_pending_enrollment_rest' ], 9 );
        add_filter( 'xmlrpc_enabled',             [ __CLASS__, 'block_pending_enrollment_xmlrpc' ] );

        // User profile: setup 2FA
        add_action( 'show_user_profile',    [ __CLASS__, 'profile_section' ] );
        add_action( 'edit_user_profile',    [ __CLASS__, 'profile_section' ] );
        add_action( 'personal_options_update',  [ __CLASS__, 'save_profile' ] );
        add_action( 'edit_user_profile_update', [ __CLASS__, 'save_profile' ] );

        // The email backup is held back after an address change.
        add_action( 'profile_update', [ __CLASS__, 'note_email_change' ], 10, 3 );

        // Enqueue 2FA profile script on user profile pages
        add_action( 'admin_enqueue_scripts', [ __CLASS__, 'enqueue_profile_script' ] );

        // AJAX
        add_action( 'wp_ajax_aswp_2fa_verify_totp',    [ __CLASS__, 'ajax_verify_totp'   ] );
        add_action( 'wp_ajax_aswp_2fa_generate_totp',   [ __CLASS__, 'ajax_generate_totp' ] );
        add_action( 'wp_ajax_aswp_2fa_send_email_otp',  [ __CLASS__, 'ajax_send_email_otp'] );
        add_action( 'wp_ajax_aswp_2fa_disable',         [ __CLASS__, 'ajax_disable_2fa'   ] );
        add_action( 'wp_ajax_aswp_2fa_enable_email',    [ __CLASS__, 'ajax_enable_email'  ] );
        add_action( 'wp_ajax_aswp_2fa_regen_codes',     [ __CLASS__, 'ajax_regen_codes'   ] );
        add_action( 'wp_ajax_aswp_2fa_approve_backup_email', [ __CLASS__, 'ajax_approve_backup_email' ] );
        add_action( 'wp_ajax_nopriv_aswp_2fa_validate', [ __CLASS__, 'ajax_validate_2fa'  ] );
        add_action( 'wp_ajax_nopriv_aswp_2fa_resend',   [ __CLASS__, 'ajax_resend_otp'   ] );
    }

    // ── After password login - check if 2FA is required ───────────────────────
    public static function on_login( $user_login, $user = null ): void {
        // Prevent re-entry when do_action('wp_login') is called after 2FA completion
        if ( self::$completing_2fa ) return;

        // Older/social-login plugins still fire do_action( 'wp_login', $login )
        // with a single argument; a typed \WP_User parameter made that a fatal.
        if ( ! $user instanceof \WP_User ) {
            $user = is_scalar( $user_login ) ? get_user_by( 'login', (string) $user_login ) : false;
            if ( ! $user ) return;
        }

        $role_requires_2fa = self::role_requires_2fa( $user );
        $user_has_2fa      = self::user_has_2fa( $user->ID );

        if ( ! $user_has_2fa && ! $role_requires_2fa ) {
            return; // No second factor and none required: an ordinary login.
        }

        if ( ! $user_has_2fa ) {
            // ENROLLMENT REQUIRED. The user must set up 2FA, but the only place
            // to do that is profile.php - which needs a live session. The old
            // code destroyed the session here and bounced the user to the 2FA
            // CODE form, which they could never pass (no secret exists) and
            // which offered no path to enroll: a hard lockout of every
            // un-enrolled user the moment an admin turned on "require 2FA".
            //
            // Instead, let them keep the session so enforce_enrollment() (on
            // admin_init) can confine them to profile.php to set up 2FA. The
            // REST API and XML-RPC are gated for enrollment-pending users
            // (block_pending_enrollment_rest / _xmlrpc) so the session cannot
            // be used to bypass 2FA through those channels - which is the
            // exposure the session-destroy was meant to prevent.
            update_user_meta( $user->ID, 'aswp_2fa_enrollment_required', 1 );
            return;
        }

        // The user HAS a second factor, so they are always challenged -
        // whether or not their role requires 2FA and whether or not the
        // site-wide requirement switch is on. That switch decides who must
        // ENROL; it never meant that someone who did enrol could skip the
        // code. Previously this returned early unless the role required 2FA,
        // so anyone who set 2FA up voluntarily was logged in on a password
        // alone, while believing their account was protected.
        self::revoke_password_session( $user );

        // ── Challenge token + per-token HMAC nonce ──────────────────────────
        // We CANNOT use wp_create_nonce here. wp_create_nonce binds the
        // current user id into the nonce, but at this point the auth cookie
        // is gone - `get_current_user_id()` returns 0. The 2FA submission
        // (via wp-login.php) will also see user-id 0, so the WP nonce will
        // verify successfully - but it will verify for ANY pending 2FA
        // session, not just this one (cross-user replay). We replace it with
        // an HMAC bound to the token + a server salt so each pending-2FA
        // record carries its own unforgeable, non-reusable key.
        $token  = wp_generate_password( 32, false );
        $nonce  = hash_hmac( 'sha256', 'aswp_2fa_challenge|' . $token, wp_salt( 'auth' ) );
        set_transient( 'aswp_2fa_pending_' . $token, [
            'user_id'    => $user->ID,
            'login'      => $user_login,
            'ip'         => \FortressWP\RequestLogger::get_real_ip(),
            'created'    => time(),
            'nonce'      => $nonce,
            // Only enrolled users reach this point; kept so a challenge
            // created by an older version mid-update is still read the same.
            'enrollment' => false,
            'attempts'   => 0,
            'resends'    => 0,
            'last_resend' => 0,
        ], 300 ); // 5 min TTL

        // Redirect to 2FA challenge page
        $redirect = add_query_arg( [
            'action' => 'aswp2fa',
            'token'  => $token,
        ], wp_login_url() );

        wp_safe_redirect( $redirect );
        exit;
    }

    /**
     * Record a session token as WordPress generates it.
     *
     * Hooked to set_auth_cookie and set_logged_in_cookie, which receive the
     * token as their sixth argument (WordPress 4.9+). Falls back to parsing it
     * out of the cookie value in case a caller fires the action without it.
     */
    public static function capture_minted_token( $cookie = '', $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ): void {
        $user_id = (int) $user_id;
        if ( $user_id <= 0 ) {
            return;
        }

        $token = is_string( $token ) ? $token : '';
        if ( '' === $token && is_string( $cookie ) && '' !== $cookie ) {
            $parsed = wp_parse_auth_cookie( $cookie, is_string( $scheme ) ? $scheme : '' );
            $token  = is_array( $parsed ) && isset( $parsed['token'] ) ? (string) $parsed['token'] : '';
        }

        if ( '' !== $token ) {
            self::$minted_tokens[ $user_id ][ $token ] = true;
        }
    }

    /**
     * Revoke the session a password-only login just created, server-side.
     *
     * Reported by the WordPress.org automated security review against 1.1.34:
     * wp_signon() creates the session token and queues its Set-Cookie headers
     * BEFORE wp_login fires. The previous code then called
     * wp_destroy_current_session(), which reads the token from the INCOMING
     * request cookie - on a fresh login that is absent, or belongs to an older
     * session - so the session just created was never touched. The
     * wp_clear_auth_cookie() that followed only appended later, expiring
     * Set-Cookie headers. A client that kept the first headers could replay
     * them and be fully logged in with nothing but the password.
     *
     * Destroying the token itself is what closes it: wp_validate_auth_cookie()
     * checks the token against the stored sessions, so once it is gone the
     * leaked cookies are worthless however they are replayed.
     */
    private static function revoke_password_session( \WP_User $user ): void {
        $manager = \WP_Session_Tokens::get_instance( $user->ID );
        foreach ( array_keys( self::$minted_tokens[ $user->ID ] ?? [] ) as $token ) {
            $manager->destroy( $token );
        }
        unset( self::$minted_tokens[ $user->ID ] );

        // The incoming-cookie session (a re-login from a browser that still
        // holds one), the cookies themselves, and the in-memory user for the
        // remainder of this request.
        wp_destroy_current_session();
        wp_clear_auth_cookie();
        wp_set_current_user( 0 );
    }

    /**
     * Constant-time comparison for the per-token HMAC nonce.
     * Replaces wp_verify_nonce() which is bound to the current user id -
     * useless at this point in the flow because the user has been logged
     * out before the 2FA challenge.
     */
    private static function verify_challenge_nonce( string $submitted, string $stored ): bool {
        if ( '' === $submitted || '' === $stored ) {
            return false;
        }
        return hash_equals( $stored, $submitted );
    }

    // ── Handle the 2FA form display + submission ───────────────────────────────
    public static function handle_2fa_form(): void {
        $token = isset( $_GET['token'] ) ? sanitize_text_field( wp_unslash( $_GET['token'] ) ) : '';
        $data  = get_transient( 'aswp_2fa_pending_' . $token );

        if ( ! $data ) {
            wp_safe_redirect( wp_login_url() );
            exit;
        }

        $user = get_user_by( 'id', $data['user_id'] );
        if ( ! $user ) {
            // Account deleted/disabled during the challenge window - drop the
            // pending token and go back to the login page instead of fataling
            // (show_2fa_page() and on_login() are typed \WP_User).
            delete_transient( 'aswp_2fa_pending_' . $token );
            wp_safe_redirect( wp_login_url() );
            exit;
        }
        $method = get_user_meta( $data['user_id'], 'aswp_2fa_method', true ) ?: 'totp';

        // Which way through the page the user chose: their own method (''),
        // a recovery code, or (authenticator users, when the administrator
        // allows it) a code by email. It only changes what the page says:
        // every submitted code is checked against everything that may pass.
        $use = isset( $_GET['use'] ) ? sanitize_key( wp_unslash( $_GET['use'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only chooses which explanation the page shows; checked against a fixed list below
        if ( ! in_array( $use, [ 'recovery', 'email' ], true )
            || ( 'email' === $use && ! self::email_backup_allowed( (int) $data['user_id'] ) ) ) {
            $use = '';
        }
        $is_submit = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD']; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with a constant only

        // "Email me a code" on the email-backup page. Sent only on this
        // explicit request, never when a page is displayed, and handled
        // before the code check so that asking is not counted as a wrong code.
        if ( $is_submit && isset( $_POST['aswp_2fa_send_email'] ) ) {
            check_admin_referer( 'aswp_2fa_' . $token );
            if ( ! self::email_backup_allowed( (int) $data['user_id'] ) ) {
                self::show_2fa_page( $token, $method, $user );
                exit;
            }
            $send_error = self::request_email_code( $token, $data );
            self::show_2fa_page( $token, $method, $user, $send_error, 'email', '' === $send_error );
            exit;
        }

        // Auto-send email OTP if method is email (with cooldown to prevent flooding).
        // Only when the page is displayed, never on the request that submits
        // a code: until 1.1.43 this also ran on the POST, so a code typed more
        // than 60 seconds after the page loaded (the cooldown) had just been
        // replaced by a new one and was refused as invalid.
        $otp_error = '';
        if ( $method === 'email' && isset( $_GET['action'] ) && ! $is_submit && 'recovery' !== $use && empty( $_GET['nosend'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- nosend can only stop an email from being sent
            $otp_key = 'aswp_otp_cooldown_' . $data['user_id'];
            if ( ! get_transient( $otp_key ) ) {
                if ( ! self::send_email_otp( $data['user_id'] ) ) {
                    $otp_error = self::$email_capped
                        ? self::email_cap_message()
                        : 'We could not send your login code - this site\'s outgoing email failed. Use one of your recovery codes below, or ask an administrator to check the site\'s email (SMTP) configuration.';
                }
                set_transient( $otp_key, 1, 60 );
            }
        }

        // Process submitted code
        if ( isset( $_SERVER['REQUEST_METHOD'] ) && $_SERVER['REQUEST_METHOD'] === 'POST' ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated -- simple string comparison, no sanitization needed
            check_admin_referer( 'aswp_2fa_' . $token );
            $code = isset( $_POST['aswp_2fa_code'] ) ? sanitize_text_field( wp_unslash( $_POST['aswp_2fa_code'] ) ) : '';

            // Per-user limit across all challenges. Once it is reached the code
            // is not even checked, so further guesses learn nothing.
            $attempt = self::claim_2fa_attempt( (int) $data['user_id'] );
            if ( 0 === $attempt ) {
                self::show_2fa_page( $token, $method, $user, self::locked_message(), $use );
                exit;
            }

            $passed = self::verify_login_code( (int) $data['user_id'], $code );

            if ( '' !== $passed ) {
                delete_transient( 'aswp_2fa_pending_' . $token );
                self::clear_2fa_attempts( (int) $data['user_id'] );
                self::audit_backup_login( (int) $data['user_id'], $passed );

                // Fully log the user in - set guard to prevent on_login re-entry
                self::$completing_2fa = true;
                wp_set_current_user( $data['user_id'] );
                wp_set_auth_cookie( $data['user_id'], false );
                do_action( 'wp_login', $data['login'], $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- triggering WP core hook
                self::$completing_2fa = false;

                $redirect = admin_url();
                wp_safe_redirect( $redirect );
                exit;
            }

            // Logged before the per-challenge limit below, which can redirect.
            $user_locked = $attempt >= self::MAX_USER_2FA_ATTEMPTS;
            if ( $user_locked ) {
                self::log_2fa_lockout( (int) $data['user_id'] );
            }

            // Rate limit: enforce max attempts on form POST path
            $attempts = (int) ( $data['attempts'] ?? 0 ) + 1;
            $data['attempts'] = $attempts;
            $remaining = 300 - ( time() - (int) ( $data['created'] ?? time() ) );
            if ( $remaining <= 0 || $attempts >= self::MAX_2FA_ATTEMPTS ) {
                delete_transient( 'aswp_2fa_pending_' . $token );
                if ( $attempts >= self::MAX_2FA_ATTEMPTS ) {
                    wp_safe_redirect( wp_login_url() );
                    exit;
                }
            } else {
                set_transient( 'aswp_2fa_pending_' . $token, $data, $remaining );
            }

            // Failed 2FA attempt
            self::show_2fa_page( $token, $method, $user, $user_locked ? self::locked_message() : 'Invalid code. Please try again.', $use );
            exit;
        }

        self::show_2fa_page( $token, $method, $user, $otp_error, $use );
        exit;
    }

    /**
     * May this user get a login code by email although their method is the
     * authenticator app? Only when the administrator switched on "Email code
     * as a backup" (off by default: it lets whoever controls the mailbox
     * stand in for the phone, and a password can be reset by email too).
     */
    public static function email_backup_allowed( int $user_id ): bool {
        $method = (string) get_user_meta( $user_id, 'aswp_2fa_method', true );
        if ( ( '' !== $method && 'totp' !== $method ) || ! get_option( 'aswp_twofa_email_backup', false ) ) {
            return false;
        }
        // Only to the address the user approved for it. A stolen logged-in
        // session can change the account's address (WordPress mails the
        // confirmation link to the NEW one); the backup would then send
        // every code to whoever stole it. A hold that ended by time, or at
        // the owner's next ordinary login, could be outlived by that session
        // (review of 1.1.45), so a new address needs an explicit approval
        // with the app or a recovery code (ajax_approve_backup_email()).
        $user = get_user_by( 'id', $user_id );
        if ( ! $user ) {
            return false;
        }
        $approved = (string) get_user_meta( $user_id, self::BACKUP_EMAIL_META, true );
        // None stored yet: the account's address as it is. Every change from
        // 1.1.45 on stores the address it replaced first (note_email_change),
        // so a changed address is never approved by default.
        return '' === $approved || self::same_email( $approved, (string) $user->user_email );
    }

    /** User meta: the email address the backup may send codes to. */
    private const BACKUP_EMAIL_META = 'aswp_2fa_backup_email';

    private static function same_email( string $a, string $b ): bool {
        return '' !== trim( $a ) && 0 === strcasecmp( trim( $a ), trim( $b ) );
    }

    /**
     * After a pass with the app or a recovery code: store the account's
     * address as the approved one if none is stored yet, so a later change
     * made where profile_update does not fire (a direct database write) is
     * caught too. Never replaces a stored address: that takes an explicit
     * approval, or an owner's ordinary login would approve a thief's address.
     */
    private static function remember_backup_email( int $user_id ): void {
        if ( '' !== (string) get_user_meta( $user_id, self::BACKUP_EMAIL_META, true ) ) {
            return;
        }
        $user = get_user_by( 'id', $user_id );
        if ( $user && '' !== trim( (string) $user->user_email ) ) {
            update_user_meta( $user_id, self::BACKUP_EMAIL_META, (string) $user->user_email );
        }
    }

    /**
     * `profile_update`: when an account's email address changes and no
     * approved backup address is stored yet, store the one it replaced, so
     * that the new address must be approved before backup codes go there.
     *
     * @param int|mixed $user_id
     * @param mixed     $old_user_data The user as it was before the save.
     * @param mixed     $userdata      The values saved (WordPress 5.8+).
     */
    public static function note_email_change( $user_id = 0, $old_user_data = null, $userdata = null ): void {
        $user_id = is_numeric( $user_id ) ? (int) $user_id : 0;
        if ( $user_id <= 0 || ! $old_user_data instanceof \WP_User ) {
            return;
        }
        // The saved values when given, so a stale user cache cannot hide the
        // change; otherwise the user as read back.
        if ( is_array( $userdata ) && isset( $userdata['user_email'] ) && is_scalar( $userdata['user_email'] ) ) {
            $new = (string) $userdata['user_email'];
        } else {
            $user = get_user_by( 'id', $user_id );
            $new  = $user ? (string) $user->user_email : '';
        }
        $old = (string) $old_user_data->user_email;
        if ( self::same_email( $new, $old ) || '' === trim( $old ) ) {
            return;
        }
        if ( '' === (string) get_user_meta( $user_id, self::BACKUP_EMAIL_META, true ) ) {
            update_user_meta( $user_id, self::BACKUP_EMAIL_META, $old );
        }
    }

    /**
     * Profile page: approve the account's current address for backup codes.
     * Takes an app code or a recovery code, never an emailed one (an emailed
     * code would go to the very address being approved).
     */
    public static function ajax_approve_backup_email(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();
        $user    = get_user_by( 'id', $user_id );
        if ( ! $user || 'totp' !== (string) get_user_meta( $user_id, 'aswp_2fa_method', true ) ) {
            wp_send_json_error( [ 'message' => 'This account does not use an authenticator app.' ] );
        }
        $code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
        if ( '' === $code ) {
            wp_send_json_error( [ 'message' => 'Enter a code from your authenticator app, or a recovery code.' ] );
        }

        $attempt = self::claim_2fa_attempt( $user_id );
        if ( 0 === $attempt ) {
            wp_send_json_error( [ 'message' => self::locked_message() ] );
        }
        if ( ! self::verify_totp( $user_id, $code ) && ! self::verify_recovery_code( $user_id, $code ) ) {
            if ( $attempt >= self::MAX_USER_2FA_ATTEMPTS ) {
                self::log_2fa_lockout( $user_id );
                wp_send_json_error( [ 'message' => self::locked_message() ] );
            }
            wp_send_json_error( [ 'message' => 'Invalid code - the address was NOT approved. Use your authenticator app or a recovery code (not an emailed code).' ] );
        }
        self::clear_2fa_attempts( $user_id );

        update_user_meta( $user_id, self::BACKUP_EMAIL_META, (string) $user->user_email );
        self::audit( $user_id, '2fa_backup_email_approved', sprintf( 'Address approved for emailed backup codes: %s.', (string) $user->user_email ) );
        wp_send_json_success( [ 'message' => 'Approved. Backup codes now go to ' . (string) $user->user_email . '.' ] );
    }

    /** Does an emailed code count at login for this user (their method, or the backup)? */
    private static function email_code_counts( int $user_id ): bool {
        return 'email' === (string) get_user_meta( $user_id, 'aswp_2fa_method', true ) || self::email_backup_allowed( $user_id );
    }

    /**
     * Check a code typed at the LOGIN challenge (the page and its AJAX twin,
     * which used to carry separate copies of this). Profile re-authentication
     * (check_current_code) accepts the same factors, so that someone who lost
     * their phone and logged in by email can set up a new one.
     *
     * @return string Which factor passed: 'totp', 'email', 'email_backup',
     *                'recovery', or '' for none.
     */
    private static function verify_login_code( int $user_id, string $code ): string {
        $method = (string) get_user_meta( $user_id, 'aswp_2fa_method', true ) ?: 'totp';
        if ( 'email' === $method ) {
            if ( self::verify_email_otp( $user_id, $code ) ) {
                return 'email';
            }
        } else {
            if ( self::verify_totp( $user_id, $code ) ) {
                self::remember_backup_email( $user_id );
                return 'totp';
            }
            if ( self::email_backup_allowed( $user_id ) && self::verify_email_otp( $user_id, $code ) ) {
                return 'email_backup';
            }
        }
        if ( self::verify_recovery_code( $user_id, $code ) ) {
            self::remember_backup_email( $user_id );
            return 'recovery';
        }
        return '';
    }

    /** Audit-log a login that did not use the account's own second factor. */
    private static function audit_backup_login( int $user_id, string $passed ): void {
        if ( 'recovery' === $passed ) {
            $left = count( (array) get_user_meta( $user_id, 'aswp_recovery_codes', true ) );
            self::audit( $user_id, '2fa_login_recovery', sprintf( 'Two-factor login with a recovery code (%d left).', $left ) );
        } elseif ( 'email_backup' === $passed ) {
            self::audit( $user_id, '2fa_login_email_backup', 'Two-factor login with an emailed code instead of the authenticator app.' );
        }
    }

    /**
     * Email a login code for a pending challenge, within the challenge's
     * limits (one a minute, MAX_RESENDS in all) and the per-user hourly one
     * (send_email_otp). Shared by "Resend code" (AJAX) and the email-backup
     * page's "Email me a code" (a form, so it needs no script).
     *
     * @return string '' when a code was sent, otherwise why not.
     */
    private static function request_email_code( string $token, array $data ): string {
        if ( ! self::email_code_counts( (int) $data['user_id'] ) ) {
            // Until 1.1.45 "Resend code" mailed a code to any pending
            // challenge, also to authenticator users for whom it was useless.
            return 'Codes by email are not available for this account.';
        }

        $last_resend = (int) ( $data['last_resend'] ?? 0 );
        if ( ( time() - $last_resend ) < self::RESEND_COOLDOWN ) {
            return 'A code was emailed less than a minute ago. Please wait before requesting another one.';
        }
        $resends = (int) ( $data['resends'] ?? 0 );
        if ( $resends >= self::MAX_RESENDS ) {
            return 'Maximum resend limit reached. Please log in again.';
        }

        // Update counters - preserve original TTL deadline
        $data['resends']     = $resends + 1;
        $data['last_resend'] = time();
        $remaining = 300 - ( time() - (int) ( $data['created'] ?? time() ) );
        if ( $remaining <= 0 ) {
            delete_transient( 'aswp_2fa_pending_' . $token );
            return 'Session expired.';
        }
        set_transient( 'aswp_2fa_pending_' . $token, $data, $remaining );

        if ( ! self::send_email_otp( (int) $data['user_id'] ) ) {
            return self::$email_capped
                ? self::email_cap_message()
                : 'The code could not be sent - the site\'s outgoing email failed. Use a recovery code, or ask an administrator to check email delivery.';
        }
        return '';
    }

    /**
     * The code page. $use is the way through it the user picked: '' (their
     * own method), 'recovery', or 'email' (the email backup of an
     * authenticator user; the caller has checked it is allowed). $sent says
     * an email-backup code was just sent.
     */
    private static function show_2fa_page( string $token, string $method, \WP_User $user, string $error = '', string $use = '', bool $sent = false ): void {
        $form_nonce    = wp_create_nonce( 'aswp_2fa_' . $token );
        $data          = get_transient( 'aswp_2fa_pending_' . $token );
        $challenge_nonce = isset( $data['nonce'] ) ? $data['nonce'] : '';
        $email   = obfuscate_email( $user->user_email );
        if ( 'recovery' === $use ) {
            $hint = 'Enter one of the recovery codes you saved when you set up two-factor authentication. Each code works once.';
        } elseif ( 'email' === $use ) {
            $hint = $sent
                ? 'A one-time code was sent to ' . $email . '. Enter it below.'
                : 'We can email a one-time code to ' . $email . ', the address of your account.';
        } else {
            $hint = $method === 'email'
                ? 'Enter the 6-digit code sent to ' . $email
                : 'Open your authenticator app and enter the 6-digit code.';
        }

        // The other ways through this page, as links (no script needed).
        $page_url = static function ( string $to ) use ( $token, $method ): string {
            $args = [ 'action' => 'aswp2fa', 'token' => $token ];
            if ( '' !== $to ) {
                $args['use'] = $to;
            } elseif ( 'email' === $method ) {
                // Back to the code already sent: loading the page must not
                // mail a new one, which would replace it.
                $args['nosend'] = 1;
            }
            return add_query_arg( $args, wp_login_url() );
        };
        $ways = [];
        if ( '' !== $use ) {
            $ways[''] = 'email' === $method ? 'Use the code we emailed you' : 'Use your authenticator app';
        }
        if ( 'email' !== $use && 'email' !== $method && self::email_backup_allowed( (int) $user->ID ) ) {
            $ways['email'] = 'Email me a code instead';
        }
        if ( 'recovery' !== $use ) {
            $ways['recovery'] = 'Use a recovery code';
        }

        // Enqueue 2FA styles and (optionally) resend script via WP login page hooks.
        wp_enqueue_style( 'aswp-2fa-page', ASWP_URL . 'includes/assets/css/twofa-page.css', [], ASWP_VERSION );

        if ( $method === 'email' && 'recovery' !== $use ) {
            wp_enqueue_script( 'aswp-2fa-resend', ASWP_URL . 'includes/assets/js/twofa-resend.js', [], ASWP_VERSION, true );
            wp_localize_script( 'aswp-2fa-resend', 'aswp2faCfg', [
                'token'   => $token,
                'nonce'   => $challenge_nonce,
                'ajaxUrl' => admin_url( 'admin-ajax.php' ),
            ] );
        }

        login_header( 'Two-Factor Authentication' );
        echo '<div class="aswp-2fa-wrap">';
        echo '<h1>Two-Factor Authentication</h1>';
        if ( $error ) echo '<div class="aswp-2fa-error">' . esc_html( $error ) . '</div>';
        echo '<p>' . esc_html( $hint ) . '</p>';
        if ( 'email' === $use ) {
            // Its own form, so that Enter in the code field below verifies
            // the code instead of asking for another one.
            echo '<form method="post" class="aswp-2fa-send">';
            echo '<input type="hidden" name="_wpnonce" value="' . esc_attr( $form_nonce ) . '">';
            echo '<button type="submit" name="aswp_2fa_send_email" value="1" class="aswp-2fa-submit aswp-2fa-submit--secondary">' . esc_html( $sent ? 'Send another code' : 'Email me a code' ) . '</button>';
            echo '</form>';
        }
        echo '<form method="post">';
        echo '<input type="hidden" name="_wpnonce" value="' . esc_attr( $form_nonce ) . '">';
        // Long enough for a recovery code (xxxx-xxxx-xxxx-xxxx), which this
        // field also takes. Until 1.1.45 it held 8 characters, so a recovery
        // code could not be entered here at all.
        if ( 'recovery' === $use ) {
            echo '<input type="text" name="aswp_2fa_code" class="aswp-code-input aswp-code-input--long" maxlength="40" autocomplete="off" autocapitalize="none" spellcheck="false" autofocus placeholder="xxxx-xxxx-xxxx-xxxx" aria-label="Recovery code">';
        } else {
            echo '<input type="text" name="aswp_2fa_code" class="aswp-code-input" maxlength="40" inputmode="numeric" autocomplete="one-time-code" autofocus placeholder="000000" aria-label="Code">';
        }
        echo '<button type="submit" class="aswp-2fa-submit">Verify</button>';
        if ( $method === 'email' && '' === $use ) {
            echo '<button type="button" class="aswp-2fa-resend" id="aswp-resend-btn">Resend code</button>';
        }
        echo '</form>';
        echo '<div class="aswp-2fa-ways"><p>' . esc_html( 'email' === $method || '' !== $use ? 'Other ways to sign in:' : 'No access to your authenticator app?' ) . '</p><ul>';
        foreach ( $ways as $to => $text ) {
            echo '<li><a href="' . esc_url( $page_url( (string) $to ) ) . '">' . esc_html( $text ) . '</a></li>';
        }
        echo '</ul></div>';
        echo '<p style="margin-top:16px"><a href="' . esc_url( wp_login_url() ) . '" style="color:#999;font-size:.8rem">Back to login</a></p>';
        echo '</div>';
        login_footer();
    }

    /**
     * Refuse a bare password on an API login by a user who has 2FA.
     *
     * XML-RPC authenticates with wp_authenticate() and never fires wp_login,
     * so on_login() - and with it the 2FA challenge - never runs there. With
     * XML-RPC enabled (Jetpack and older mobile apps need it), a password
     * alone therefore granted full use of a 2FA account. The same applies to
     * any plugin that accepts a password during a REST request.
     *
     * Application passwords are allowed: they are separate, individually
     * revocable credentials, and exactly what an API client of a 2FA account
     * is meant to use. WordPress fires application_password_did_authenticate
     * when one is accepted (authenticate priority 20, before this filter).
     *
     * The exemption is for the account that application password belongs to
     * and no other. Until 1.1.43 it asked did_action(), which is true for the
     * rest of the request once ANY account has used one: a single XML-RPC
     * system.multicall could sign in with the attacker's own application
     * password first and then use a 2FA account's name and password.
     *
     * @param \WP_User|\WP_Error|null $user
     * @return \WP_User|\WP_Error|null
     */
    public static function block_password_api_logins( $user, $username = '', $password = '' ) {
        if ( ! $user instanceof \WP_User ) {
            return $user;
        }

        $is_api = ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST )
            || ( defined( 'REST_REQUEST' ) && REST_REQUEST );
        if ( ! $is_api ) {
            return $user;
        }

        if ( isset( self::$app_password_users[ (int) $user->ID ] ) ) {
            return $user;
        }

        if ( ! self::user_has_2fa( $user->ID ) ) {
            return $user;
        }

        return new \WP_Error(
            'aswp_2fa_api_password',
            __( 'This account uses two-factor authentication, so its password cannot be used to sign in here. Create an application password under Users > Profile and use that instead.', 'atlant-security' )
        );
    }

    /**
     * Remember which account WordPress just accepted an application password
     * for. Hooked to application_password_did_authenticate, which passes the
     * user and the application password entry.
     */
    public static function note_application_password_user( $user = null, $item = null ): void {
        if ( $user instanceof \WP_User && $user->ID ) {
            self::$app_password_users[ (int) $user->ID ] = true;
        }
    }

    // ── TOTP (RFC 6238) ────────────────────────────────────────────────────────
    public static function generate_totp_secret(): string {
        $chars  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $secret = '';
        for ( $i = 0; $i < 32; $i++ ) {
            $secret .= $chars[ random_int( 0, 31 ) ];
        }
        return $secret;
    }

    public static function verify_totp( int $user_id, string $code ): bool {
        $stored = (string) get_user_meta( $user_id, 'aswp_totp_secret', true );
        $secret = self::reveal_secret( $stored );
        if ( '' === $secret ) return false;

        $code = (string) preg_replace( '/\s/', '', $code );
        $time = (int) floor( time() / 30 );

        // Check ±1 window for clock drift. Constant-time comparison.
        for ( $drift = -1; $drift <= 1; $drift++ ) {
            if ( hash_equals( self::compute_totp( $secret, $time + $drift ), $code ) ) {
                // Prevent replay: store last used time-step
                $last = (int) get_user_meta( $user_id, 'aswp_totp_last_used', true );
                if ( $last === ( $time + $drift ) ) return false;
                update_user_meta( $user_id, 'aswp_totp_last_used', $time + $drift );
                // Secrets enrolled before 1.1.29 are plaintext - encrypt them
                // on the first successful use.
                if ( ! str_starts_with( $stored, self::ENC_PREFIX ) ) {
                    update_user_meta( $user_id, 'aswp_totp_secret', self::protect_secret( $secret ) );
                }
                return true;
            }
        }
        return false;
    }

    // ── TOTP secret at rest ───────────────────────────────────────────────────
    //
    // The TOTP seed is not a one-way credential: whoever reads it can mint
    // valid codes forever. It is stored AES-256-GCM encrypted under a random
    // key kept in a (network-wide on multisite) option, so a usermeta-only
    // exposure (user export, a plugin leaking meta through the REST API, a
    // partial dump) does not hand out every user's second factor. The key is
    // deliberately NOT derived from the wp-config salts: rotating salts is a
    // routine post-incident step (this plugin's own Post-Breach page does it)
    // and must never invalidate everyone's 2FA. Plaintext values from older
    // versions are accepted and upgraded on first use.

    private const ENC_PREFIX = 'aswpenc1:';

    private static function enc_key(): string {
        $key = get_site_option( 'aswp_2fa_enc_key' );
        if ( ! is_string( $key ) || strlen( $key ) < 32 ) {
            // Normally created by Installer::install(); lazily here as a safety net.
            add_site_option( 'aswp_2fa_enc_key', bin2hex( random_bytes( 32 ) ) );
            $key = (string) get_site_option( 'aswp_2fa_enc_key' );
        }
        return hash( 'sha256', $key, true );
    }

    private static function crypto_available(): bool {
        return function_exists( 'openssl_encrypt' )
            && function_exists( 'openssl_decrypt' )
            && in_array( 'aes-256-gcm', array_map( 'strtolower', openssl_get_cipher_methods() ), true );
    }

    public static function protect_secret( string $plain ): string {
        if ( '' === $plain || ! self::crypto_available() ) {
            return $plain;
        }
        $iv  = random_bytes( 12 );
        $tag = '';
        $ct  = openssl_encrypt( $plain, 'aes-256-gcm', self::enc_key(), OPENSSL_RAW_DATA, $iv, $tag );
        if ( false === $ct || 16 !== strlen( $tag ) ) {
            return $plain;
        }
        return self::ENC_PREFIX . base64_encode( $iv . $tag . $ct );
    }

    public static function reveal_secret( string $stored ): string {
        if ( ! str_starts_with( $stored, self::ENC_PREFIX ) ) {
            return $stored; // legacy plaintext
        }
        if ( ! self::crypto_available() ) {
            return '';
        }
        $bin = base64_decode( substr( $stored, strlen( self::ENC_PREFIX ) ), true );
        if ( false === $bin || strlen( $bin ) <= 28 ) {
            return '';
        }
        $plain = openssl_decrypt( substr( $bin, 28 ), 'aes-256-gcm', self::enc_key(), OPENSSL_RAW_DATA, substr( $bin, 0, 12 ), substr( $bin, 12, 16 ) );
        return false === $plain ? '' : $plain;
    }

    private static function compute_totp( string $secret, int $time_step ): string {
        $key    = self::base32_decode( $secret );
        $msg    = pack( 'N*', 0, $time_step );
        $hash   = hash_hmac( 'sha1', $msg, $key, true );
        $offset = ord( $hash[19] ) & 0x0f;
        $code   = (
            ( ( ord( $hash[ $offset ]     ) & 0x7f ) << 24 ) |
            ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 ) |
            ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8  ) |
            (   ord( $hash[ $offset + 3 ] ) & 0xff )
        ) % 1000000;
        return str_pad( (string) $code, 6, '0', STR_PAD_LEFT );
    }

    private static function base32_decode( string $input ): string {
        $map    = array_flip( str_split( 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567' ) );
        $input  = strtoupper( rtrim( $input, '=' ) );
        $buf    = 0;
        $bits   = 0;
        $output = '';
        foreach ( str_split( $input ) as $ch ) {
            if ( ! isset( $map[ $ch ] ) ) continue;
            $buf  = ( $buf << 5 ) | $map[ $ch ];
            $bits += 5;
            if ( $bits >= 8 ) {
                $output .= chr( ( $buf >> ( $bits - 8 ) ) & 0xff );
                $bits   -= 8;
            }
        }
        return $output;
    }

    /**
     * Longest otpauth:// URI we will hand to the QR generator. Version 10 at
     * EC level M holds 213 bytes; staying under it leaves margin, and every
     * byte saved makes a less dense code that phone cameras read more easily.
     */
    private const TOTP_URI_BUDGET = 200;

    /**
     * Build the otpauth:// URI an authenticator app scans.
     *
     *   - algorithm=SHA1, digits=6 and period=30 are the defaults of the Key URI
     *     format and are assumed by Google Authenticator, Microsoft
     *     Authenticator, Authy, 1Password and the rest, so they are not sent.
     *     They were 34 bytes of pure overhead.
     *   - The site title appears twice (label prefix and issuer parameter), so
     *     it is trimmed until the whole URI fits TOTP_URI_BUDGET. Long titles,
     *     or titles in a non-Latin script that triple in size once
     *     percent-encoded, otherwise outgrew what the generator can encode.
     *   - get_bloginfo( 'name' ) is stored HTML-escaped, so "Smith & Sons"
     *     used to reach the app as "Smith &amp; Sons". It is decoded first.
     */
    public static function get_totp_uri( int $user_id, string $secret ): string {
        $user    = get_user_by( 'id', $user_id );
        $account = $user instanceof \WP_User ? (string) $user->user_email : '';
        $issuer  = self::totp_issuer();

        $uri = self::build_totp_uri( $issuer, $account, $secret );
        while ( strlen( $uri ) > self::TOTP_URI_BUDGET && '' !== $issuer ) {
            $issuer = self::drop_last_char( $issuer );
            $uri    = self::build_totp_uri( $issuer, $account, $secret );
        }

        return $uri;
    }

    private static function build_totp_uri( string $issuer, string $account, string $secret ): string {
        $label = '' !== $issuer ? $issuer . ':' . $account : $account;
        $uri   = 'otpauth://totp/' . rawurlencode( $label ) . '?secret=' . $secret;
        if ( '' !== $issuer ) {
            $uri .= '&issuer=' . rawurlencode( $issuer );
        }
        return $uri;
    }

    /** The name shown above the code in the authenticator app. */
    private static function totp_issuer(): string {
        $name = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
        // The Key URI format reserves ':' as the issuer/account separator.
        $name = str_replace( ':', ' ', $name );
        $name = trim( (string) preg_replace( '/\s+/u', ' ', $name ) );

        if ( '' === $name ) {
            $host = wp_parse_url( home_url(), PHP_URL_HOST );
            $name = is_string( $host ) && '' !== $host ? $host : 'WordPress';
        }

        return $name;
    }

    /** Remove one character (multibyte-safe) and any separator left dangling. */
    private static function drop_last_char( string $text ): string {
        $shorter = preg_replace( '/.$/us', '', $text );
        if ( ! is_string( $shorter ) ) {
            $shorter = substr( $text, 0, -1 ); // invalid UTF-8: fall back to bytes
        }
        return rtrim( $shorter, " \t-|,.;/" );
    }

    // ── Email OTP ──────────────────────────────────────────────────────────────
    /**
     * @return bool Whether wp_mail() accepted the message. A silent failure
     *              here used to leave the user staring at "enter the code we
     *              emailed you" with no code ever arriving and no clue why.
     */
    public static function send_email_otp( int $user_id ): bool {
        $user = get_user_by( 'id', $user_id );
        if ( ! $user ) return false;

        // Checked before the stored code is replaced, so the last code that
        // was emailed keeps working when nothing new is sent.
        self::$email_capped = ! self::claim_email_code( $user_id );
        if ( self::$email_capped ) return false;

        $code = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
        set_transient( 'aswp_email_otp_' . $user_id, password_hash( $code, PASSWORD_BCRYPT ), 600 );

        $sent = wp_mail(
            $user->user_email,
            'Your login code for ' . get_bloginfo( 'name' ),
            "Your one-time login code is:\n\n  $code\n\nThis code expires in 10 minutes.\n\nIf you did not request this, someone may be attempting to access your account."
        );

        if ( ! $sent ) {
            global $wpdb;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security event log
            $wpdb->insert(
                $wpdb->prefix . 'aswp_events',
                [
                    'event_type'  => '2fa_email_failed',
                    'severity'    => 'high',
                    'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '',
                    'user_id'     => $user_id,
                    'url'         => wp_login_url(),
                    'method'      => 'POST',
                    'rule_id'     => '2fa_email',
                    'description' => sprintf( 'wp_mail() failed while sending a 2FA login code to user #%d - check the site\'s outgoing email / SMTP configuration.', $user_id ),
                    'created_at'  => current_time( 'mysql' ),
                ],
                [ '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ]
            );
            // Email is exactly what is broken here, so this alert is mainly
            // useful on the Slack and webhook channels.
            do_action( 'aswp_security_event', '2fa_email_failed', sprintf(
                'A two-factor login code could not be emailed to user #%d: wp_mail() failed. Users on the Email OTP method cannot log in until outgoing mail works (an SMTP plugin usually fixes it); recovery codes still work.',
                $user_id
            ), 'medium' );
        }
        return (bool) $sent;
    }

    public static function verify_email_otp( int $user_id, string $code ): bool {
        $hash = get_transient( 'aswp_email_otp_' . $user_id );
        if ( ! $hash ) return false;
        if ( password_verify( trim( $code ), $hash ) ) {
            delete_transient( 'aswp_email_otp_' . $user_id );
            return true;
        }
        return false;
    }

    // ── Recovery codes ─────────────────────────────────────────────────────────
    // Codes are generated and stored lowercase so case-insensitive entry
    // (the user typing upper or lower) works consistently on verification.
    public static function generate_recovery_codes( int $user_id ): array {
        $codes = [];
        for ( $i = 0; $i < 10; $i++ ) {
            $plain   = strtolower( implode( '-', str_split( wp_generate_password( 16, false ), 4 ) ) );
            $codes[] = $plain;
        }
        // Store hashed - always hash the lowercase form so verification matches.
        $hashed = array_map( fn( $c ) => password_hash( $c, PASSWORD_BCRYPT ), $codes );
        update_user_meta( $user_id, 'aswp_recovery_codes', $hashed );
        return $codes; // Return plain once for display
    }

    public static function verify_recovery_code( int $user_id, string $code ): bool {
        $hashes = array_filter( (array) get_user_meta( $user_id, 'aswp_recovery_codes', true ), 'is_string' );
        if ( ! $hashes ) {
            return false;
        }
        $candidates = self::recovery_code_forms( $code );
        foreach ( $hashes as $i => $hash ) {
            $match = false;
            foreach ( $candidates as $candidate ) {
                $match = $match || password_verify( $candidate, $hash );
            }
            if ( $match ) {
                unset( $hashes[ $i ] );
                update_user_meta( $user_id, 'aswp_recovery_codes', array_values( $hashes ) );
                return true;
            }
        }
        return false;
    }

    /**
     * The forms a typed recovery code may have been issued in. Codes are
     * xxxx-xxxx-xxxx-xxxx, hashed lower-case since 1.1.3 and as generated
     * (mixed case) by 1.1.2. People type them with or without the dashes,
     * with spaces, in capitals: all of those are the same code. (A 1.1.2
     * code must still be typed in the case it was issued in.)
     *
     * @return string[] At most two forms (each costs a bcrypt check per stored code).
     */
    private static function recovery_code_forms( string $code ): array {
        $plain = (string) preg_replace( '/[\s\-]+/', '', $code );
        if ( '' === $plain || strlen( $plain ) > 64 ) {
            return [];
        }
        $dashed = 16 === strlen( $plain ) && ctype_alnum( $plain )
            ? implode( '-', str_split( $plain, 4 ) )
            : (string) preg_replace( '/\s+/', '', $code );
        return array_values( array_unique( [ strtolower( $dashed ), $dashed ] ) );
    }

    // ── 2FA Enrollment enforcement ─────────────────────────────────────────────

    /**
     * Confines users whose role requires 2FA (but who have not yet enrolled)
     * to profile.php until they set up TOTP or Email OTP. Mirrors the
     * force-password-reset pattern used by PostBreach.
     */
    public static function enforce_enrollment(): void {
        if ( wp_doing_ajax() || ! is_user_logged_in() ) return;

        $user = wp_get_current_user();
        if ( ! $user instanceof \WP_User || $user->ID === 0 ) return;

        // Clear stale flag if user has now enrolled or their role no longer requires 2FA.
        if ( self::user_has_2fa( $user->ID ) || ! self::role_requires_2fa( $user ) ) {
            if ( get_user_meta( $user->ID, 'aswp_2fa_enrollment_required', true ) ) {
                delete_user_meta( $user->ID, 'aswp_2fa_enrollment_required' );
            }
            return;
        }

        // Role requires 2FA but user hasn't enrolled - (re-)flag and force enrollment.
        update_user_meta( $user->ID, 'aswp_2fa_enrollment_required', 1 );

        global $pagenow;
        if ( $pagenow === 'profile.php' ) return;
        // Allow logout so they can exit cleanly if they refuse to enroll.
        if ( isset( $_GET['action'] ) && $_GET['action'] === 'logout' ) return; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- logout handled by WP core below

        wp_safe_redirect( add_query_arg( 'aswp_2fa_required', '1', admin_url( 'profile.php' ) ) . '#aswp-2fa-setup' );
        exit;
    }

    /**
     * True when this user's role requires 2FA but they have not enrolled.
     * This is the authoritative "must enroll" condition - derived from live
     * settings + meta, so it can never be left stale.
     */
    private static function pending_enrollment( ?\WP_User $user ): bool {
        if ( ! $user instanceof \WP_User || ! $user->ID ) return false;
        return self::role_requires_2fa( $user ) && ! self::user_has_2fa( $user->ID );
    }

    /**
     * Block REST API access for a logged-in user who still owes 2FA
     * enrollment. Runs at priority 9 so it sees the resolved current user
     * but does not clobber an error another handler already returned.
     *
     * @param mixed $result Current rest_authentication_errors value.
     * @return mixed
     */
    public static function block_pending_enrollment_rest( $result ) {
        if ( ! empty( $result ) ) return $result; // preserve an existing error/short-circuit
        if ( ! is_user_logged_in() ) return $result;
        if ( self::pending_enrollment( wp_get_current_user() ) ) {
            return new \WP_Error(
                'aswp_2fa_enrollment_required',
                __( 'Two-factor authentication setup is required on your account before using the REST API.', 'atlant-security' ),
                [ 'status' => 403 ]
            );
        }
        return $result;
    }

    /**
     * Disable XML-RPC for a logged-in user who still owes 2FA enrollment.
     *
     * @param bool $enabled Whether XML-RPC is enabled.
     * @return bool
     */
    public static function block_pending_enrollment_xmlrpc( $enabled ) {
        if ( is_user_logged_in() && self::pending_enrollment( wp_get_current_user() ) ) {
            return false;
        }
        return $enabled;
    }

    /**
     * Admin notice shown on profile.php when enrollment is pending.
     */
    public static function enrollment_notice(): void {
        if ( ! is_user_logged_in() ) return;
        if ( ! isset( $_GET['aswp_2fa_required'] ) ) return; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only notice
        $user = wp_get_current_user();
        if ( ! $user instanceof \WP_User || ! self::role_requires_2fa( $user ) ) return;
        if ( self::user_has_2fa( $user->ID ) ) return;

        echo '<div class="notice notice-error"><p><strong>Two-Factor Authentication required:</strong> '
           . 'Your role requires 2FA. Set it up below to continue - you cannot access other admin pages '
           . 'until 2FA is enabled on your account.</p></div>';
    }

    // ── Helpers ────────────────────────────────────────────────────────────────
    public static function user_has_2fa( int $user_id ): bool {
        return (bool) get_user_meta( $user_id, 'aswp_2fa_enabled', true );
    }

    public static function role_requires_2fa( \WP_User $user ): bool {
        if ( ! get_option( 'aswp_twofa_enabled', false ) ) return false;
        $raw      = get_option( 'aswp_twofa_required_roles', 'administrator' );
        $required = is_array( $raw ) ? $raw : array_filter( array_map( 'trim', explode( ',', $raw ) ) );
        return (bool) array_intersect( $required, $user->roles );
    }

    // ── AJAX: generate TOTP secret ─────────────────────────────────────────────
    public static function ajax_generate_totp(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();
        $secret  = self::generate_totp_secret();
        // Store temporarily until confirmed
        update_user_meta( $user_id, 'aswp_totp_secret_pending', self::protect_secret( $secret ) );

        $uri = self::get_totp_uri( $user_id, $secret );

        // Generate the QR code server-side (no external API dependency).
        //
        // Any failure here must degrade to manual entry, never to a failed
        // request: the setup screen shows the secret as text, but only when
        // this call succeeds. An uncaught exception from the generator used
        // to 500 the request, leaving the user with neither a code to scan
        // nor a key to type.
        $qr_svg = '';
        try {
            if ( ! class_exists( '\\FortressWP\\lib\\QRCode' ) && is_readable( ASWP_DIR . 'includes/lib/QRCode.php' ) ) {
                require_once ASWP_DIR . 'includes/lib/QRCode.php';
            }
            if ( class_exists( '\\FortressWP\\lib\\QRCode' ) ) {
                $qr_svg = \FortressWP\lib\QRCode::svg( $uri, 240 );
            }
        } catch ( \Throwable $e ) {
            $qr_svg = '';
        }

        wp_send_json_success( [
            'secret' => $secret,
            'uri'    => $uri,
            'qr_svg' => $qr_svg,
        ] );
    }

    public static function ajax_verify_totp(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();
        $code    = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
        $secret  = self::reveal_secret( (string) get_user_meta( $user_id, 'aswp_totp_secret_pending', true ) );

        if ( '' === $secret ) wp_send_json_error( [ 'message' => 'No pending secret. Generate one first.' ] );

        // Verify directly against the pending secret without swapping user_meta
        $code  = (string) preg_replace( '/\s/', '', $code );
        $time  = (int) floor( time() / 30 );
        $valid = false;
        for ( $drift = -1; $drift <= 1; $drift++ ) {
            if ( hash_equals( self::compute_totp( $secret, $time + $drift ), $code ) ) {
                $valid = true;
                break;
            }
        }

        if ( $valid ) {
            // Replacing a second factor that is already on needs the current one.
            self::require_current_code( $user_id );

            // Atomically promote pending secret to active (encrypted at rest)
            update_user_meta( $user_id, 'aswp_totp_secret', self::protect_secret( $secret ) );
            delete_user_meta( $user_id, 'aswp_totp_secret_pending' );
            update_user_meta( $user_id, 'aswp_2fa_enabled', true );
            update_user_meta( $user_id, 'aswp_2fa_method',  'totp' );
            // Fills the approved backup address only when none is stored:
            // setting up a phone must not approve an address a stolen
            // session put on the account (review of 1.1.45).
            self::remember_backup_email( $user_id );
            // Do NOT seed aswp_totp_last_used here. Seeding it with the
            // enrollment step means that if the user is challenged within the
            // same 30-second window (e.g. an immediate re-login), the only
            // currently-valid code is rejected as a replay and they see
            // "invalid code" until the next window. The replay guard should
            // only record steps used during real login verifications.
            // For the same reason, drop the step the current-code check above
            // may have just recorded against the secret being replaced.
            delete_user_meta( $user_id, 'aswp_totp_last_used' );
            delete_user_meta( $user_id, 'aswp_2fa_enrollment_required' );
            $codes = self::generate_recovery_codes( $user_id );
            wp_send_json_success( [ 'message' => '2FA enabled!', 'recovery_codes' => $codes ] );
        } else {
            wp_send_json_error( [ 'message' => 'Code invalid. Check your clock and try again.' ] );
        }
    }

    public static function ajax_send_email_otp(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $uid = get_current_user_id();
        $key = 'aswp_otp_cooldown_' . $uid;
        if ( get_transient( $key ) ) {
            wp_send_json_error( [ 'message' => 'Please wait before requesting another code.' ] );
        }
        set_transient( $key, 1, 60 ); // 60-second cooldown

        if ( ! self::send_email_otp( $uid ) ) {
            wp_send_json_error( [ 'message' => self::$email_capped
                ? self::email_cap_message()
                : 'The code could not be sent - this site\'s outgoing email failed. Fix email delivery (an SMTP plugin usually solves it) or use the Authenticator App method instead.' ] );
        }
        wp_send_json_success( [ 'message' => 'Code sent.' ] );
    }

    /**
     * Code emails allowed per USER within USER_EMAIL_WINDOW, whichever way
     * they are requested. RESEND_COOLDOWN and MAX_RESENDS below only limit a
     * single login challenge, and anyone holding the password can start a new
     * challenge at will, so until 1.1.43 they could fill the owner's mailbox
     * with as many code emails as they liked.
     */
    private const MAX_USER_EMAIL_CODES = 10;

    /** Sliding window for MAX_USER_EMAIL_CODES, in seconds. */
    private const USER_EMAIL_WINDOW = 3600;

    /** User meta key: one row per recent code email, valued with its Unix time. */
    private const EMAIL_META = 'aswp_2fa_email_sent';

    /**
     * Claim one code email for this user, counted the same race-safe way as
     * code attempts (see claim_2fa_attempt). A correct code clears the count
     * (clear_2fa_attempts), so the limit never builds up against someone who
     * simply logs in often.
     *
     * @return bool False when the limit is reached and nothing may be sent.
     */
    private static function claim_email_code( int $user_id ): bool {
        $cutoff = (string) ( time() - self::USER_EMAIL_WINDOW );

        self::prune_2fa_attempts( $user_id, $cutoff, self::EMAIL_META );
        if ( self::count_2fa_attempts( $user_id, $cutoff, self::EMAIL_META ) >= self::MAX_USER_EMAIL_CODES ) {
            return false;
        }

        add_user_meta( $user_id, self::EMAIL_META, (string) time() );

        return self::count_2fa_attempts( $user_id, $cutoff, self::EMAIL_META ) <= self::MAX_USER_EMAIL_CODES;
    }

    private static function email_cap_message(): string {
        return sprintf(
            'Too many login codes were emailed to this account in the last %d minutes, so no new one was sent. Use the newest code you received (each works for 10 minutes) or one of your recovery codes, or try again later. If you did not ask for these codes, someone knows your password: reset it with "Lost your password?" on the login page.',
            (int) ( self::USER_EMAIL_WINDOW / 60 )
        );
    }

    /** Max attempts allowed per 2FA token before it is invalidated. */
    private const MAX_2FA_ATTEMPTS = 5;

    /** Minimum seconds between OTP resend requests. */
    private const RESEND_COOLDOWN = 60;

    /** Max OTP resends per token. */
    private const MAX_RESENDS = 5;

    /**
     * Code attempts allowed per USER, across all of their challenges, within
     * USER_2FA_WINDOW. MAX_2FA_ATTEMPTS only caps a single challenge, and
     * anyone holding the password can start a new challenge at will, so on
     * its own it never limited how many codes could be tried.
     */
    private const MAX_USER_2FA_ATTEMPTS = 10;

    /** Sliding window for MAX_USER_2FA_ATTEMPTS, in seconds. */
    private const USER_2FA_WINDOW = 900;

    /** User meta key: one row per recent code attempt, valued with its Unix time. */
    private const ATTEMPT_META = 'aswp_2fa_attempt';

    /**
     * Claim one code attempt for this user BEFORE the code is checked.
     *
     * Each attempt is written as its own row and then counted from the
     * database, so concurrent requests cannot all read the same low count and
     * slip in together: every request counts its own row plus each row
     * committed ahead of it, so no more than MAX_USER_2FA_ATTEMPTS of them per
     * window ever see a count within the limit. Nothing is written once the
     * limit is reached, so a locked account cannot be made to pile up rows.
     * A correct code clears them all (clear_2fa_attempts).
     *
     * @return int This attempt's position within the window, or 0 when the
     *             limit is already reached and the code must not be checked.
     */
    private static function claim_2fa_attempt( int $user_id ): int {
        $cutoff = (string) ( time() - self::USER_2FA_WINDOW );

        self::prune_2fa_attempts( $user_id, $cutoff );
        if ( self::count_2fa_attempts( $user_id, $cutoff ) >= self::MAX_USER_2FA_ATTEMPTS ) {
            return 0;
        }

        add_user_meta( $user_id, self::ATTEMPT_META, (string) time() );

        $position = self::count_2fa_attempts( $user_id, $cutoff );
        return $position <= self::MAX_USER_2FA_ATTEMPTS ? $position : 0;
    }

    /**
     * Counted straight from the database: a cached count goes stale under
     * concurrent requests, which is exactly when it matters. The values are
     * 10-digit Unix times, so comparing them as strings orders them correctly
     * without a CAST that not every database layer translates.
     */
    private static function count_2fa_attempts( int $user_id, string $cutoff, string $meta_key = self::ATTEMPT_META ): int {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- throttle state must never be served from cache
        return (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s AND meta_value >= %s",
            $user_id,
            $meta_key,
            $cutoff
        ) );
    }

    private static function prune_2fa_attempts( int $user_id, string $cutoff, string $meta_key = self::ATTEMPT_META ): void {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- drops attempts older than the window
        $deleted = $wpdb->query( $wpdb->prepare(
            "DELETE FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s AND meta_value < %s",
            $user_id,
            $meta_key,
            $cutoff
        ) );
        if ( $deleted ) {
            wp_cache_delete( $user_id, 'user_meta' );
        }
    }

    private static function clear_2fa_attempts( int $user_id ): void {
        delete_user_meta( $user_id, self::ATTEMPT_META );
        // A correct code also ends the count of code emails (claim_email_code).
        delete_user_meta( $user_id, self::EMAIL_META );
    }

    private static function locked_message(): string {
        return sprintf(
            'Too many incorrect codes. Sign-in codes for this account are paused for %d minutes. If you did not enter them, someone knows your password: reset it with "Lost your password?" on the login page.',
            (int) ( self::USER_2FA_WINDOW / 60 )
        );
    }

    /**
     * Record that the per-user limit was reached. Only someone who has the
     * password can submit codes at all, so this is worth an alert.
     */
    private static function log_2fa_lockout( int $user_id ): void {
        global $wpdb;
        $user        = get_user_by( 'id', $user_id );
        $description = sprintf(
            '%d incorrect 2FA codes for user "%s" (#%d) within %d minutes - further codes are refused until the window passes. Whoever entered them had this user\'s password: have them change it.',
            self::MAX_USER_2FA_ATTEMPTS,
            $user ? $user->user_login : '',
            $user_id,
            (int) ( self::USER_2FA_WINDOW / 60 )
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security event log
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => '2fa_locked',
                'severity'    => 'high',
                'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '',
                'user_id'     => $user_id,
                'url'         => wp_login_url(),
                'method'      => 'POST',
                'rule_id'     => '2fa_throttle',
                'description' => $description,
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ]
        );

        do_action( 'aswp_security_event', '2fa_locked', $description, 'high' );
    }

    public static function ajax_validate_2fa(): void {
        $token  = isset( $_POST['token'] )  ? sanitize_text_field( wp_unslash( $_POST['token'] ) )  : '';
        $code   = isset( $_POST['code'] )   ? sanitize_text_field( wp_unslash( $_POST['code'] ) )   : '';
        $nonce  = isset( $_POST['nonce'] )  ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) )  : '';

        $data = get_transient( 'aswp_2fa_pending_' . $token );
        if ( ! $data ) {
            wp_send_json_error( [ 'message' => 'Session expired.' ] );
        }

        // Per-token HMAC nonce check. wp_verify_nonce() is bound to
        // get_current_user_id(), but the user is logged out at this point -
        // so the WP nonce would verify for ANY pending 2FA challenge,
        // letting an attacker reuse their own legitimate challenge nonce
        // against another user's pending session. We bind to the token.
        if ( ! isset( $data['nonce'] ) || ! self::verify_challenge_nonce( $nonce, (string) $data['nonce'] ) ) {
            wp_send_json_error( [ 'message' => 'Invalid request.' ] );
        }

        // Refuse to validate codes on enrollment-required sessions - these
        // users have no 2FA configured, so there is nothing to verify.
        // The challenge UI surfaces an enrollment-flow message instead.
        if ( ! empty( $data['enrollment'] ) ) {
            wp_send_json_error( [ 'message' => 'Set up 2FA in your profile before logging in.' ] );
        }

        // Rate limit: enforce max attempts per token
        $attempts = (int) ( $data['attempts'] ?? 0 );
        if ( $attempts >= self::MAX_2FA_ATTEMPTS ) {
            delete_transient( 'aswp_2fa_pending_' . $token );
            wp_send_json_error( [ 'message' => 'Too many attempts. Please log in again.' ] );
        }

        // Increment attempt counter - preserve original TTL deadline
        $data['attempts'] = $attempts + 1;
        $remaining = 300 - ( time() - (int) ( $data['created'] ?? time() ) );
        if ( $remaining <= 0 ) {
            delete_transient( 'aswp_2fa_pending_' . $token );
            wp_send_json_error( [ 'message' => 'Session expired.' ] );
        }
        set_transient( 'aswp_2fa_pending_' . $token, $data, $remaining );

        // Per-user limit across all challenges. Once it is reached the code is
        // not even checked, so further guesses learn nothing.
        $attempt = self::claim_2fa_attempt( (int) $data['user_id'] );
        if ( 0 === $attempt ) {
            wp_send_json_error( [ 'message' => self::locked_message() ] );
        }

        $passed = self::verify_login_code( (int) $data['user_id'], $code );

        if ( '' !== $passed ) {
            delete_transient( 'aswp_2fa_pending_' . $token );
            self::clear_2fa_attempts( (int) $data['user_id'] );
            $user = get_user_by( 'id', $data['user_id'] );
            if ( ! $user ) {
                // Account removed mid-challenge: do not mint a session for it.
                wp_send_json_error( [ 'message' => 'This account no longer exists.' ] );
            }
            self::audit_backup_login( (int) $data['user_id'], $passed );
            self::$completing_2fa = true;
            wp_set_current_user( $data['user_id'] );
            wp_set_auth_cookie( $data['user_id'], false );
            do_action( 'wp_login', $data['login'], $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- wp_login is a WordPress core hook
            self::$completing_2fa = false;
            wp_send_json_success( [ 'redirect' => admin_url() ] );
        }

        if ( $attempt >= self::MAX_USER_2FA_ATTEMPTS ) {
            self::log_2fa_lockout( (int) $data['user_id'] );
            wp_send_json_error( [ 'message' => self::locked_message() ] );
        }

        wp_send_json_error( [ 'message' => 'Invalid code. Please try again.' ] );
    }

    public static function ajax_resend_otp(): void {
        $token = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
        $nonce = isset( $_POST['nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['nonce'] ) ) : '';

        $data = get_transient( 'aswp_2fa_pending_' . $token );
        if ( ! $data ) {
            wp_send_json_error( [ 'message' => 'Session expired.' ] );
        }

        // Per-token HMAC nonce - see ajax_validate_2fa above for the rationale.
        if ( ! isset( $data['nonce'] ) || ! self::verify_challenge_nonce( $nonce, (string) $data['nonce'] ) ) {
            wp_send_json_error( [ 'message' => 'Invalid request.' ] );
        }

        // Cooldown, resend limit and the send itself: shared with the
        // email-backup page's "Email me a code".
        $error = self::request_email_code( $token, (array) $data );
        if ( '' !== $error ) {
            wp_send_json_error( [ 'message' => $error ] );
        }
        wp_send_json_success( [ 'message' => 'Code re-sent.' ] );
    }

    // ── Enqueue profile script ──────────────────────────────────────────────────
    public static function enqueue_profile_script( $hook = '' ): void {
        $hook = is_scalar( $hook ) ? (string) $hook : '';
        if ( ! in_array( $hook, [ 'profile.php', 'user-edit.php' ], true ) ) return;

        wp_enqueue_script(
            'aswp-2fa-profile',
            ASWP_URL . 'admin/assets/js/2fa-profile.js',
            [ 'jquery' ],
            ASWP_VERSION,
            true
        );

        wp_localize_script( 'aswp-2fa-profile', 'aswp2fa', [
            'ajax_url'      => admin_url( 'admin-ajax.php' ),
            'nonce'         => wp_create_nonce( 'aswp_nonce' ),
            // ajax_disable_2fa() checks a DEDICATED nonce action (see there).
            // The JS used to send the shared one, so every "Disable 2FA"
            // click died with a 403 and the button silently did nothing.
            'disable_nonce' => wp_create_nonce( 'aswp_disable_2fa' ),
        ] );
    }

    // ── AJAX: disable 2FA ───────────────────────────────────────────────────────
    public static function ajax_disable_2fa(): void {
        // Dedicated nonce action (not the shared `aswp_nonce`) so a generic
        // XSS payload elsewhere on the site cannot opportunistically disable
        // 2FA - it would have to specifically target this action's nonce.
        check_ajax_referer( 'aswp_disable_2fa', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();

        // Re-authentication: the user MUST present a current valid 2FA code
        // (TOTP, Email OTP, or recovery code) to disable 2FA. Without this,
        // any XSS or session-hijack scenario where the attacker shares the
        // browser session can silently turn off 2FA - defeating the whole
        // mechanism. This mirrors how Google/Microsoft/GitHub require
        // re-auth on security-setting changes.
        $code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
        if ( '' === $code ) {
            wp_send_json_error( [
                'message'      => 'Enter your current 2FA code (or a recovery code) to disable 2FA.',
                'require_code' => true,
            ] );
        }

        $checked = self::check_current_code( $user_id, $code );
        if ( 'locked' === $checked ) {
            wp_send_json_error( [ 'message' => self::locked_message(), 'require_code' => true ] );
        }
        if ( 'ok' !== $checked ) {
            wp_send_json_error( [ 'message' => 'Invalid code - 2FA was NOT disabled.', 'require_code' => true ] );
        }

        // Audit before deletion so a forensic trail survives.
        self::audit( $user_id, '2fa_disabled', '2FA disabled by user (re-auth verified).' );

        delete_user_meta( $user_id, 'aswp_2fa_enabled' );
        delete_user_meta( $user_id, 'aswp_totp_secret' );
        delete_user_meta( $user_id, 'aswp_totp_secret_pending' );
        delete_user_meta( $user_id, 'aswp_2fa_method' );
        delete_user_meta( $user_id, 'aswp_recovery_codes' );
        delete_user_meta( $user_id, 'aswp_2fa_enrollment_required' );
        // The approved backup address is kept: forgetting it would let the
        // next setup approve whatever address the account has by then.

        wp_send_json_success( [ 'message' => '2FA has been disabled.' ] );
    }

    /**
     * Check a code against the second factor the user ALREADY has: a current
     * app or email code, or an unused recovery code. Every handler that turns
     * off or replaces an existing second factor goes through here.
     *
     * Same per-user limit as the login challenge: a hijacked session must not
     * be able to guess its way past this.
     *
     * @return string 'ok', 'invalid', or 'locked' (too many wrong codes: the
     *                code was not checked, or this was the last allowed try).
     */
    private static function check_current_code( int $user_id, string $code ): string {
        $attempt = self::claim_2fa_attempt( $user_id );
        if ( 0 === $attempt ) {
            return 'locked';
        }

        $method = (string) get_user_meta( $user_id, 'aswp_2fa_method', true );
        $valid  = false;
        if ( 'email' === $method ) {
            $valid = self::verify_email_otp( $user_id, $code );
        } elseif ( 'totp' === $method ) {
            if ( self::verify_totp( $user_id, $code ) ) {
                $valid = true;
                self::remember_backup_email( $user_id );
            } elseif ( self::email_backup_allowed( $user_id ) ) {
                // The email backup counts here too: without it, a user who
                // lost their phone and has no recovery codes left could log
                // in by email but never set up a new phone.
                $valid = self::verify_email_otp( $user_id, $code );
            }
        }
        if ( ! $valid && self::verify_recovery_code( $user_id, $code ) ) {
            $valid = true;
            self::remember_backup_email( $user_id );
        }
        if ( $valid ) {
            self::clear_2fa_attempts( $user_id );
            return 'ok';
        }

        if ( $attempt >= self::MAX_USER_2FA_ATTEMPTS ) {
            self::log_2fa_lockout( $user_id );
            return 'locked';
        }
        return 'invalid';
    }

    /**
     * Stop the request unless a user who already has 2FA sent a valid current
     * code (POST field current_code) with it. Does nothing for a user who is
     * enrolling for the first time: they have no code to give yet.
     *
     * Until 1.1.43 new recovery codes, a new authenticator secret and a switch
     * to email codes needed only the logged-in session, so a stolen cookie was
     * enough to replace the second factor (and then to disable it with one of
     * the fresh recovery codes), although disabling itself asked for a code.
     *
     * Call it last, directly before the change is written, so a recovery code
     * is not used up by a request that fails for another reason.
     */
    private static function require_current_code( int $user_id ): void {
        if ( ! self::user_has_2fa( $user_id ) ) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- every caller has run check_ajax_referer()
        $code = isset( $_POST['current_code'] ) ? sanitize_text_field( wp_unslash( $_POST['current_code'] ) ) : '';
        if ( '' === $code ) {
            wp_send_json_error( [
                'message'      => 'Two-factor authentication is already on for this account. Enter a current code from your app or email, or one of your recovery codes, to change it.',
                'require_code' => true,
            ] );
        }

        $checked = self::check_current_code( $user_id, $code );
        if ( 'locked' === $checked ) {
            wp_send_json_error( [ 'message' => self::locked_message(), 'require_code' => true ] );
        }
        if ( 'ok' !== $checked ) {
            wp_send_json_error( [ 'message' => 'Invalid code - nothing was changed.', 'require_code' => true ] );
        }
    }

    /**
     * Lightweight audit hook - writes a single row into the base audit log.
     */
    private static function audit( int $user_id, string $action, string $description ): void {
        global $wpdb;
        $user = get_user_by( 'id', $user_id );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => $user_id,
                'username'    => $user ? $user->user_login : '',
                'action'      => $action,
                'object_type' => 'user',
                'object_id'   => (string) $user_id,
                'description' => $description,
                'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '',
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    // ── AJAX: enable Email OTP ──────────────────────────────────────────────────
    public static function ajax_enable_email(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();
        $code    = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';

        if ( ! self::verify_email_otp( $user_id, $code ) ) {
            wp_send_json_error( [ 'message' => 'Invalid code. Request a new one and try again.' ] );
        }

        // Replacing a second factor that is already on needs the current one.
        self::require_current_code( $user_id );

        update_user_meta( $user_id, 'aswp_2fa_enabled', true );
        update_user_meta( $user_id, 'aswp_2fa_method',  'email' );
        delete_user_meta( $user_id, 'aswp_2fa_enrollment_required' );
        $codes = self::generate_recovery_codes( $user_id );

        wp_send_json_success( [ 'message' => '2FA enabled via Email OTP!', 'recovery_codes' => $codes ] );
    }

    // ── AJAX: regenerate recovery codes ─────────────────────────────────────────
    public static function ajax_regen_codes(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) wp_send_json_error( [], 403 );

        $user_id = get_current_user_id();
        if ( ! self::user_has_2fa( $user_id ) ) {
            wp_send_json_error( [ 'message' => '2FA is not enabled.' ] );
        }

        // New codes retire the old ones and can themselves turn 2FA off.
        self::require_current_code( $user_id );

        $codes = self::generate_recovery_codes( $user_id );
        wp_send_json_success( [ 'recovery_codes' => $codes ] );
    }

    // ── User profile section ───────────────────────────────────────────────────
    public static function profile_section( \WP_User $user ): void {
        $enabled = self::user_has_2fa( $user->ID );
        $method  = get_user_meta( $user->ID, 'aswp_2fa_method', true ) ?: 'totp';
        $codes   = count( (array) get_user_meta( $user->ID, 'aswp_recovery_codes', true ) );
        $is_self = get_current_user_id() === (int) $user->ID;
        ?>
        <h2>🛡️ Two-Factor Authentication</h2>
        <table class="form-table">
        <tr><th>Status</th><td>
            <?php if ( $enabled ): ?>
                <span style="color:#27ae60;font-weight:700">✓ Enabled (<?php echo esc_html( $method ); ?>)</span>
                <p class="description">Recovery codes remaining: <?php echo (int) $codes; ?></p>
                <?php if ( $is_self ) : ?>
                <div style="margin-top:10px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                    <input type="text" id="aswp-disable-2fa-code" class="regular-text" placeholder="Current code or recovery code" autocomplete="one-time-code" style="width:240px">
                    <button type="button" class="button" id="aswp-disable-2fa">Disable 2FA</button>
                </div>
                <p class="description">To turn two-factor authentication off, confirm with a current code from your app or email, or with one of your recovery codes.</p>
                <?php if ( 'email' === $method || self::email_backup_allowed( (int) $user->ID ) ) : ?>
                <?php // Codes are only emailed at login, so without this an email-code user (or an app user on the email backup) had no current code to confirm with on this page. ?>
                <p class="description">
                    Need a code for this page?
                    <button type="button" class="button-link" id="aswp-email-current-code">Email me a code</button>
                    <span id="aswp-email-current-code-result" aria-live="polite"></span>
                </p>
                <?php endif; ?>
                <?php elseif ( current_user_can( 'manage_options' ) && current_user_can( 'edit_user', $user->ID ) ) : ?>
                <label style="display:block;margin-top:10px">
                    <input type="checkbox" name="aswp_disable_2fa" value="1">
                    Reset this user's two-factor authentication (removes their authenticator / email setup and recovery codes; they will be asked to set it up again on next login if their role requires it). Applied when you click <strong>Update User</strong>.
                </label>
                <?php endif; ?>
            <?php else: ?>
                <span style="color:#e67e22;font-weight:700">✗ Not enabled</span>
                <?php if ( ! $is_self ) : ?>
                <p class="description">Users set up their own second factor from their profile page.</p>
                <?php endif; ?>
            <?php endif; ?>
        </td></tr>
        <?php if ( ! $enabled && $is_self ): ?>
        <tr><th>Enable 2FA</th><td>
            <select id="aswp-2fa-method-select" class="regular-text">
                <option value="totp">Authenticator App (TOTP)</option>
                <option value="email">Email OTP</option>
            </select>
            <br><br>
            <div id="aswp-totp-setup" style="display:none">
                <p><strong>Step 1:</strong> Scan this QR code with Google Authenticator, Authy, or any TOTP app.</p>
                <div id="aswp-qr-container" style="margin:12px 0;">
                    <p class="description">Click "Generate" to get your QR code.</p>
                </div>
                <p><strong>Step 2:</strong> Enter the 6-digit code from your app to confirm setup.</p>
                <input type="text" id="aswp-totp-code" class="regular-text" placeholder="000000" maxlength="6" style="letter-spacing:.3em;font-size:1.2rem;width:140px">
                <button type="button" class="button button-primary" id="aswp-verify-totp">Verify &amp; Enable</button>
                <div id="aswp-totp-result"></div>
            </div>
            <div id="aswp-email-setup" style="display:none">
                <p>A one-time code will be emailed to <strong><?php echo esc_html( $user->user_email ); ?></strong> each time you log in.</p>
                <button type="button" class="button" id="aswp-send-test-otp">Send Test Code</button>
                <input type="text" id="aswp-email-otp-code" class="regular-text" placeholder="000000" maxlength="6" style="letter-spacing:.3em;font-size:1.2rem;width:140px;display:none">
                <button type="button" class="button button-primary" id="aswp-verify-email-otp" style="display:none">Verify &amp; Enable</button>
            </div>
            <button type="button" class="button" id="aswp-2fa-start-setup">Set Up 2FA</button>
            <?php
            // The recovery codes are shown here once setup succeeds. Until
            // 1.1.43 this element existed only when 2FA was already on, so a
            // user who had just enrolled was never shown their codes. It sits
            // outside the two setup blocks because the script replaces those
            // with the success message.
            ?>
            <div id="aswp-recovery-codes-display" style="display:none;margin-top:12px"></div>
        </td></tr>
        <?php endif; ?>
        <?php
        $needs_approval = $enabled && $is_self && 'totp' === $method
            && get_option( 'aswp_twofa_email_backup', false ) && ! self::email_backup_allowed( (int) $user->ID );
        if ( $needs_approval ) :
        ?>
        <tr><th>Email Backup Codes</th><td>
            <p class="description">Your email address changed, so backup login codes are not sent to <strong><?php echo esc_html( $user->user_email ); ?></strong> until you approve it with a code from your authenticator app or a recovery code. If you did not change it, someone else has access to your account: change your password and log out everywhere.</p>
            <div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                <input type="text" id="aswp-approve-backup-email-code" class="regular-text" placeholder="App code or recovery code" autocomplete="one-time-code" style="width:240px">
                <button type="button" class="button" id="aswp-approve-backup-email">Approve this address</button>
                <span id="aswp-approve-backup-email-result" aria-live="polite"></span>
            </div>
        </td></tr>
        <?php endif; ?>
        <?php if ( $enabled && $is_self ): ?>
        <tr><th>Recovery Codes</th><td>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                <input type="text" id="aswp-regen-codes-code" class="regular-text" placeholder="Current code or recovery code" autocomplete="one-time-code" style="width:240px">
                <button type="button" class="button" id="aswp-regen-codes">Regenerate Recovery Codes</button>
            </div>
            <p class="description">New recovery codes replace the old ones. To get them, confirm with a current code from your app or email, or with one of your recovery codes.</p>
            <div id="aswp-recovery-codes-display" style="display:none;margin-top:12px"></div>
        </td></tr>
        <?php endif; ?>
        </table>
        <?php
    }

    /**
     * Administrator resetting ANOTHER user's 2FA from that user's profile
     * (lost phone + used-up recovery codes). Deliberately never applies to
     * one's own account: the self-service path is ajax_disable_2fa(), which
     * requires re-authentication with a code, and the profile form must not
     * be a way around that.
     */
    public static function save_profile( int $user_id ): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by WordPress core before firing personal_options_update / edit_user_profile_update
        if ( ! isset( $_POST['aswp_disable_2fa'] ) ) return;
        if ( $user_id === get_current_user_id() ) return;
        if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_user', $user_id ) ) return;

        $admin = wp_get_current_user();
        self::audit( $user_id, '2fa_reset_by_admin', sprintf( '2FA reset by administrator #%d (%s).', $admin->ID, $admin->user_login ) );

        foreach ( [ 'aswp_2fa_enabled', 'aswp_totp_secret', 'aswp_totp_secret_pending', 'aswp_totp_last_used',
                    'aswp_2fa_method', 'aswp_recovery_codes', 'aswp_2fa_enrollment_required' ] as $meta ) {
            delete_user_meta( $user_id, $meta );
        }
    }
}

if ( ! function_exists( 'obfuscate_email' ) ) {
    function obfuscate_email( string $email ): string {
        [ $local, $domain ] = explode( '@', $email, 2 );
        return substr( $local, 0, 2 ) . str_repeat( '*', max( 2, strlen( $local ) - 2 ) ) . '@' . $domain;
    }
}

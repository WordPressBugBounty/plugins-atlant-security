<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Session Security Enforcement
 * Cookie hardening, session binding, concurrent session limits,
 * idle timeout, and real-time hijacking detection.
 */
class SessionSecurity {

    /** User meta key for the session fingerprint map (verifier => fingerprint). */
    private const META_FINGERPRINTS = 'aswp_session_fingerprints';

    /** User meta key for per-session last-activity timestamps (verifier => unix time). */
    private const META_LAST_ACTIVITY = 'aswp_session_last_activity';

    /**
     * The session token WordPress created in THIS request, by user ID (raw
     * token, see note_minted_token()). wp_get_session_token() cannot give
     * it: it reads the cookie the browser sent, which is an older session or
     * none at all.
     *
     * @var array<int, string>
     */
    private static array $minted_tokens = [];

    /**
     * Derive the verifier (SHA-256 hash) for a raw session token.
     *
     * WordPress stores sessions in `session_tokens` user-meta keyed by
     * `hash('sha256', $raw_token)` - see WP_User_Meta_Session_Tokens::hash_token().
     * We key our fingerprint and activity maps by the SAME verifier so they
     * line up with the keys returned from `WP_Session_Tokens::get_all()`.
     *
     * Historically this module mixed raw-token keys (from wp_get_session_token())
     * with verifier keys (from get_all()), which meant the concurrent-session
     * limiter could never actually destroy old sessions. Standardising on the
     * verifier fixes both sides in one place.
     *
     * @param string $raw_token Raw session token as stored in the auth cookie.
     * @return string SHA-256 verifier used as the meta-array key.
     */
    private static function verifier( string $raw_token ): string {
        return hash( 'sha256', $raw_token );
    }

    /**
     * Remove a single session by its verifier hash.
     *
     * `WP_Session_Tokens::destroy()` expects the RAW token (it hashes internally)
     * - but `get_all()` returns already-hashed verifier keys. Passing a verifier
     * to destroy() double-hashes and silently does nothing. The sessions are
     * stored in the `session_tokens` user-meta, keyed by verifier, so we can
     * safely drop the entry directly.
     *
     * @param int    $user_id  User whose session we are removing.
     * @param string $verifier Hashed verifier as returned by get_all().
     * @return bool True if the session row was removed.
     */
    private static function destroy_session_by_verifier( int $user_id, string $verifier ): bool {
        $sessions = get_user_meta( $user_id, 'session_tokens', true );
        if ( ! is_array( $sessions ) || ! isset( $sessions[ $verifier ] ) ) {
            return false;
        }
        unset( $sessions[ $verifier ] );
        if ( empty( $sessions ) ) {
            return (bool) delete_user_meta( $user_id, 'session_tokens' );
        }
        return (bool) update_user_meta( $user_id, 'session_tokens', $sessions );
    }

    // ── Bootstrap ────────────────────────────────────────────────────────────

    public static function init(): void {
        // Admin tools work whether or not enforcement is on: seeing who is
        // logged in, and logging someone out, matter most when something is
        // wrong. (They were registered below the switch, so turning the
        // module off took them away too.)
        add_action( 'wp_ajax_aswp_get_session_info',       [ __CLASS__, 'ajax_get_session_info' ] );
        add_action( 'wp_ajax_aswp_destroy_user_sessions',  [ __CLASS__, 'ajax_destroy_user_sessions' ] );
        add_action( 'wp_ajax_aswp_get_session_stats',      [ __CLASS__, 'ajax_get_session_stats' ] );
        add_action( 'wp_ajax_aswp_list_sessions',          [ __CLASS__, 'ajax_list_sessions' ] );

        if ( ! get_option( 'aswp_session_security_enabled', true ) ) {
            return;
        }

        // Cookie hardening
        add_action( 'set_auth_cookie',  [ __CLASS__, 'harden_auth_cookie' ], 10, 6 );
        add_action( 'send_headers',     [ __CLASS__, 'harden_php_session_cookie' ], 0 );

        // Session binding - store fingerprint on login
        add_action( 'wp_login', [ __CLASS__, 'on_login' ], 20, 2 );

        // Session binding - verify on every authenticated request
        add_action( 'init', [ __CLASS__, 'verify_session' ], 5 );

        // Concurrent session limit enforcement (runs on login). "Block new
        // login" has to know which session this login created.
        add_action( 'set_logged_in_cookie', [ __CLASS__, 'note_minted_token' ], 10, 6 );
        add_action( 'wp_login', [ __CLASS__, 'enforce_session_limit' ], 25, 2 );

        // Idle timeout & activity tracking
        add_action( 'init', [ __CLASS__, 'track_activity' ], 6 );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 1. COOKIE HARDENING
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Re-send the auth cookie with hardened attributes.
     *
     * Hooked to `set_auth_cookie` which fires after WordPress sets its
     * logged_in and auth cookies. We overwrite the cookie with corrected
     * flags (HttpOnly, Secure, SameSite).
     *
     * @param string $auth_cookie  The cookie value.
     * @param int    $expire       Expiration timestamp.
     * @param int    $expiration   Cookie lifetime in seconds.
     * @param int    $user_id      User ID.
     * @param string $scheme       'auth' or 'logged_in'.
     * @param string $token        Session token.
     */
    public static function harden_auth_cookie( string $auth_cookie, int $expire, int $expiration, int $user_id, string $scheme, string $token ): void {
        if ( headers_sent() ) {
            return;
        }

        $secure   = self::should_force_secure();
        $httponly  = (bool) get_option( 'aswp_session_httponly', true );
        $samesite = self::get_samesite_value();

        // Determine the correct cookie name and path
        if ( 'logged_in' === $scheme ) {
            $cookie_name = LOGGED_IN_COOKIE;
            $cookie_path = COOKIEPATH;
            $site_path   = SITECOOKIEPATH;
        } else {
            $cookie_name = ( $secure ) ? SECURE_AUTH_COOKIE : AUTH_COOKIE;
            $cookie_path = ( defined( 'ADMIN_COOKIE_PATH' ) ) ? ADMIN_COOKIE_PATH : SITECOOKIEPATH;
            $site_path   = SITECOOKIEPATH;
        }

        $domain = COOKIE_DOMAIN;

        // Use the modern `setcookie` options array (PHP 7.3+)
        $options = [
            'expires'  => $expire,
            'path'     => $cookie_path,
            'domain'   => $domain,
            'secure'   => $secure,
            'httponly'  => $httponly,
            'samesite' => $samesite,
        ];

        setcookie( $cookie_name, $auth_cookie, $options );

        // WordPress also sets cookies on SITECOOKIEPATH when it differs from COOKIEPATH
        if ( 'logged_in' === $scheme && COOKIEPATH !== SITECOOKIEPATH ) {
            $options['path'] = $site_path;
            setcookie( $cookie_name, $auth_cookie, $options );
        }
    }

    /**
     * Set hardened PHP session cookie parameters.
     *
     * Runs on `send_headers` so that any PHP session started afterwards
     * inherits secure defaults.
     */
    public static function harden_php_session_cookie(): void {
        if ( headers_sent() || PHP_SESSION_ACTIVE === session_status() ) {
            return;
        }

        $params = [
            'lifetime' => 0,
            'path'     => COOKIEPATH ?: '/',
            'domain'   => COOKIE_DOMAIN ?: '',
            'secure'   => self::should_force_secure(),
            'httponly'  => (bool) get_option( 'aswp_session_httponly', true ),
            'samesite' => self::get_samesite_value(),
        ];

        session_set_cookie_params( $params );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 2. SESSION BINDING
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * On successful login, store a session fingerprint.
     *
     * @param string   $user_login  Username.
     * @param \WP_User $user        User object.
     */
    public static function on_login( $user_login, $user = null ): void {
        if ( ! get_option( 'aswp_session_binding', true ) ) {
            return;
        }
        // Tolerate plugins that fire wp_login with only the login name.
        if ( ! $user instanceof \WP_User ) {
            $user = is_scalar( $user_login ) ? get_user_by( 'login', (string) $user_login ) : false;
            if ( ! $user ) return;
        }

        $token = wp_get_session_token();
        if ( ! $token ) {
            return;
        }

        $verifier    = self::verifier( $token );
        $fingerprint = self::compute_fingerprint();

        // Store fingerprint keyed by verifier (matches WP_Session_Tokens storage)
        $fingerprints = (array) get_user_meta( $user->ID, self::META_FINGERPRINTS, true );
        $fingerprints[ $verifier ] = $fingerprint;
        update_user_meta( $user->ID, self::META_FINGERPRINTS, $fingerprints );

        // Initialize last activity for this session
        $activity = (array) get_user_meta( $user->ID, self::META_LAST_ACTIVITY, true );
        $activity[ $verifier ] = time();
        update_user_meta( $user->ID, self::META_LAST_ACTIVITY, $activity );
    }

    /**
     * Verify the current session's fingerprint on every authenticated request.
     */
    public static function verify_session(): void {
        if ( ! is_user_logged_in() ) {
            return;
        }
        if ( ! get_option( 'aswp_session_binding', true ) ) {
            return;
        }
        // Skip AJAX heartbeat to reduce overhead
        if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
            $action = isset( $_POST['action'] ) ? sanitize_key( $_POST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- heartbeat check runs on every AJAX request
            if ( 'heartbeat' === $action ) {
                return;
            }
        }

        // Exempt admins - skip fingerprint binding entirely
        if ( get_option( 'aswp_session_exempt_admins', true ) && current_user_can( 'manage_options' ) ) {
            return;
        }

        $user_id = get_current_user_id();
        $token   = wp_get_session_token();
        if ( ! $token ) {
            return;
        }

        $verifier     = self::verifier( $token );
        $fingerprints = (array) get_user_meta( $user_id, self::META_FINGERPRINTS, true );

        // No fingerprint stored yet - could be a session created before the plugin was activated
        if ( ! isset( $fingerprints[ $verifier ] ) ) {
            // Store one now so subsequent requests are bound
            $fingerprints[ $verifier ] = self::compute_fingerprint();
            update_user_meta( $user_id, self::META_FINGERPRINTS, $fingerprints );
            return;
        }

        $expected = $fingerprints[ $verifier ];
        $current  = self::compute_fingerprint();

        if ( ! hash_equals( $expected, $current ) ) {
            // Sessions bound by versions before 1.1.29 hashed the raw UA
            // string. Accept those and upgrade them in place so a plugin
            // update never logs everyone out.
            if ( hash_equals( $expected, self::compute_fingerprint( true ) ) ) {
                $fingerprints[ $verifier ] = $current;
                update_user_meta( $user_id, self::META_FINGERPRINTS, $fingerprints );
                return;
            }
            // Sessions bound to an address before 1.1.43, on a site behind a
            // proxy or Cloudflare, were bound to the proxy's address (that
            // was all the plugin saw). Now that it sees the visitor's, they
            // are bound afresh instead of being ended as "hijacked".
            $connecting = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
            if ( get_option( 'aswp_session_bind_ip', false ) && '' !== $connecting
                && $connecting !== \FortressWP\RequestLogger::get_real_ip()
                && hash_equals( $expected, self::compute_fingerprint( false, $connecting ) ) ) {
                $fingerprints[ $verifier ] = $current;
                update_user_meta( $user_id, self::META_FINGERPRINTS, $fingerprints );
                return;
            }
            self::handle_hijack_detected( $user_id, $token );
        }
    }

    /**
     * Build a session fingerprint hash from the client's IP and/or User-Agent.
     *
     * @param bool $legacy Use the pre-1.1.29 scheme (raw UA string) - only for
     *                     recognising fingerprints stored by older versions.
     */
    private static function compute_fingerprint( bool $legacy = false, ?string $ip = null ): string {
        $parts = [];

        // IP binding is OFF by default - see Installer default_settings() for
        // why (constant logouts on mobile / CGNAT / VPN / dynamic IPs).
        if ( get_option( 'aswp_session_bind_ip', false ) ) {
            $parts[] = null !== $ip ? $ip : \FortressWP\RequestLogger::get_real_ip();
        }

        if ( get_option( 'aswp_session_bind_ua', true ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- UA already sanitized via sanitize_text_field
            $ua = isset( $_SERVER['HTTP_USER_AGENT'] )
                ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) )
                : '';
            $parts[] = $legacy ? $ua : self::normalize_ua( $ua );
        }

        // Include a site-specific salt so fingerprints are not portable across installs
        $salt = defined( 'AUTH_SALT' ) ? AUTH_SALT : 'aswp-session-salt';

        return hash( 'sha256', implode( '|', $parts ) . '|' . $salt );
    }

    /**
     * Strip version numbers from a User-Agent so the fingerprint survives the
     * silent browser auto-updates that happen every few weeks. Binding to the
     * byte-exact UA logged every non-admin user out the moment Chrome/Firefox
     * bumped a version mid-session. Browser family / OS / engine still differ
     * between two different clients, which is what the binding is for.
     */
    private static function normalize_ua( string $ua ): string {
        return preg_replace( '/\d+(?:[._]\d+)*/', '#', $ua ) ?? $ua;
    }

    /**
     * Respond to a detected session hijack.
     */
    private static function handle_hijack_detected( int $user_id, string $token ): void {
        $ip   = \FortressWP\RequestLogger::get_real_ip();
        $user = get_user_by( 'id', $user_id );

        // Audit log
        self::audit(
            $user_id,
            $user ? $user->user_login : '',
            'session_hijack_detected',
            sprintf(
                'Session fingerprint mismatch for user #%d (%s). IP: %s, UA: %s',
                $user_id,
                $user ? $user->user_login : 'unknown',
                $ip,
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- UA already sanitized via sanitize_text_field
                isset( $_SERVER['HTTP_USER_AGENT'] )
                    ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 )
                    : 'empty'
            )
        );

        // Destroy only the compromised session - $token is the RAW token; WP
        // hashes it internally to locate the verifier in session_tokens.
        $manager = \WP_Session_Tokens::get_instance( $user_id );
        $manager->destroy( $token );

        // Clean up stored fingerprint and activity data for this token, keyed by verifier.
        $verifier     = self::verifier( $token );
        $fingerprints = (array) get_user_meta( $user_id, self::META_FINGERPRINTS, true );
        unset( $fingerprints[ $verifier ] );
        update_user_meta( $user_id, self::META_FINGERPRINTS, $fingerprints );

        $activity = (array) get_user_meta( $user_id, self::META_LAST_ACTIVITY, true );
        unset( $activity[ $verifier ] );
        update_user_meta( $user_id, self::META_LAST_ACTIVITY, $activity );

        // Clear auth cookies
        wp_clear_auth_cookie();

        // Redirect to login with reason
        wp_safe_redirect( add_query_arg( 'reason', 'session_invalid', wp_login_url() ) );
        exit;
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 3. CONCURRENT SESSION LIMITS
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Remember the session token WordPress has just created for a user.
     * wp_set_auth_cookie() fires set_logged_in_cookie with it on every login,
     * before wp_login.
     */
    public static function note_minted_token( $cookie = '', $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '' ): void {
        if ( is_numeric( $user_id ) && (int) $user_id > 0 && is_string( $token ) && '' !== $token ) {
            self::$minted_tokens[ (int) $user_id ] = $token;
        }
    }

    /**
     * Enforce the maximum number of concurrent sessions per user.
     *
     * @param string   $user_login  Username.
     * @param \WP_User $user        User object.
     */
    public static function enforce_session_limit( $user_login, $user = null ): void {
        $max = \FortressWP\SettingsSpec::int( 'aswp_max_sessions' );
        if ( $max <= 0 ) {
            return; // 0 = unlimited
        }
        if ( ! $user instanceof \WP_User ) {
            $user = is_scalar( $user_login ) ? get_user_by( 'login', (string) $user_login ) : false;
            if ( ! $user ) return;
        }

        // Admin exemption
        if ( get_option( 'aswp_session_exempt_admins', true ) && $user->has_cap( 'manage_options' ) ) {
            return;
        }

        $manager  = \WP_Session_Tokens::get_instance( $user->ID );
        $sessions = $manager->get_all();

        if ( count( $sessions ) <= $max ) {
            return;
        }

        $action_type = get_option( 'aswp_max_sessions_action', 'destroy_oldest' );

        if ( 'block_new' === $action_type ) {
            // End the session this login has just created. Until 1.1.43 only
            // wp_get_session_token() was ended: that is the session of the
            // cookie the browser SENT (none on a fresh login), so the new
            // session stayed valid on the server for any client that ignored
            // the cookie-clearing headers below, and it counted against the
            // user's limit until it expired.
            $new_token = self::$minted_tokens[ (int) $user->ID ] ?? '';
            if ( '' !== $new_token ) {
                $manager->destroy( $new_token );
            }
            // The cookie the browser sent is cleared below as well; if it
            // was a session of this account, end it as before, or it would
            // be left behind with nobody holding it, taking up a place.
            $current_token = wp_get_session_token();
            if ( $current_token && $current_token !== $new_token ) {
                $manager->destroy( $current_token );
            }
            wp_clear_auth_cookie();

            self::audit(
                $user->ID,
                $user_login,
                'session_limit_blocked',
                sprintf( 'Login blocked - user already has %d active session(s) (limit: %d).', count( $sessions ) - 1, $max )
            );

            wp_safe_redirect( add_query_arg( 'reason', 'session_limit', wp_login_url() ) );
            exit;
        }

        // Default: destroy_oldest
        // Sort sessions by login time (ascending) and remove the oldest ones
        uasort( $sessions, function ( $a, $b ) {
            return ( $a['login'] ?? 0 ) <=> ( $b['login'] ?? 0 );
        });

        // $sessions is keyed by VERIFIER - remove the oldest (count - max) entries.
        $verifiers_to_remove = array_slice( array_keys( $sessions ), 0, count( $sessions ) - $max );
        $fingerprints        = (array) get_user_meta( $user->ID, self::META_FINGERPRINTS, true );
        $activity_map        = (array) get_user_meta( $user->ID, self::META_LAST_ACTIVITY, true );

        foreach ( $verifiers_to_remove as $verifier ) {
            // Use direct session_tokens meta manipulation - $manager->destroy()
            // would double-hash the already-hashed verifier and silently do nothing.
            self::destroy_session_by_verifier( $user->ID, $verifier );
            unset( $fingerprints[ $verifier ], $activity_map[ $verifier ] );
        }

        update_user_meta( $user->ID, self::META_FINGERPRINTS, $fingerprints );
        update_user_meta( $user->ID, self::META_LAST_ACTIVITY, $activity_map );

        self::audit(
            $user->ID,
            $user_login,
            'session_limit_enforced',
            sprintf(
                'Destroyed %d oldest session(s) to stay within the limit of %d.',
                count( $verifiers_to_remove ),
                $max
            )
        );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 4. SESSION ACTIVITY MONITORING & IDLE TIMEOUT
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Update the last-activity timestamp for the current session
     * and enforce idle timeout.
     */
    public static function track_activity(): void {
        if ( ! is_user_logged_in() ) {
            return;
        }

        $user_id = get_current_user_id();
        $token   = wp_get_session_token();
        if ( ! $token ) {
            return;
        }

        $verifier = self::verifier( $token );
        $activity = (array) get_user_meta( $user_id, self::META_LAST_ACTIVITY, true );
        $now      = time();

        // Exempt admins - skip idle timeout but still track activity
        $admin_exempt = get_option( 'aswp_session_exempt_admins', true ) && current_user_can( 'manage_options' );

        // Idle timeout check (skip for exempt admins)
        $idle_timeout = \FortressWP\SettingsSpec::int( 'aswp_session_idle_timeout' );
        // Activity is written at most once a minute, so a timeout shorter
        // than two minutes logged out people who were using the site.
        if ( $idle_timeout > 0 && $idle_timeout < 120 ) {
            $idle_timeout = 120;
        }
        if ( ! $admin_exempt && $idle_timeout > 0 && isset( $activity[ $verifier ] ) ) {
            $last = (int) $activity[ $verifier ];
            if ( ( $now - $last ) > $idle_timeout ) {
                self::audit(
                    $user_id,
                    wp_get_current_user()->user_login,
                    'session_idle_timeout',
                    sprintf(
                        'Session expired after %d seconds of inactivity (limit: %d).',
                        $now - $last,
                        $idle_timeout
                    )
                );

                // Destroy only this session - $token is raw; WP hashes it internally.
                $manager = \WP_Session_Tokens::get_instance( $user_id );
                $manager->destroy( $token );

                // Clean stored data for this token, keyed by verifier.
                unset( $activity[ $verifier ] );
                update_user_meta( $user_id, self::META_LAST_ACTIVITY, $activity );

                $fingerprints = (array) get_user_meta( $user_id, self::META_FINGERPRINTS, true );
                unset( $fingerprints[ $verifier ] );
                update_user_meta( $user_id, self::META_FINGERPRINTS, $fingerprints );

                wp_clear_auth_cookie();
                wp_safe_redirect( add_query_arg( 'reason', 'idle_timeout', wp_login_url() ) );
                exit;
            }
        }

        // Throttle activity updates - write at most once every 60 seconds
        if ( ! isset( $activity[ $verifier ] ) || ( $now - (int) $activity[ $verifier ] ) > 60 ) {
            $activity[ $verifier ] = $now;
            update_user_meta( $user_id, self::META_LAST_ACTIVITY, $activity );
        }
    }

    /**
     * Get all active sessions for a user with metadata.
     *
     * @param int $user_id  User ID.
     * @return array Array of session data with added fingerprint/activity info.
     */
    public static function get_active_sessions( int $user_id ): array {
        $manager  = \WP_Session_Tokens::get_instance( $user_id );
        $sessions = $manager->get_all();
        $activity = (array) get_user_meta( $user_id, self::META_LAST_ACTIVITY, true );

        // $sessions keys are already verifiers - match the same hash derived
        // from the current raw token instead of comparing raw-to-verifier.
        $current_raw_token = ( get_current_user_id() === $user_id ) ? wp_get_session_token() : '';
        $current_verifier  = $current_raw_token ? self::verifier( $current_raw_token ) : '';

        $result = [];
        foreach ( $sessions as $verifier => $session ) {
            $result[] = [
                'token_hash'    => substr( $verifier, 0, 12 ) . '...',
                'login'         => isset( $session['login'] ) ? wp_date( 'Y-m-d H:i:s', $session['login'] ) : '',
                'expiration'    => isset( $session['expiration'] ) ? wp_date( 'Y-m-d H:i:s', $session['expiration'] ) : '',
                'ip'            => $session['ip'] ?? '',
                'ua'            => $session['ua'] ?? '',
                'last_activity' => isset( $activity[ $verifier ] )
                    ? wp_date( 'Y-m-d H:i:s', (int) $activity[ $verifier ] )
                    : '',
                'is_current'    => ( $verifier === $current_verifier ),
            ];
        }

        return $result;
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 5. AJAX HANDLERS
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * AJAX: Return the current user's sessions and security status.
     */
    public static function ajax_get_session_info(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) {
            wp_send_json_error( [ 'message' => 'Not authenticated.' ], 403 );
        }

        $user_id  = get_current_user_id();
        $sessions = self::get_active_sessions( $user_id );

        wp_send_json_success( [
            'sessions' => $sessions,
            'security' => [
                'binding_enabled' => (bool) get_option( 'aswp_session_binding', true ),
                'bind_ip'         => (bool) get_option( 'aswp_session_bind_ip', false ),
                'bind_ua'         => (bool) get_option( 'aswp_session_bind_ua', true ),
                'httponly'         => (bool) get_option( 'aswp_session_httponly', true ),
                'secure'           => self::should_force_secure(),
                'samesite'         => self::get_samesite_value(),
                'max_sessions'     => (int) get_option( 'aswp_max_sessions', 3 ),
                'idle_timeout'     => (int) get_option( 'aswp_session_idle_timeout', 0 ),
            ],
        ] );
    }

    /**
     * AJAX: Admin can destroy all sessions for a specific user.
     */
    public static function ajax_destroy_user_sessions(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        $target_user_id = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
        if ( ! $target_user_id || ! get_user_by( 'id', $target_user_id ) ) {
            wp_send_json_error( [ 'message' => 'Invalid user ID.' ] );
        }
        if ( ! self::can_manage_sessions_of( $target_user_id ) ) {
            wp_send_json_error( [ 'message' => 'That account does not belong to this site.' ], 403 );
        }

        // For your own account, "log out everywhere" means everywhere ELSE:
        // ending the session making this request would just lock you out of
        // the page you are on.
        if ( get_current_user_id() === $target_user_id ) {
            $before = count( \WP_Session_Tokens::get_instance( $target_user_id )->get_all() );
            wp_destroy_other_sessions();
            $ended = max( 0, $before - 1 );
            self::audit( $target_user_id, wp_get_current_user()->user_login, 'admin_destroy_sessions', sprintf( 'Ended %d other session(s) of their own account.', $ended ) );
            wp_send_json_success( [ 'message' => sprintf( 'Ended %d other session(s) of your account. This one stays signed in.', $ended ) ] );
        }

        $count = self::destroy_user_sessions( $target_user_id );

        $target_user = get_user_by( 'id', $target_user_id );
        self::audit(
            get_current_user_id(),
            wp_get_current_user()->user_login,
            'admin_destroy_sessions',
            sprintf(
                'Admin destroyed %d session(s) for user #%d (%s).',
                $count,
                $target_user_id,
                $target_user ? $target_user->user_login : 'unknown'
            )
        );

        wp_send_json_success( [
            'message' => sprintf( '%d session(s) destroyed for user #%d.', $count, $target_user_id ),
        ] );
    }

    /**
     * AJAX: everyone with an active login session, newest login first.
     *
     * Read straight from the session_tokens user meta in one query instead of
     * loading every user (the stats handler below does that, and on a site
     * with thousands of customers it takes seconds). Sites that store
     * sessions elsewhere through the session_token_manager filter show an
     * empty list and say so.
     */
    public static function ajax_list_sessions(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        global $wpdb;
        $cap   = 20000;
        $scope = is_multisite() && ! is_super_admin();
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one read of the session meta; newest rows first so a capped read keeps the latest logins
        if ( $scope ) {
            // A site administrator sees this site's members only: the join on
            // this site's capabilities key does the membership test in SQL.
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT s.user_id, s.meta_value FROM {$wpdb->usermeta} s
                   JOIN {$wpdb->usermeta} c ON c.user_id = s.user_id AND c.meta_key = %s
                  WHERE s.meta_key = %s ORDER BY s.umeta_id DESC LIMIT %d",
                $wpdb->get_blog_prefix() . 'capabilities',
                'session_tokens',
                $cap
            ) );
        } else {
            $rows = $wpdb->get_results( $wpdb->prepare(
                "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s ORDER BY umeta_id DESC LIMIT %d",
                'session_tokens',
                $cap
            ) );
        }
        // phpcs:enable
        $rows = is_array( $rows ) ? $rows : [];

        // Super admins are hidden from site administrators.
        $hidden = [];
        if ( $scope ) {
            foreach ( (array) get_super_admins() as $login ) {
                $u = get_user_by( 'login', $login );
                if ( $u ) {
                    $hidden[ (int) $u->ID ] = true;
                }
            }
        }

        // First pass: live sessions per account, from the meta alone - no
        // user objects yet, however many accounts are logged in.
        $now  = time();
        $live = [];
        foreach ( $rows as $row ) {
            $uid = (int) $row->user_id;
            if ( isset( $hidden[ $uid ] ) ) continue;
            $sessions = maybe_unserialize( $row->meta_value );
            if ( ! is_array( $sessions ) ) continue;
            $current = array_values( array_filter( $sessions, static fn( $s ) => is_array( $s ) && (int) ( $s['expiration'] ?? 0 ) > $now ) );
            if ( ! $current ) continue;
            usort( $current, static fn( $a, $b ) => (int) ( $b['login'] ?? 0 ) <=> (int) ( $a['login'] ?? 0 ) );
            $live[ $uid ] = $current;
        }
        uasort( $live, static fn( $a, $b ) => (int) ( $b[0]['login'] ?? 0 ) <=> (int) ( $a[0]['login'] ?? 0 ) );

        // Second pass: load and describe only the accounts that are shown.
        $shown = array_slice( $live, 0, 200, true );
        cache_users( array_keys( $shown ) );
        $users = [];
        foreach ( $shown as $uid => $sessions ) {
            $user = get_userdata( $uid );
            if ( ! $user ) continue;
            $latest  = $sessions[0];
            $users[] = [
                'user_id'    => (int) $user->ID,
                'login'      => $user->user_login,
                'name'       => $user->display_name,
                'roles'      => array_values( $user->roles ),
                'sessions'   => count( $sessions ),
                'last_login' => isset( $latest['login'] ) ? wp_date( 'Y-m-d H:i:s', (int) $latest['login'] ) : '',
                'last_ip'    => (string) ( $latest['ip'] ?? '' ),
                'last_ua'    => mb_substr( (string) ( $latest['ua'] ?? '' ), 0, 160 ),
                'ips'        => array_values( array_unique( array_filter( array_map( static fn( $s ) => (string) ( $s['ip'] ?? '' ), $sessions ) ) ) ),
                'is_me'      => (int) $user->ID === get_current_user_id(),
                'edit_url'   => get_edit_user_link( $user->ID ),
            ];
        }

        wp_send_json_success( [
            'users'       => $users,
            'total_users' => count( $live ),
            'total'       => array_sum( array_map( 'count', $live ) ),
            'truncated'   => count( $rows ) >= $cap,
            'custom_store'=> has_filter( 'session_token_manager' ) ? true : false,
        ] );
    }

    /**
     * Sessions live in network-wide user meta. On multisite a site
     * administrator (manage_options on one site) may see and end sessions of
     * that site's members only, and never a super admin's; super admins see
     * everyone.
     */
    private static function can_manage_sessions_of( int $user_id ): bool {
        if ( ! is_multisite() || is_super_admin() ) {
            return true;
        }
        return is_user_member_of_blog( $user_id ) && ! is_super_admin( $user_id );
    }

    /**
     * AJAX: Return aggregate session statistics.
     */
    public static function ajax_get_session_stats(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        global $wpdb;

        // Count total active sessions across all users
        $users = get_users( [ 'fields' => 'ID' ] );
        $total_sessions      = 0;
        $users_with_multiple = 0;

        foreach ( $users as $uid ) {
            $manager  = \WP_Session_Tokens::get_instance( (int) $uid );
            $sessions = $manager->get_all();
            $count    = count( $sessions );
            $total_sessions += $count;
            if ( $count > 1 ) {
                $users_with_multiple++;
            }
        }

        // Recent hijack attempts (last 7 days)
        $cutoff_7d = wp_date( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $hijack_count = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_audit_log
             WHERE action = %s AND created_at >= %s",
            'session_hijack_detected',
            $cutoff_7d
        ) );

        // Recent idle timeouts (last 7 days)
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $idle_count = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_audit_log
             WHERE action = %s AND created_at >= %s",
            'session_idle_timeout',
            $cutoff_7d
        ) );

        wp_send_json_success( [
            'total_active_sessions'     => $total_sessions,
            'users_with_multiple'       => $users_with_multiple,
            'hijack_attempts_7d'        => $hijack_count,
            'idle_timeouts_7d'          => $idle_count,
            'max_sessions_setting'      => (int) get_option( 'aswp_max_sessions', 3 ),
            'idle_timeout_setting'      => (int) get_option( 'aswp_session_idle_timeout', 0 ),
        ] );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 6. ADMIN KILL SWITCH
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Destroy ALL sessions across all users except the current admin's session.
     * Intended for post-breach emergency response.
     *
     * @return int Number of sessions destroyed.
     */
    public static function destroy_all_sessions_except_current(): int {
        $current_user_id   = get_current_user_id();
        $current_raw_token = wp_get_session_token();
        $current_verifier  = $current_raw_token ? self::verifier( $current_raw_token ) : '';
        $destroyed         = 0;

        $users = get_users( [ 'fields' => 'ID' ] );
        foreach ( $users as $uid ) {
            $uid      = (int) $uid;
            $manager  = \WP_Session_Tokens::get_instance( $uid );
            $sessions = $manager->get_all();

            if ( empty( $sessions ) ) {
                continue;
            }

            if ( $uid === $current_user_id && '' !== $current_verifier ) {
                // Destroy every session on this user except the current one -
                // $sessions is keyed by verifier, so compare verifier-to-verifier.
                foreach ( array_keys( $sessions ) as $verifier ) {
                    if ( $verifier !== $current_verifier ) {
                        self::destroy_session_by_verifier( $uid, $verifier );
                        $destroyed++;
                    }
                }
            } else {
                $destroyed += count( $sessions );
                $manager->destroy_all();
            }

            // Clear associated meta
            delete_user_meta( $uid, self::META_FINGERPRINTS );
            delete_user_meta( $uid, self::META_LAST_ACTIVITY );
        }

        // Restore the current user's fingerprint and activity, keyed by verifier.
        if ( '' !== $current_verifier ) {
            update_user_meta( $current_user_id, self::META_FINGERPRINTS, [
                $current_verifier => self::compute_fingerprint(),
            ] );
            update_user_meta( $current_user_id, self::META_LAST_ACTIVITY, [
                $current_verifier => time(),
            ] );
        }

        self::audit(
            $current_user_id,
            wp_get_current_user()->user_login,
            'emergency_session_purge',
            sprintf( 'Destroyed %d session(s) across all users (kept current admin session).', $destroyed )
        );

        return $destroyed;
    }

    /**
     * Destroy all sessions for a specific user.
     *
     * @param int $user_id  User ID.
     * @return int Number of sessions destroyed.
     */
    public static function destroy_user_sessions( int $user_id ): int {
        $manager  = \WP_Session_Tokens::get_instance( $user_id );
        $sessions = $manager->get_all();
        $count    = count( $sessions );

        if ( $count > 0 ) {
            $manager->destroy_all();
        }

        // Clean associated meta
        delete_user_meta( $user_id, self::META_FINGERPRINTS );
        delete_user_meta( $user_id, self::META_LAST_ACTIVITY );

        return $count;
    }

    // ═════════════════════════════════════════════════════════════════════════
    // PRIVATE HELPERS
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Determine whether the Secure flag should be forced on cookies.
     */
    private static function should_force_secure(): bool {
        if ( ! get_option( 'aswp_session_secure', true ) ) {
            return false;
        }
        return is_ssl();
    }

    /**
     * Return the sanitized SameSite attribute value.
     */
    private static function get_samesite_value(): string {
        $value = get_option( 'aswp_session_samesite', 'Lax' );
        $allowed = [ 'Strict', 'Lax', 'None' ];
        return in_array( $value, $allowed, true ) ? $value : 'Lax';
    }

    /**
     * Write an entry to the audit log table.
     *
     * @param int    $user_id     Acting user ID.
     * @param string $username    Acting username.
     * @param string $action      Action identifier.
     * @param string $description Human-readable description.
     */
    private static function audit( int $user_id, string $username, string $action, string $description ): void {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => $user_id,
                'username'    => $username,
                'action'      => $action,
                'object_type' => 'session',
                'description' => $description,
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }
}

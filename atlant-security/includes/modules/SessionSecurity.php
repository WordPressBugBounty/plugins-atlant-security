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
     * We key our fingerprint and activity maps by the SAME verifier, so they
     * line up with sessions_by_verifier().
     *
     * @param string $raw_token Raw session token as stored in the auth cookie.
     * @return string SHA-256 verifier used as the meta-array key.
     */
    private static function verifier( string $raw_token ): string {
        return hash( 'sha256', $raw_token );
    }

    /**
     * A user's live sessions, keyed by verifier.
     *
     * `WP_Session_Tokens::get_all()` cannot give the keys: it returns
     * `array_values()` of the sessions, numbered 0, 1, 2... Until 1.1.52 the
     * session limit took those numbers for verifiers, found no session under
     * any of them and removed nothing, while its audit entry said "Destroyed
     * 394 oldest session(s)". The manager's own get_sessions() has them by
     * verifier; it is protected, so it is called from the class's scope. That
     * works for the user-meta store and for any store a plugin puts in its
     * place through the session_token_manager filter.
     *
     * @return array<string, array> verifier => session
     */
    private static function sessions_by_verifier( int $user_id ): array {
        $manager = \WP_Session_Tokens::get_instance( $user_id );
        $read    = \Closure::bind(
            function (): array {
                return array_filter( (array) $this->get_sessions(), fn( $s ) => is_array( $s ) && $this->is_still_valid( $s ) );
            },
            $manager,
            \WP_Session_Tokens::class
        );
        return $read();
    }

    /**
     * End the sessions with these verifiers, through the session manager.
     * The user-meta store is rewritten once, however many there are (a site
     * that once had two-year login cookies can hold hundreds per user).
     *
     * @param string[] $verifiers
     * @return int How many of them existed and were ended.
     */
    private static function end_sessions( int $user_id, array $verifiers ): int {
        if ( ! $verifiers ) {
            return 0;
        }
        $manager = \WP_Session_Tokens::get_instance( $user_id );
        if ( \WP_User_Meta_Session_Tokens::class === get_class( $manager ) ) { // not a subclass: it may keep sessions elsewhere
            $drop = \Closure::bind(
                function ( array $verifiers ): int {
                    $sessions = (array) $this->get_sessions();
                    $before   = count( $sessions );
                    foreach ( $verifiers as $v ) {
                        unset( $sessions[ $v ] );
                    }
                    if ( count( $sessions ) !== $before ) {
                        $this->update_sessions( $sessions );
                    }
                    return $before - count( $sessions );
                },
                $manager,
                \WP_User_Meta_Session_Tokens::class
            );
        } else {
            $drop = \Closure::bind(
                function ( array $verifiers ): int {
                    $ended = 0;
                    foreach ( $verifiers as $v ) {
                        if ( null !== $this->get_session( $v ) ) {
                            $this->update_session( $v, null );
                            $ended++;
                        }
                    }
                    return $ended;
                },
                $manager,
                \WP_Session_Tokens::class
            );
        }
        return $drop( array_values( $verifiers ) );
    }

    /**
     * Keep only the fingerprint and activity entries of sessions that still
     * exist (they were never removed with their sessions, so they grew with
     * every login).
     *
     * @param array<string, mixed> $live verifier => session
     */
    private static function prune_session_maps( int $user_id, array $live ): void {
        foreach ( [ self::META_FINGERPRINTS, self::META_LAST_ACTIVITY ] as $key ) {
            $map  = get_user_meta( $user_id, $key, true );
            $map  = is_array( $map ) ? $map : [];
            $kept = array_intersect_key( $map, $live );
            if ( count( $kept ) !== count( $map ) ) {
                update_user_meta( $user_id, $key, $kept );
            }
        }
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
        // ...and sign the requests the site sends to itself with a user's
        // cookies, which carry WordPress's User-Agent (see sign_self_request()).
        add_filter( 'http_request_args', [ __CLASS__, 'sign_self_request' ], PHP_INT_MAX, 2 );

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

        // The site's own request on this user's behalf (signed when it was
        // sent, see sign_self_request()): not a different client. Checked
        // before anything is stored, or a session with no fingerprint yet
        // would be bound to WordPress's User-Agent and the user's next click
        // would end it.
        if ( self::is_signed_self_request( $token ) ) {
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

    /** Header that marks a request the site sent to itself for a logged-in user. */
    private const SELF_HEADER = 'X-Aswp-Self';

    /** How long a signature is accepted, in seconds. */
    private const SELF_TTL = 60;

    /**
     * Sign a request this site sends to itself with the current user's
     * cookies.
     *
     * WooCommerce's Action Scheduler (`as_async_request_queue_runner`), every
     * plugin built on WP_Async_Request / WP_Background_Process, and Site
     * Health's loopback tests post to admin-ajax.php or wp-admin with the
     * visitor's cookies and WordPress's own User-Agent ("WordPress/7.2;
     * https://..."). Until 1.1.52 that User-Agent did not match the session's,
     * so the visitor's real session was ended as hijacked, as often as once a
     * minute on a busy shop. A User-Agent or an address cannot tell such a
     * request from a forged one, so the request carries an HMAC of the session
     * it is for, keyed with the site's auth salt; only this site can make one.
     * It waives the User-Agent / address binding for that session only, for
     * one minute, and grants nothing without the session's own cookie.
     *
     * @param mixed  $args Request arguments.
     * @param string $url  Request URL.
     * @return mixed
     */
    public static function sign_self_request( $args, $url = '' ) {
        if ( ! is_array( $args ) || empty( $args['cookies'] ) || ! is_string( $url ) ) {
            return $args;
        }
        if ( ! get_option( 'aswp_session_binding', true ) || ! self::is_own_url( $url ) || ! is_user_logged_in() ) {
            return $args;
        }
        $headers = $args['headers'] ?? [];
        if ( ! is_array( $headers ) ) {
            return $args; // a raw header string: left as the caller wrote it
        }
        $token = wp_get_session_token();
        if ( '' === (string) $token ) {
            return $args;
        }
        $now                           = time();
        $headers[ self::SELF_HEADER ] = $now . '.' . self::self_mac( $token, $now );
        $args['headers']               = $headers;
        return $args;
    }

    /**
     * Does this request carry a valid signature for this session?
     */
    private static function is_signed_self_request( string $token ): bool {
        $raw = isset( $_SERVER['HTTP_X_ASWP_SELF'] ) ? (string) wp_unslash( $_SERVER['HTTP_X_ASWP_SELF'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- matched against a strict pattern below
        if ( ! preg_match( '/^(\d{9,11})\.([0-9a-f]{64})$/', $raw, $m ) ) {
            return false;
        }
        $when = (int) $m[1];
        $now  = time();
        if ( $when < $now - self::SELF_TTL || $when > $now + 60 ) {
            return false;
        }
        return hash_equals( self::self_mac( $token, $when ), $m[2] );
    }

    private static function self_mac( string $token, int $when ): string {
        return hash_hmac( 'sha256', 'aswp-self-request|' . self::verifier( $token ) . '|' . $when, wp_salt( 'auth' ) );
    }

    /**
     * Is this URL on this site's own host and port (home or WordPress
     * address, over http or https)?
     */
    private static function is_own_url( string $url ): bool {
        $target = self::host_and_port( $url );
        if ( null === $target ) {
            return false;
        }
        foreach ( [ home_url(), site_url() ] as $own ) {
            $mine = self::host_and_port( $own );
            if ( null !== $mine && $mine[0] === $target[0]
                && ( $mine[1] === $target[1] || ( in_array( $mine[1], [ 80, 443 ], true ) && in_array( $target[1], [ 80, 443 ], true ) ) ) ) {
                return true;
            }
        }
        return false;
    }

    /** @return array{0:string,1:int}|null */
    private static function host_and_port( string $url ): ?array {
        $parts = wp_parse_url( $url );
        if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
            return null;
        }
        $default = 'http' === strtolower( (string) ( $parts['scheme'] ?? '' ) ) ? 80 : 443;
        return [ strtolower( (string) $parts['host'] ), (int) ( $parts['port'] ?? $default ) ];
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
                'Session fingerprint mismatch for user #%d (%s). IP: %s, UA: %s, Request: %s',
                $user_id,
                $user ? $user->user_login : 'unknown',
                $ip,
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- UA already sanitized via sanitize_text_field
                isset( $_SERVER['HTTP_USER_AGENT'] )
                    ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 200 )
                    : 'empty',
                self::request_summary()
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

    /**
     * Method, path and AJAX action of this request, for the audit log: enough
     * to see which request ended a session. The rest of the query string is
     * left out (it can hold nonces, keys or personal data).
     */
    private static function request_summary(): string {
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
        $uri    = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only the path is kept, sanitized below
        $path   = (string) wp_parse_url( $uri, PHP_URL_PATH );
        $path   = substr( sanitize_text_field( '' !== $path ? $path : '/' ), 0, 150 );
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read for the log line only
        $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? substr( sanitize_key( wp_unslash( $_REQUEST['action'] ) ), 0, 80 ) : '';
        return $method . ' ' . $path . ( '' !== $action ? ' (action=' . $action . ')' : '' );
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

        // Default: destroy_oldest. Oldest login first; the session this login
        // has just created is never a candidate, whatever its login time says
        // (nor, when a plugin fires wp_login without a new cookie, is the
        // session in use).
        $by_verifier = self::sessions_by_verifier( (int) $user->ID );
        $keep_token  = (string) ( self::$minted_tokens[ (int) $user->ID ] ?? wp_get_session_token() );
        $candidates  = $by_verifier;
        if ( '' !== $keep_token ) {
            unset( $candidates[ self::verifier( $keep_token ) ] );
        }
        uasort( $candidates, static function ( $a, $b ) {
            return (int) ( $a['login'] ?? 0 ) <=> (int) ( $b['login'] ?? 0 );
        } );

        $excess = count( $by_verifier ) - $max;
        if ( $excess <= 0 ) {
            return;
        }
        $verifiers_to_remove = array_slice( array_keys( $candidates ), 0, $excess );
        $ended               = self::end_sessions( (int) $user->ID, $verifiers_to_remove );

        self::prune_session_maps( (int) $user->ID, self::sessions_by_verifier( (int) $user->ID ) );

        self::audit(
            $user->ID,
            $user_login,
            'session_limit_enforced',
            sprintf(
                'Destroyed %d oldest session(s) to stay within the limit of %d.',
                $ended,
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

        // The site's own background requests are not the user being active.
        if ( self::is_signed_self_request( $token ) ) {
            return;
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
        $sessions = self::sessions_by_verifier( $user_id );
        $activity = (array) get_user_meta( $user_id, self::META_LAST_ACTIVITY, true );

        // Keyed by verifier - match the same hash derived from the current
        // raw token instead of comparing raw-to-verifier.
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
                // Every session of this user except the current one.
                $others     = array_diff( array_keys( self::sessions_by_verifier( $uid ) ), [ $current_verifier ] );
                $destroyed += self::end_sessions( $uid, $others );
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

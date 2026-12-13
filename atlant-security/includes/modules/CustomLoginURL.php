<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Custom Login URL
 *
 * Moves wp-login.php to a secret slug (e.g. /go-login/).
 * - Direct access to /wp-login.php → 404 (never 403, never redirect)
 * - Direct access to /wp-admin/ when not logged in → 404
 * - The secret URL works exactly like wp-login.php
 * - Works with standard WP redirects, password-protected posts, etc.
 * - Zero effect on authenticated users (admin bar, etc.)
 * - Whitelisted IPs always get through regardless
 */
class CustomLoginURL {

    private static string $slug = '';

    /** True when this request is for the custom login address (see mark_login_request). */
    private static bool $serving = false;

    public static function init(): void {
        if ( ! get_option( 'aswp_custom_login_enabled', false ) ) return;

        // Safe-mode kill switch - disable ALL blocking.
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

        self::$slug = self::get_slug();
        if ( ! self::$slug ) return;

        // Rewrite: intercept the secret URL → serve wp-login.php
        add_action( 'init',              [ __CLASS__, 'add_rewrite'         ], 1   );
        add_filter( 'query_vars',        [ __CLASS__, 'add_query_var'       ]      );

        // Served on wp_loaded when recognised early (end of this method);
        // otherwise here, for a request recognised only later (a language
        // plugin can change home_url() after this module starts).
        add_action( 'template_redirect', [ __CLASS__, 'handle_request'      ], 1   );

        // Block direct access to the real wp-login.php and wp-admin
        add_action( 'login_init',        [ __CLASS__, 'block_real_login'    ]      );
        add_action( 'init',              [ __CLASS__, 'block_wpadmin_unauth' ], 1  );
        add_action( 'init',              [ __CLASS__, 'block_wp_register'   ], 1   );

        // Core sends /login, /admin and /dashboard to the login address when
        // nothing else answers them (wp_redirect_admin_locations), which hands
        // the secret address to anyone who asks for /login.
        remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );

        // Rewrite all login URLs throughout WP to use the custom slug
        add_filter( 'login_url',         [ __CLASS__, 'filter_login_url'    ], 10, 3 );
        add_filter( 'logout_url',        [ __CLASS__, 'filter_logout_url'   ], 10, 2 );
        add_filter( 'lostpassword_url',  [ __CLASS__, 'filter_lostpw_url'   ], 10, 2 );
        add_filter( 'register_url',      [ __CLASS__, 'filter_register_url' ]      );
        add_filter( 'network_site_url',  [ __CLASS__, 'filter_network_url'  ], 10, 3 );
        add_filter( 'site_url',          [ __CLASS__, 'filter_site_url'     ], 10, 4 );
        add_filter( 'wp_redirect',       [ __CLASS__, 'filter_redirect'     ], 10, 2 );

        // Last, after every blocking hook above is in place: the login
        // address is recognised now, while plugins load, and the form is
        // served on wp_loaded, before WordPress handles the request as a
        // front-end page (as WPS Hide Login does). Until 1.1.47 it was served
        // on template_redirect, so up to then every other plugin and theme saw
        // an ordinary page: $pagenow was index.php and is_login() false, so
        // login-page styling and features that check either were left out,
        // and front-end handlers and optimizers ran on it.
        if ( self::uri_is_slug() ) {
            self::mark_login_request();
            add_action( 'wp_loaded', [ __CLASS__, 'handle_request' ], PHP_INT_MAX );
        }
    }

    // ── Slug management ───────────────────────────────────────────────────────

    public static function get_slug(): string {
        $slug = get_option( 'aswp_custom_login_slug', '' );
        if ( ! $slug ) {
            $slug = self::generate_slug();
            update_option( 'aswp_custom_login_slug', $slug );
        }
        return sanitize_title( $slug );
    }

    public static function generate_slug(): string {
        // Removed `login` and `admin` from the pool - generated slugs were
        // structurally guessable (`login-XXXXXX`, `admin-XXXXXX`) and the
        // reserved-words check only catches exact matches, not these prefixes.
        $words = [ 'gate', 'enter', 'access', 'panel', 'portal', 'secure', 'sign', 'auth', 'haven', 'vault' ];
        return $words[ array_rand( $words ) ] . '-' . wp_generate_password( 6, false );
    }

    public static function reset_slug(): string {
        $slug = self::generate_slug();
        update_option( 'aswp_custom_login_slug', $slug );
        self::flush_rewrite();
        return $slug;
    }

    // ── Rewrite rule ──────────────────────────────────────────────────────────

    public static function add_rewrite(): void {
        add_rewrite_rule(
            '^' . preg_quote( self::$slug, '/' ) . '/?$',
            'index.php?aswp_login=1',
            'top'
        );
    }

    public static function add_query_var( array $vars ): array {
        $vars[] = 'aswp_login';
        return $vars;
    }

    public static function handle_request(): void {
        // Serve the form only when the address asked for IS the secret slug.
        // Until 1.1.42 the `aswp_login` query variable on its own was enough,
        // and a public query variable can be set by anyone on any URL: a
        // request for /?aswp_login=1 got the login form, whose action is the
        // secret address. The rewrite rule and the variable stay registered
        // (they keep WordPress from treating the slug as a 404), but the path
        // decides.
        if ( ! self::uri_is_slug() ) {
            return;
        }
        self::serve_login();
    }

    /**
     * True when the current REQUEST_URI path is exactly the custom slug.
     * Handles installs in a subdirectory by stripping the home path prefix,
     * and "index.php/slug" for sites whose permalinks carry index.php.
     */
    private static function uri_is_slug(): bool {
        if ( '' === self::$slug ) {
            return false;
        }
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- path only, compared not stored
        // Only the part before "?" is the path. (wp_parse_url() reads a
        // leading "//" as a host name, so it is not used on a bare path.)
        $req_path  = trim( (string) strtok( (string) $uri, '?' ), '/' );
        $home_path = trim( (string) wp_parse_url( home_url(), PHP_URL_PATH ), '/' );
        if ( '' !== $home_path && ( $req_path === $home_path || str_starts_with( $req_path, $home_path . '/' ) ) ) {
            $req_path = trim( substr( $req_path, strlen( $home_path ) ), '/' );
        }
        if ( $req_path === self::$slug || $req_path === 'index.php/' . self::$slug ) {
            return true;
        }
        // Plain or index permalinks: the address is the home page with the
        // slug as the query (see login_url_for()), and only there.
        return self::query_form()
            && ( '' === $req_path || 'index.php' === $req_path )
            && self::query_names_slug( (string) $uri );
    }

    /** "?slug" or "?slug=" with nothing after the "=", among other arguments. */
    private static function query_names_slug( string $uri ): bool {
        $pos = strpos( $uri, '?' );
        if ( false === $pos ) {
            return false;
        }
        parse_str( substr( $uri, $pos + 1 ), $args );
        return isset( $args[ self::$slug ] ) && '' === $args[ self::$slug ];
    }

    /**
     * Pretty permalinks are off. Then the server does not pass /slug/ to
     * WordPress at all on Apache (the rewrite rules in .htaccess are written
     * only for pretty permalinks), so until 1.1.47 the login address gave the
     * server's 404 page on such sites and only a whitelisted address could
     * log in.
     */
    private static function plain_permalinks(): bool {
        return '' === (string) get_option( 'permalink_structure', '' );
    }

    /**
     * The login address is /?slug: plain permalinks, or "almost pretty" ones
     * (/index.php/%postname%/, for servers without rewriting, where /slug/ is
     * the server's 404 page). Not /index.php/slug/ there: core's is_login()
     * looks for the script name ("/index.php") inside wp_login_url(), so that
     * address would make it true on every page of the site.
     */
    private static function query_form(): bool {
        return self::plain_permalinks()
            || str_starts_with( (string) get_option( 'permalink_structure', '' ), '/index.php' );
    }

    /**
     * The login page's address for a slug: /slug/, or /?slug with plain or
     * index permalinks (the form WPS Hide Login uses with plain ones), which
     * every server passes to WordPress.
     */
    public static function login_url_for( string $slug ): string {
        return self::query_form()
            ? home_url( '/' ) . '?' . $slug
            : home_url( '/' . $slug . '/' );
    }

    /**
     * True when this request is for the custom login address. Used by the
     * Emergency Lockdown gate, which must let the login page through.
     */
    public static function is_login_request(): bool {
        return self::uri_is_slug();
    }

    /**
     * The visitor may see the real wp-login.php: recovery link, admin grace
     * cookie, or a whitelisted address.
     */
    private static function visitor_is_exempt(): bool {
        if ( self::has_valid_recovery_token() ) return true;
        if ( self::has_admin_grace_cookie() )   return true;
        $ip = \FortressWP\RequestLogger::get_real_ip();
        return class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip );
    }

    /**
     * Serve wp-login.php IN PLACE — never via redirect.
     *
     * THE BUG THIS FIXES: the previous version generated a token and did
     * wp_safe_redirect() to wp-login.php. That works for the initial GET,
     * but the login FORM posts back to the custom slug (its action is
     * site_url('wp-login.php','login_post'), which our filter swaps to the
     * slug). A 302 redirect turns that POST into a GET and silently drops
     * the username/password, so wp-login.php just re-rendered the empty
     * form. Result: "valid credentials bounce back to the login page,"
     * exactly as reported - and it varied by server because some stacks
     * collapse/forward POST bodies differently.
     *
     * Including wp-login.php in the SAME request preserves $_POST, nonces,
     * the test cookie, and redirect_to. Re-including wp-login.php is safe:
     * its top-level `require wp-load.php` resolves to already-loaded
     * require_once includes and is a harmless no-op. All login_* hooks
     * (e.g. 2FA's login_form_aswp2fa) fire normally, so this is also more
     * compatible than the redirect approach, not less.
     */
    private static function serve_login(): void {
        // Authorize our own include so block_real_login() lets it through.
        self::mark_login_request();

        if ( ! headers_sent() ) {
            // The slug request may have been resolved as a 404 by the main
            // query; force a clean 200 before wp-login.php takes over.
            status_header( 200 );
            nocache_headers();
            self::send_own_headers();
        }
        // The address is an ordinary front-end URL to a page cache, and the
        // form differs per visitor (no CAPTCHA widget for a whitelisted
        // address or an administrator's browser): a cached copy of that one
        // would give everyone a form that can only fail.
        if ( ! defined( 'DONOTCACHEPAGE' ) ) {
            define( 'DONOTCACHEPAGE', true );
        }

        // wp-login.php sets these at its top level and login_header(),
        // login_footer() and the "session expired" box read them as globals.
        // Included inside this method they would be local to it, so until
        // 1.1.47 the page had the body class "login-action-" instead of
        // "login-action-login" (styling keyed to it was lost), and the box
        // in wp-admin never closed after logging in. WPS Hide Login does the
        // same.
        global $error, $interim_login, $action, $user_login;

        require_once ABSPATH . 'wp-login.php';
        exit;
    }

    /**
     * Make WordPress, themes and other plugins treat this request as the
     * login page: $pagenow is wp-login.php, and is_login() (core, since 6.1:
     * the script name is part of wp_login_url()) is true.
     */
    private static function mark_login_request(): void {
        self::$serving      = true;
        $GLOBALS['pagenow'] = 'wp-login.php';
        $url   = self::login_url_for( self::$slug );
        $path  = (string) wp_parse_url( $url, PHP_URL_PATH );
        $query = (string) wp_parse_url( $url, PHP_URL_QUERY );
        if ( '' !== $path ) {
            $_SERVER['SCRIPT_NAME'] = $path . ( '' !== $query ? '?' . $query : '' );
        }
    }

    /**
     * This plugin's security headers go out on `send_headers`, which fires
     * only when WordPress handles a front-end request. The login page is
     * served before that, so they are sent here (it had them until 1.1.46,
     * when it was served after that point).
     */
    private static function send_own_headers(): void {
        if ( did_action( 'send_headers' ) ) {
            return;
        }
        $callbacks = [
            [ __NAMESPACE__ . '\\SessionSecurity', 'harden_php_session_cookie' ],
            [ __NAMESPACE__ . '\\SecurityHeaders', 'send_all' ],
            [ __NAMESPACE__ . '\\Hardening', 'send_security_headers' ],
        ];
        foreach ( $callbacks as $cb ) {
            if ( is_callable( $cb ) && false !== has_action( 'send_headers', $cb ) ) {
                call_user_func( $cb );
            }
        }
    }

    // ── Block real wp-login.php ───────────────────────────────────────────────

    public static function block_real_login(): void {
        // Our own in-place include of wp-login.php (via serve_login) — always allow.
        if ( self::$serving ) return;

        // Backward-compat: allow a request carrying a still-valid one-time
        // redirect token (from a pre-upgrade in-flight redirect).
        if ( ! empty( $_GET['aswp_token'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- one-time redirect token
            $token = sanitize_text_field( wp_unslash( $_GET['aswp_token'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $key   = 'aswp_login_token_' . wp_hash( $token );
            if ( get_transient( $key ) ) {
                delete_transient( $key ); // One-time use
                return;
            }
        }

        // The form on a password-protected post submits to
        // wp-login.php?action=postpass. That request shows no login form (it
        // sets a cookie and returns to the post), so it is let through here
        // and its address is no longer swapped for the secret one, which used
        // to print the secret address on every password-protected post.
        if ( self::is_postpass_request() ) return;

        // Recovery link, admin grace cookie, whitelisted address.
        if ( self::visitor_is_exempt() ) return;

        // Everyone else gets a 404 - NOT a redirect (a redirect would reveal the secret URL)
        self::send_404();
    }

    /**
     * True when wp-login.php is going to run its "postpass" branch and nothing
     * else. wp-login.php overrides the action when `key` or `checkemail` is in
     * the query, so those are ruled out here too.
     */
    private static function is_postpass_request(): bool {
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- reads the same request values wp-login.php routes on
        $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? (string) wp_unslash( $_REQUEST['action'] ) : '';
        if ( 'postpass' !== $action || isset( $_GET['key'] ) || isset( $_GET['checkemail'] ) ) {
            return false;
        }
        // phpcs:enable
        // wp-login.php has settled its own $action by the time login_init fires.
        return ! isset( $GLOBALS['action'] ) || 'postpass' === $GLOBALS['action'];
    }

    public static function block_wpadmin_unauth(): void {
        if ( ! get_option( 'aswp_custom_login_block_wpadmin', true ) ) return;

        // WP-CLI can run in the admin context (--context=admin) with nobody
        // logged in; it is not a visitor.
        if ( defined( 'WP_CLI' ) && WP_CLI ) return;

        // Already logged in - fine
        if ( is_user_logged_in() ) return;

        // Two signals, either is enough. is_admin() is WordPress's own answer
        // ("a wp-admin script is running"), which no spelling of the address
        // can dodge: until 1.1.42 only the raw address was compared, so
        // //wp-admin/ or /wp-%61dmin/ slipped past and WordPress then
        // redirected the visitor to the secret login address. The address is
        // still checked for requests under /wp-admin/ that reach index.php
        // because the file does not exist.
        $uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- path only, not stored
        $path = rawurldecode( (string) strtok( (string) $uri, '?' ) );
        $in_admin = is_admin();
        if ( ! $in_admin && ! preg_match( '#(?:^|/)wp-admin(?:/|$)#i', $path ) ) return;

        // admin-ajax.php and admin-post.php must stay reachable: plugins use
        // both for logged-out visitors, and neither sends anyone to the login
        // page. Decided by the script WordPress is actually running ($pagenow),
        // not by the address, which /wp-admin/index.php/admin-ajax.php faked.
        // wp_doing_ajax() is true only inside admin-ajax.php itself (it defines
        // DOING_AJAX), and covers servers whose PHP_SELF gives $pagenow no
        // file name.
        if ( $in_admin && ( wp_doing_ajax() || in_array( $GLOBALS['pagenow'] ?? '', [ 'admin-ajax.php', 'admin-post.php' ], true ) ) ) return;

        // Recovery link, admin grace cookie, whitelisted address.
        if ( self::visitor_is_exempt() ) return;

        self::send_404();
    }

    /**
     * wp-register.php is a stub that redirects to the registration form on the
     * login page, i.e. to the secret address. Answer it with a 404 instead.
     */
    public static function block_wp_register(): void {
        if ( 'wp-register.php' !== ( $GLOBALS['pagenow'] ?? '' ) ) return;
        if ( is_user_logged_in() || self::visitor_is_exempt() ) return;
        self::send_404();
    }

    private static function send_404(): void {
        global $wp_query;
        if ( $wp_query ) {
            $wp_query->set_404();
        }
        status_header( 404 );
        nocache_headers();

        // Try to load the theme's 404 template for a realistic 404
        $template = get_404_template();
        if ( $template ) {
            include $template;
        } else {
            echo '<!DOCTYPE html><html><head><title>404 Not Found</title></head>
<body><h1>Not Found</h1><p>The page you requested could not be found.</p></body></html>';
        }
        exit;
    }

    // ── URL filters - replace wp-login.php with our slug everywhere ───────────

    // ── URL filters ──────────────────────────────────────────────────────────
    // NONE of these callbacks declare scalar parameter types on purpose. A
    // filter callback receives whatever the caller of site_url() / wp_login_url()
    // / wp_redirect() / network_site_url() passed - and core itself passes
    // $scheme = null to the network_site_url filter by default, while themes and
    // plugins routinely pass null paths / redirects. A typed `string` parameter
    // turns that into an uncaught TypeError attributed to THIS plugin, i.e. a
    // fatal on every page where the call happens (1.1.24 was reported fataling
    // on wp-admin/index.php under WordPress 7.1 / PHP 8.3 for exactly this class
    // of bug). Guard the type inside and pass unexpected values through untouched.

    // The four filters below only swap a URL that still points at
    // wp-login.php. Core builds these URLs through site_url() /
    // network_site_url(), which are swapped above, so for core's own links
    // they change nothing. What they used to do was overwrite ANY page
    // another plugin had set: WooCommerce points lostpassword_url at its My
    // Account lost-password page (same priority, registered earlier), and
    // until 1.1.41 the "Lost your password?" link under WooCommerce's login
    // forms became the secret login address, shown to every visitor and
    // leading to the WordPress login form instead of the reset form.

    public static function filter_login_url( $url, $redirect = '', $force_reauth = false ) {
        if ( ! self::points_at_wp_login( $url ) ) return $url;
        $redirect = is_scalar( $redirect ) ? (string) $redirect : '';
        return self::swap( $url, '' !== $redirect ? [ 'redirect_to' => $redirect ] : [] );
    }

    public static function filter_logout_url( $url, $redirect = '' ) {
        return self::points_at_wp_login( $url ) ? self::swap( $url ) : $url;
    }

    public static function filter_lostpw_url( $url, $redirect = '' ) {
        return self::points_at_wp_login( $url ) ? self::swap( $url ) : $url;
    }

    public static function filter_register_url( $url ) {
        return self::points_at_wp_login( $url ) ? self::swap( $url ) : $url;
    }

    /** The URL's path, not a redirect_to in its query, is wp-login.php. */
    private static function points_at_wp_login( $url ): bool {
        return is_string( $url ) && 'wp-login.php' === basename( (string) wp_parse_url( $url, PHP_URL_PATH ) );
    }

    public static function filter_network_url( $url, $path = '', $scheme = null ) {
        // Core passes $scheme = null here by default - a `string $scheme` type
        // on this callback was a guaranteed fatal on multisite.
        if ( self::should_swap( $url ) ) return self::swap( $url );
        return $url;
    }

    public static function filter_site_url( $url, $path = '', $scheme = null, $blog_id = null ) {
        // get_site_url() hands $path through untouched, so site_url( null ) from
        // any theme or plugin used to fatal inside this callback.
        if ( self::should_swap( $url ) ) return self::swap( $url );
        return $url;
    }

    public static function filter_redirect( $location, $status = 302 ) {
        if ( ! self::should_swap( $location ) ) return $location;

        // A direct request for the real wp-login.php that is about to get a
        // 404 must not be redirected to the secret address first. wp-login.php
        // redirects http to https before login_init runs, so on a site that
        // answers plain http, http://site/wp-login.php used to reply with
        // "Location: https://site/<secret>/".
        if ( ! self::$serving && 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' )
             && ! is_user_logged_in() && ! self::visitor_is_exempt() ) {
            return $location;
        }
        return self::swap( $location );
    }

    /**
     * A URL that mentions wp-login.php and should carry the secret slug
     * instead. The password-protected-post form (action=postpass) keeps the
     * real address: it is printed on public pages.
     */
    private static function should_swap( $url ): bool {
        // By the path, as the link filters have done since 1.1.41: until
        // 1.1.47 a redirect to another page that merely mentioned
        // wp-login.php in its query (a site's own login page with
        // ?redirect_to=...wp-login.php) was replaced by the secret address.
        if ( ! self::points_at_wp_login( $url ) ) {
            return false;
        }
        return ! preg_match( '/[?&]action=postpass(?:&|#|$)/', $url );
    }

    // Replace wp-login.php in a URL with the custom slug
    private static function swap( string $url, array $extra_args = [] ): string {
        if ( ! self::$slug ) return $url;

        // Parse and rebuild
        $parts = wp_parse_url( $url );
        $query = [];
        if ( ! empty( $parts['query'] ) ) {
            parse_str( $parts['query'], $query );
        }
        $query = array_merge( $query, $extra_args );

        $new_url = self::login_url_for( self::$slug );
        if ( $query ) {
            // parse_str() decoded the values and add_query_arg() does not
            // encode them again. Without this a password-reset link for a
            // username containing a space, "+", "&" or "#" came out broken.
            $new_url = add_query_arg( urlencode_deep( $query ), $new_url );
        }

        // Preserve fragment
        if ( ! empty( $parts['fragment'] ) ) {
            $new_url .= '#' . $parts['fragment'];
        }

        return $new_url;
    }

    // ── Anti-lockout safety nets ─────────────────────────────────────────────

    /**
     * Recovery token: append ?aswp_recovery=<token> to wp-login.php to bypass
     * the custom login URL. Token is auto-generated when custom login is enabled.
     */
    private static function has_valid_recovery_token(): bool {
        $token = isset( $_GET['aswp_recovery'] ) ? sanitize_text_field( wp_unslash( $_GET['aswp_recovery'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- recovery token bypass (no nonce available)
        if ( '' === $token ) return false;
        $stored = (string) get_option( 'aswp_recovery_token_hash', '' );
        if ( '' === $stored ) {
            // Backwards compat: old plaintext option name. If still present,
            // verify against it BUT immediately migrate to the hashed form.
            $legacy = (string) get_option( 'aswp_recovery_token', '' );
            if ( '' !== $legacy && hash_equals( $legacy, $token ) ) {
                update_option( 'aswp_recovery_token_hash', hash( 'sha256', $token ), false );
                delete_option( 'aswp_recovery_token' );
                return true;
            }
            return false;
        }
        return hash_equals( $stored, hash( 'sha256', $token ) );
    }

    /**
     * Admin grace cookie: when an admin loads any admin page, we set a long-lived
     * httponly cookie whose value is an HMAC-signed triple of `user_id|expires|signature`.
     * If their session expires, the cookie proves this browser WAS recently authenticated
     * by a real admin - attackers can't forge it because they lack the WP auth salt.
     */
    public static function has_admin_grace_cookie(): bool {
        if ( empty( $_COOKIE['aswp_admin_grace'] ) ) return false;

        $raw   = sanitize_text_field( wp_unslash( $_COOKIE['aswp_admin_grace'] ) );
        $parts = explode( '|', $raw );
        if ( count( $parts ) !== 3 ) return false;

        [ $user_id, $expires, $sig ] = $parts;
        $user_id = (int) $user_id;
        $expires = (int) $expires;

        if ( $user_id <= 0 || $expires <= time() ) return false;

        $expected = hash_hmac( 'sha256', $user_id . '|' . $expires, self::grace_cookie_key() );
        if ( ! hash_equals( $expected, (string) $sig ) ) return false;

        // Confirm the user still exists and still has administrator capabilities.
        if ( ! function_exists( 'user_can' ) ) return false;
        return (bool) user_can( $user_id, 'manage_options' );
    }

    /**
     * Sets the admin grace cookie. Called from Plugin::boot() when an admin
     * is logged in and on an admin page. Refreshed on every admin page load.
     * The value is an HMAC-signed `user_id|expires|signature` triple bound to
     * wp_salt('auth'), so attackers cannot forge or reuse the cookie.
     */
    public static function set_admin_grace_cookie(): void {
        if ( headers_sent() ) return;
        if ( ! function_exists( 'get_current_user_id' ) ) return;

        $user_id = get_current_user_id();
        if ( $user_id <= 0 ) return;

        // 72-hour cookie - gives the admin 3 days to re-login after session expiry.
        $expires = time() + ( 72 * 3600 );
        $payload = $user_id . '|' . $expires;
        $sig     = hash_hmac( 'sha256', $payload, self::grace_cookie_key() );
        $value   = $payload . '|' . $sig;

        if ( PHP_VERSION_ID >= 70300 ) {
            setcookie( 'aswp_admin_grace', $value, [
                'expires'  => $expires,
                'path'     => COOKIEPATH ?: '/',
                'domain'   => COOKIE_DOMAIN ?: '',
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Strict',
            ] );
        } else {
            setcookie( 'aswp_admin_grace', $value, $expires, COOKIEPATH ?: '/', COOKIE_DOMAIN ?: '', is_ssl(), true );
        }
    }

    /**
     * Secret key used to sign/verify the admin grace cookie. Derived from
     * wp_salt('auth') so it rotates automatically when keys are rotated.
     */
    private static function grace_cookie_key(): string {
        if ( function_exists( 'wp_salt' ) ) {
            return 'aswp-grace|' . wp_salt( 'auth' );
        }
        // Fallback - should never hit this path in a real WP runtime.
        return 'aswp-grace|' . ( defined( 'AUTH_SALT' ) ? AUTH_SALT : 'fallback-salt' );
    }

    /**
     * Ensures a recovery token exists.
     *
     * Storage: only the SHA-256 hash of the token is persisted (in
     * `aswp_recovery_token_hash`). The plaintext token is shown to the
     * admin EXACTLY ONCE - when the feature is first enabled or when they
     * click "Show recovery URL". This mirrors how WordPress core handles
     * password-reset keys and prevents leaking the recovery URL via SQLi
     * elsewhere or via plain `SELECT * FROM wp_options` from a compromised
     * read-only DB credential.
     *
     * Returns the plaintext token. Caller must surface it to the admin
     * immediately and not store it.
     */
    public static function ensure_recovery_token(): string {
        // If a hash is already stored, we cannot rebuild the plaintext.
        // The admin would have to regenerate.
        if ( '' !== (string) get_option( 'aswp_recovery_token_hash', '' ) ) {
            return ''; // Caller knows: '' = "already set, can't show"
        }
        $token = wp_generate_password( 40, false );
        update_option( 'aswp_recovery_token_hash', hash( 'sha256', $token ), false );
        return $token;
    }

    /**
     * Force-regenerate the recovery token. Returns the new plaintext
     * (one-time display). Old token is invalidated immediately.
     */
    public static function regenerate_recovery_token(): string {
        $token = wp_generate_password( 40, false );
        update_option( 'aswp_recovery_token_hash', hash( 'sha256', $token ), false );
        // Drop any legacy plaintext value too.
        delete_option( 'aswp_recovery_token' );
        return $token;
    }

    /**
     * Returns the emergency recovery URL containing the freshly generated
     * plaintext token, OR an empty string if a token is already set and
     * the admin needs to regenerate. Caller must check.
     */
    public static function recovery_url(): string {
        $token = self::ensure_recovery_token();
        if ( '' === $token ) {
            return '';
        }
        return self::recovery_link( $token );
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    public static function flush_rewrite(): void {
        flush_rewrite_rules();
    }

    public static function current_login_url(): string {
        return self::login_url_for( self::get_slug() );
    }

    public static function ajax_save(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        $enabled    = ! empty( $_POST['enabled'] ) && $_POST['enabled'] === '1'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- explicit string comparison
        $custom_slug = isset( $_POST['slug'] ) ? sanitize_title( wp_unslash( $_POST['slug'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized via sanitize_title
        $block_admin = ! empty( $_POST['block_wpadmin'] ) && $_POST['block_wpadmin'] === '1'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- explicit string comparison

        $was_enabled = (bool) get_option( 'aswp_custom_login_enabled', false );

        // Switching the feature ON from an IP that is not whitelisted is how
        // administrators lock themselves out: the page asked them to whitelist
        // first, then saved regardless. Refuse unless the client confirms it
        // wants the IP added now (whitelist_me=1), which the page offers.
        $whitelisted_now = '';
        if ( $enabled && ! $was_enabled && class_exists( '\FortressWP\Whitelist' ) ) {
            $my_ip = \FortressWP\Whitelist::my_ip();
            if ( '' !== $my_ip && ! \FortressWP\Whitelist::is_allowed( $my_ip ) ) {
                $confirm_add = ! empty( $_POST['whitelist_me'] ) && '1' === $_POST['whitelist_me']; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- explicit string comparison
                if ( ! $confirm_add ) {
                    wp_send_json_error( [
                        'code'    => 'needs_whitelist',
                        'ip'      => $my_ip,
                        'message' => "Your IP address ($my_ip) is not on the whitelist. If you enable the custom login URL now and lose the slug, you are locked out of this site.",
                    ] );
                }
                if ( \FortressWP\Whitelist::add( $my_ip, 'My admin IP (added when enabling the custom login URL)' ) ) {
                    $whitelisted_now = $my_ip;
                }
            }
        }

        update_option( 'aswp_custom_login_enabled',      $enabled );
        update_option( 'aswp_custom_login_block_wpadmin', $block_admin );

        // Generate a fresh recovery token only the first time the feature is
        // enabled. The plaintext token is shown ONCE - only the SHA-256 hash
        // is persisted.
        $fresh_recovery = '';
        if ( $enabled && ! $was_enabled ) {
            $fresh_recovery = self::ensure_recovery_token();
        }

        $slug_note = '';
        if ( '' !== $custom_slug ) {
            if ( $custom_slug !== get_option( 'aswp_custom_login_slug' ) ) {
                // Validate: no reserved words
                $reserved = [ 'wp-login', 'wp-admin', 'login', 'admin', 'dashboard', 'wp-signup', 'register' ];
                if ( in_array( $custom_slug, $reserved, true ) ) {
                    wp_send_json_error( [ 'message' => "\"$custom_slug\" is too obvious - choose something more secret." ] );
                }
                // The honeypot's fake login address bans whoever opens it.
                $decoy = sanitize_title( (string) get_option( 'aswp_honeypot_fake_login_slug', 'wp-login-secure' ) );
                if ( '' !== $decoy && $custom_slug === $decoy ) {
                    wp_send_json_error( [ 'message' => "\"$custom_slug\" is the honeypot's fake login address (Honeypot page). Anyone opening it is banned - choose a different slug." ] );
                }
                // Paths WordPress itself owns - claiming one breaks the site.
                $wp_paths = [ 'wp-json', 'wp-content', 'wp-includes', 'xmlrpc', 'feed', 'category', 'tag', 'author', 'search', 'page', 'comments', 'robots', 'sitemap', 'wp-sitemap', 'embed', 'index' ];
                if ( in_array( $custom_slug, $wp_paths, true ) ) {
                    wp_send_json_error( [ 'message' => "\"$custom_slug\" is a path WordPress uses - choose a different slug." ] );
                }
                // With plain permalinks the address is /?slug, so a name
                // WordPress reads from the query ("s", "p", "page_id"...)
                // would turn its pages into the login page (an empty search
                // for "s").
                if ( class_exists( '\WP' ) ) {
                    $wp_query_vars = new \WP();
                    if ( in_array( $custom_slug, array_merge( $wp_query_vars->public_query_vars, $wp_query_vars->private_query_vars ), true ) ) {
                        wp_send_json_error( [ 'message' => "\"$custom_slug\" is a name WordPress uses in addresses - choose a different slug." ] );
                    }
                }
                // The rewrite rule is registered with 'top' priority, so it wins
                // over an existing page/post with the same slug: visitors would
                // silently get the login form instead of that content. Refuse.
                $existing = get_page_by_path( $custom_slug, OBJECT, [ 'page', 'post' ] );
                if ( ! $existing && function_exists( 'url_to_postid' ) ) {
                    $pid      = url_to_postid( home_url( '/' . $custom_slug . '/' ) );
                    $existing = $pid > 0 ? get_post( $pid ) : null;
                }
                if ( $existing ) {
                    wp_send_json_error( [ 'message' => sprintf(
                        '"%s" is already used by the %s "%s" - that content would become unreachable. Choose a different slug.',
                        $custom_slug,
                        $existing->post_type,
                        $existing->post_title
                    ) ] );
                }
                update_option( 'aswp_custom_login_slug', $custom_slug );
            }
        } elseif ( $enabled ) {
            // The slug field was left blank while the feature stays ON. A
            // custom-login feature is meaningless without a slug, so we do
            // NOT wipe the existing one (that is what made the old slug
            // "reappear" and made an empty save look ignored). We only mint
            // a slug if none exists yet, and we tell the admin how to fully
            // turn the feature off.
            if ( '' === (string) get_option( 'aswp_custom_login_slug', '' ) ) {
                update_option( 'aswp_custom_login_slug', self::generate_slug() );
            }
            $slug_note = ' To remove the custom login URL entirely, turn OFF the "Enable Custom Login URL" toggle - leaving the slug field blank keeps the current URL.';
        }

        // When the feature is turned OFF, drop the stored slug so re-enabling
        // later starts fresh and the field genuinely reads empty.
        if ( ! $enabled ) {
            delete_option( 'aswp_custom_login_slug' );
        }

        // Flush rewrite rules so the new slug takes effect immediately
        self::flush_rewrite();
        // Also trigger a second flush on next load (WP sometimes needs two passes)
        update_option( 'aswp_flush_rewrite_pending', 1 );

        // Only return the recovery URL when we just generated a NEW token.
        // After the first display we cannot reconstruct it from the stored
        // hash - admin must explicitly regenerate to get a fresh URL.
        $recovery_url = '';
        if ( '' !== $fresh_recovery ) {
            $recovery_url = self::recovery_link( $fresh_recovery );
        }

        // IMPORTANT: do not call current_login_url()/get_slug() when the
        // feature is disabled - get_slug() auto-generates and SAVES a slug
        // when none exists, which would resurrect the slug we just deleted.
        $login_url = $enabled ? self::current_login_url() : '';
        $slug_now  = (string) get_option( 'aswp_custom_login_slug', '' );

        wp_send_json_success( [
            'message'      => $enabled
                ? ( 'Saved. Your login URL is now: ' . $login_url . $slug_note . ( '' !== $whitelisted_now ? " Your IP ($whitelisted_now) was whitelisted, so /wp-login.php keeps working for you." : '' ) )
                : 'Saved. Custom Login URL is disabled; wp-login.php works normally again.',
            'login_url'    => $login_url,
            'slug'         => $slug_now,
            'whitelisted_ip' => $whitelisted_now,
            'recovery_url' => $recovery_url,
            'recovery_one_time_notice' => '' !== $recovery_url
                ? __( 'Save this recovery URL now - for security it is shown only once. To get a new one, click "Regenerate recovery URL".', 'atlant-security' )
                : __( 'Recovery URL is hashed in the database and cannot be displayed. Click "Regenerate recovery URL" to issue a fresh one.', 'atlant-security' ),
        ] );
    }

    public static function ajax_regenerate(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        // A suggestion only. Until 1.1.43 this saved the new slug at once
        // while the page said "click Save to apply": the login address had
        // already changed, and an administrator who did not click Save (or
        // did not note the new one) was left with an address they did not know.
        $slug = self::generate_slug();
        wp_send_json_success( [
            'message'   => 'New slug suggested. It is used once you click Save.',
            'login_url' => self::login_url_for( $slug ),
            'slug'      => $slug,
        ] );
    }

    /**
     * Issue a new emergency recovery link and show it once.
     *
     * The link has existed since the feature was added, but until 1.1.43 no
     * page ever displayed it and nothing could create a new one, so the
     * "recovery link" the lockout help refers to was one no administrator
     * had ever seen.
     */
    public static function ajax_regenerate_recovery(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        if ( ! get_option( 'aswp_custom_login_enabled', false ) ) {
            wp_send_json_error( [ 'message' => 'The recovery link belongs to the custom login URL. Switch that on first.' ] );
        }
        $token = self::regenerate_recovery_token();
        wp_send_json_success( [
            'message'      => 'New recovery link created. The previous one no longer works.',
            'recovery_url' => self::recovery_link( $token ),
        ] );
    }

    /**
     * The recovery link for a token: the REAL wp-login.php. Built from the
     * stored site address, not with site_url(), which this module filters to
     * the secret slug.
     */
    private static function recovery_link( string $token ): string {
        return trailingslashit( (string) get_option( 'siteurl' ) ) . 'wp-login.php?aswp_recovery=' . rawurlencode( $token );
    }
}

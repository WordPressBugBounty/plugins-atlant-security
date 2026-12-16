<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Outbound HTTP Request Monitor
 *
 * SSRF prevention via domain allowlisting and anomaly detection on all
 * outbound HTTP requests made through the WordPress HTTP API.
 *
 * - Intercepts wp_remote_get/post/request via `pre_http_request`
 * - Blocks requests to private/internal IP ranges (SSRF protection)
 * - Enforces a configurable domain allowlist
 * - Logs all outbound requests with caller detection
 * - Supports 'log' (monitor) and 'enforce' (block) modes
 */
class OutboundMonitor {

    /** Option keys. */
    private const OPT_ENABLED       = 'aswp_outbound_monitor_enabled';
    private const OPT_MODE          = 'aswp_outbound_mode';
    private const OPT_ALLOWLIST     = 'aswp_outbound_allowlist';
    private const OPT_BLOCK_PRIVATE = 'aswp_outbound_block_private';

    /** In-memory buffer: entries to INSERT at shutdown. */
    private static array $pending_entries = [];

    /** Whether the shutdown flush has been registered. */
    private static bool $shutdown_registered = false;

    /** Private/reserved IPv4 CIDR ranges. */
    private const PRIVATE_RANGES_V4 = [
        '127.0.0.0/8',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',   // link-local
        '0.0.0.0/8',        // "this" network
    ];

    /** Cloud metadata endpoints - used for explicit string compare AND for
     *  the "always block" list. AWS, GCP, Azure use 169.254.169.254;
     *  Alibaba Cloud uses 100.100.100.200; older Hyper-V variants exist
     *  but those are also covered by the link-local /16 range. */
    private const METADATA_IPS = [
        '169.254.169.254',   // AWS, GCP, Azure, Hetzner, DO
        '100.100.100.200',   // Alibaba Cloud
        'fd00:ec2::254',     // AWS IPv6 metadata (informational)
    ];

    /** Per-request cache of resolved IPs by hostname.
     *  Populated by `is_private_target()` and consumed by the
     *  `http_api_curl` filter to pin the connection via CURLOPT_RESOLVE,
     *  closing the DNS-rebinding TOCTOU window. */
    private static array $resolved_cache = [];

    /** Query-string parameter name patterns that look like secrets. */
    private const SECRET_PARAM_PATTERNS = [
        'key', 'token', 'secret', 'password', 'passwd', 'auth', 'signature',
        'sig', 'hash', 'hmac', 'access', 'session', 'nonce', 'salt',
        'license', 'api', 'bearer', 'cred', 'private',
    ];

    /** Path segments (Slack, Discord, GitHub webhook IDs, etc.) that are secrets. */
    private const SECRET_PATH_HOSTS = [
        'hooks.slack.com'     => true,
        'discord.com'         => true,
        'discordapp.com'      => true,
        'api.telegram.org'    => true,
    ];

    /** Default domain allowlist. */
    private const DEFAULT_ALLOWLIST = [
        'api.wordpress.org',
        'downloads.wordpress.org',
        '*.wordpress.org',
        'wordpress.org',
        'api.wordpress.com',
        '*.google.com',
        '*.googleapis.com',
        '*.gstatic.com',
        '*.cloudflare.com',
        'raw.githubusercontent.com',
        'api.github.com',
        // This plugin's own dependencies - without these, Enforce mode
        // silently broke the weekly GeoIP update and Slack/Discord/Telegram alerts.
        'download.maxmind.com',
        'hooks.slack.com',
        'discord.com',
        'discordapp.com',
        'api.telegram.org',
    ];

    /**
     * Hosts that are ALWAYS allowed, even when the admin has replaced the
     * default list: WordPress itself (updates, checksums) and the downloads
     * this plugin makes itself (the GeoIP database and the Cloudflare, Google
     * and Bing address lists read by Whitelist.php). Everything else in
     * DEFAULT_ALLOWLIST is only a starting point the admin may prune.
     *
     * Until 1.1.43 the three address-list hosts were not here: www.bing.com
     * was in no list at all, so in Enforce mode the weekly refresh was
     * refused and raised an alert about the plugin itself. The CAPTCHA
     * provider that is switched on is added by essential_hosts().
     */
    private const ESSENTIAL_ALLOWLIST = [
        'api.wordpress.org',
        'downloads.wordpress.org',
        '*.wordpress.org',
        'wordpress.org',
        'download.maxmind.com',
        'www.cloudflare.com',
        'www.gstatic.com',
        'developers.google.com', // Google's crawler address lists (Whitelist)
        'www.bing.com',
    ];

    /** Where each CAPTCHA provider's answer is checked (Captcha::VERIFY_ENDPOINTS). */
    private const CAPTCHA_HOSTS = [
        'recaptcha_v2' => 'www.google.com',
        'recaptcha_v3' => 'www.google.com',
        'turnstile'    => 'challenges.cloudflare.com',
    ];

    // ── Bootstrap ────────────────────────────────────────────────────────────

    public static function init(): void {
        // AJAX handlers (admin only). Registered even while monitoring is off:
        // the page still shows the log, and its Save is the only place the
        // "Enable Outbound Monitoring" switch can be turned back on.
        add_action( 'wp_ajax_aswp_get_outbound_log',        [ __CLASS__, 'ajax_get_outbound_log' ] );
        add_action( 'wp_ajax_aswp_save_outbound_allowlist', [ __CLASS__, 'ajax_save_outbound_allowlist' ] );
        add_action( 'wp_ajax_aswp_get_outbound_stats',      [ __CLASS__, 'ajax_get_outbound_stats' ] );

        if ( ! get_option( self::OPT_ENABLED, true ) ) {
            return;
        }

        // Intercept all outbound HTTP requests before they are sent.
        add_filter( 'pre_http_request', [ __CLASS__, 'intercept_request' ], 10, 3 );

        // Log completed requests for response code tracking.
        add_action( 'http_api_debug', [ __CLASS__, 'log_completed_request' ], 10, 5 );

        // Pin the cURL connection to the IPs we already vetted in
        // `is_private_target()`. Without this, an attacker-controlled DNS
        // record can answer "public IP" to our resolver check and then
        // "169.254.169.254" by the time cURL connects (DNS rebinding TOCTOU).
        // CURLOPT_RESOLVE forces cURL to use the pre-vetted addresses.
        add_action( 'http_api_curl', [ __CLASS__, 'pin_curl_resolve' ], 10, 3 );

        // Redirects. `pre_http_request` runs once, for the address the caller
        // asked for; WordPress then follows redirects on its own, so until
        // 1.1.43 an allowed public address that answered "302, go to
        // http://169.254.169.254/" was followed there. WordPress passes each
        // request of its HTTP library on as this action, which is where the
        // check for the next hop gets attached (see watch_redirects()).
        add_action( 'requests-requests.before_request', [ __CLASS__, 'watch_redirects' ], 10, 5 );
    }

    /**
     * True when the DOMAIN ALLOWLIST is enforced: Enforce mode, and Safe Mode
     * (ASWP_SAFE_MODE in wp-config.php) not switched on. In Log Only mode a
     * request to a domain that is not on the list is recorded and sent.
     *
     * The block on private and internal addresses does not depend on the
     * mode: it applies in Log Only too, as it always has, and only Safe Mode
     * switches it off (see blocking_disabled()). Until 1.1.43 Safe Mode did
     * not, and there was no way to let one internal service through short of
     * switching the whole block off; now a service listed with its port is
     * let through (see waives_private_check()).
     */
    private static function is_enforcing(): bool {
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) {
            return false;
        }
        return 'enforce' === get_option( self::OPT_MODE, 'log' );
    }

    /** Safe Mode: everything is recorded, nothing is refused. */
    private static function blocking_disabled(): bool {
        return defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED;
    }

    /**
     * True when the saved allowlist holds an entry written as "host:port" for
     * exactly this host and this port (search.internal:9200, 10.0.0.5:6379,
     * [fd00::5]:9200). That form is how an administrator declares a service
     * on the local network to be the site's own.
     *
     * Why only that form. What is stored cannot tell an entry the
     * administrator typed from one the page put there: the page fills its
     * box with the built-in defaults, the always-allowed hosts, the site's
     * own host name, the webhook hosts and the CAPTCHA host, and saves them
     * all back. And a list saved before 1.1.43 only ever meant "domains
     * allowed in Enforce mode": a "*" or "*.amazonaws.com" in it was never
     * meant to open 169.254.169.254 or a database port. Nothing the page
     * adds has a port, and a pattern cannot equal a host, so neither can
     * end up here.
     */
    private static function is_admin_listed( string $url ): bool {
        $parts = wp_parse_url( $url );
        if ( ! is_array( $parts ) || ! isset( $parts['host'] ) || '' === (string) $parts['host'] ) {
            return false;
        }
        $saved = get_option( self::OPT_ALLOWLIST, '' );
        $saved = is_string( $saved ) && '' !== $saved ? json_decode( $saved, true ) : $saved;
        if ( ! is_array( $saved ) || empty( $saved ) ) {
            return false;
        }

        $scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
        $port   = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );
        $wanted = strtolower( (string) $parts['host'] ) . ':' . $port;

        foreach ( $saved as $entry ) {
            if ( is_string( $entry ) && strtolower( trim( $entry ) ) === $wanted ) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when the private-address check is waived for this request: it is
     * listed as "host:port" (is_admin_listed()), and it does not lead to a
     * link-local or cloud metadata address. Those are never waived, whatever
     * is listed: nothing a site legitimately talks to lives there, and they
     * are what a forged request is after.
     */
    private static function waives_private_check( string $url ): bool {
        if ( ! self::is_admin_listed( $url ) ) {
            return false;
        }
        $host = self::extract_host( $url );
        if ( str_starts_with( $host, '[' ) && str_ends_with( $host, ']' ) ) {
            $host = substr( $host, 1, -1 );
        }
        if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
            return ! self::is_metadata_ip( $host );
        }
        // "2852039166" is 169.254.169.254 to the system resolver.
        if ( self::is_numeric_host( $host ) ) {
            return false;
        }
        $ips = self::resolve_all_ips( $host );
        if ( empty( $ips ) ) {
            return false; // cannot be shown not to lead there
        }
        foreach ( $ips as $ip ) {
            if ( self::is_metadata_ip( $ip ) ) {
                return false;
            }
        }
        return true;
    }

    /** Link-local (169.254.0.0/16) and the cloud metadata addresses, in any spelling. */
    private static function is_metadata_ip( string $ip ): bool {
        $bin = @inet_pton( self::embedded_ipv4( $ip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on text that is not an address
        if ( false === $bin ) {
            return true; // not an address: nothing to waive
        }
        if ( 4 === strlen( $bin ) && "\xa9\xfe" === substr( $bin, 0, 2 ) ) {
            return true;
        }
        foreach ( self::METADATA_IPS as $known ) {
            if ( @inet_pton( $known ) === $bin ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                return true;
            }
        }
        return false;
    }

    /**
     * A host written as numbers that is not a plain dotted quad: "0",
     * "127.1", "2130706433", "0x7f.1", "010.0.0.1". No real host name looks
     * like this; the system resolver reads every one of them as an IPv4
     * address (these five are 0.0.0.0, 127.0.0.1, 127.0.0.1, 127.0.0.1 and
     * 8.0.0.1), which is how an internal address is written past a filter.
     * Hex parts need their "0x": a name made of the letters a to f (abc.de)
     * is an ordinary name.
     */
    private static function is_numeric_host( string $host ): bool {
        return 1 === preg_match( '/^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}\.?$/i', $host );
    }

    /**
     * The site's own host names and, for each, the ports the site itself is
     * served on: the port written in its address, or 80 and 443 when the
     * address has none.
     *
     * @return array<string,int[]> host => ports
     */
    private static function own_hosts(): array {
        $urls = [ site_url(), home_url() ];
        if ( is_multisite() && function_exists( 'network_site_url' ) ) {
            $urls[] = network_site_url();
        }
        $own = [];
        foreach ( $urls as $own_url ) {
            $o = wp_parse_url( (string) $own_url );
            if ( ! is_array( $o ) || ! isset( $o['host'] ) || '' === (string) $o['host'] ) {
                continue;
            }
            $h         = strtolower( (string) $o['host'] );
            $own[ $h ] = array_values( array_unique( array_merge( $own[ $h ] ?? [], isset( $o['port'] ) ? [ (int) $o['port'] ] : [ 80, 443 ] ) ) );
        }
        return $own;
    }

    /**
     * Hosts that are never refused, whatever the saved allowlist says:
     * ESSENTIAL_ALLOWLIST plus the CAPTCHA provider that is switched on.
     * With that host taken off the allowlist in Enforce mode the CAPTCHA
     * check could not reach its provider, failed closed, and nobody could
     * log in.
     *
     * @return string[]
     */
    private static function essential_hosts(): array {
        $hosts    = self::ESSENTIAL_ALLOWLIST;
        $provider = (string) get_option( 'aswp_captcha_provider', 'off' );
        if ( isset( self::CAPTCHA_HOSTS[ $provider ] ) ) {
            $hosts[] = self::CAPTCHA_HOSTS[ $provider ];
        }
        return $hosts;
    }

    /** True when the URL's host is one of essential_hosts(). */
    private static function is_essential_host( string $url ): bool {
        $host = self::extract_host( $url );
        if ( '' === $host ) {
            return false;
        }
        foreach ( self::essential_hosts() as $pattern ) {
            if ( $pattern === $host || fnmatch( $pattern, $host, FNM_CASEFOLD ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * `requests-requests.before_request`: attach check_redirect() to the
     * request's own hook list, once, on its first hop. The same place and the
     * same way WordPress attaches its own redirect validation
     * (WP_Http::validate_redirects), so refusing a hop by throwing is handled
     * by WordPress and comes back to the caller as an ordinary WP_Error.
     */
    public static function watch_redirects( $url = '', $headers = [], $data = [], $type = '', $options = [] ): void {
        if ( ! is_array( $options ) || ! empty( $options['redirected'] ) ) {
            return; // not the first hop: already attached
        }
        $hooks = $options['hooks'] ?? null;
        if ( is_object( $hooks ) && method_exists( $hooks, 'register' ) ) {
            $hooks->register( 'requests.before_redirect', [ __CLASS__, 'check_redirect' ] );
        }
    }

    /**
     * Called for every redirect before it is followed, with the address it
     * leads to. Only the private-address check is repeated here. The domain
     * allowlist is not applied to redirect hops: ordinary downloads (the
     * GeoIP database, GitHub releases) redirect to storage hosts nobody
     * would think to list.
     *
     * @throws \Exception The HTTP library's own exception, to stop the redirect.
     */
    public static function check_redirect( $location = '' ): void {
        if ( ! is_string( $location ) || '' === self::extract_host( $location ) ) {
            return;
        }
        if ( self::blocking_disabled() || ! get_option( self::OPT_BLOCK_PRIVATE, true ) ) {
            return;
        }
        if ( self::is_self_request( $location ) || self::is_essential_host( $location ) || self::waives_private_check( $location ) ) {
            return;
        }
        if ( ! self::is_private_target( $location ) ) {
            return;
        }

        // The class WP_Http::request() catches: namespaced from WordPress 6.2, the old name before.
        $exception = class_exists( '\WpOrg\Requests\Exception' ) ? '\WpOrg\Requests\Exception'
            : ( class_exists( '\Requests_Exception' ) ? '\Requests_Exception' : '' );

        $caller = self::detect_caller();
        if ( '' === $exception ) {
            // Neither class exists (not the case on any WordPress this plugin
            // supports), so there is nothing to throw that WordPress would
            // turn into an ordinary error. Record the hop for what it is:
            // seen, not blocked.
            self::log_request( $location, 'GET', $caller, 'logged', false );
            return;
        }

        self::log_request( $location, 'GET', $caller, 'blocked', true );
        self::record_security_event( $location, 'GET', $caller, 'Redirect to private/internal IP blocked (SSRF protection)' );

        throw new $exception(
            __( 'Outbound request blocked by security policy: it was redirected to a private IP address.', 'atlant-security' ),
            'aswp_outbound_blocked'
        );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 1. REQUEST INTERCEPTION
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Hooked into `pre_http_request` (priority 10).
     *
     * Returning a non-false value short-circuits the HTTP request.
     * In 'log' mode we always return false (allow). In 'enforce' mode
     * we return a WP_Error for blocked requests.
     *
     * @param false|array|\WP_Error $preempt  Whether to preempt the request.
     * @param array                 $args     HTTP request arguments.
     * @param string                $url      The request URL.
     * @return false|array|\WP_Error
     */
    public static function intercept_request( $preempt, $args = [], $url = '' ) {
        // If another filter already preempted, honour it.
        if ( false !== $preempt ) {
            return $preempt;
        }
        // Untyped parameters on purpose: pre_http_request is also fired by
        // third-party code, and a typed signature turns an odd argument into a
        // fatal attributed to this plugin. Anything we cannot inspect passes.
        if ( ! is_string( $url ) || '' === $url ) {
            return $preempt;
        }
        $args = is_array( $args ) ? $args : [];

        // ── Self-requests are never SSRF ─────────────────────────────────
        // WordPress talks to ITSELF constantly: spawn_cron() POSTs to
        // wp-cron.php on every page load when a job is due, Site Health runs
        // a loopback test, the block editor fetches its own REST routes. On
        // hosts where the site's own name resolves internally to 127.0.0.1 or
        // an RFC1918 address (very common behind a container/reverse proxy),
        // the private-IP block below refused those calls - which silently
        // killed WP-Cron sitewide, this plugin's own scheduled jobs included.
        // The destination is the site the caller already controls, so there
        // is nothing to protect; let it through without logging noise.
        if ( self::is_self_request( $url ) ) {
            return false;
        }

        $method = strtoupper( $args['method'] ?? 'GET' );
        $caller = self::detect_caller();
        // Whether the domain allowlist is enforced (see is_enforcing()).
        $enforce = self::is_enforcing();

        // ── Hosts WordPress and this plugin need ─────────────────────────
        // Passed before the private-address check as well: that check treats
        // a failed DNS lookup as "private", and one slow resolver answer must
        // not turn into a refused CAPTCHA check or core update.
        if ( self::is_essential_host( $url ) ) {
            self::log_request( $url, $method, $caller, 'allowed', false );
            return false;
        }

        // ── SSRF: Block private/internal targets ─────────────────────────
        // In every mode, Log Only included: the block does not wait for the
        // domain allowlist to be enforced, because the damage (a read of the
        // cloud metadata service, a probe of an internal service) is done by
        // the first request. Two ways out: Safe Mode switches it off, and a
        // service the administrator listed with its port is not checked.
        if ( ! self::blocking_disabled()
             && get_option( self::OPT_BLOCK_PRIVATE, true )
             && ! self::waives_private_check( $url )
             && self::is_private_target( $url ) ) {
            self::log_request( $url, $method, $caller, 'blocked', true );
            self::record_security_event( $url, $method, $caller, 'Outbound request to private/internal IP blocked (SSRF protection)' );

            return new \WP_Error(
                'aswp_outbound_blocked',
                __( 'Outbound request blocked by security policy: target resolves to a private IP address.', 'atlant-security' )
            );
        }

        // ── Domain allowlist check ───────────────────────────────────────
        // A "Send test" from the Notifications page targets the address the
        // admin is configuring right now (it is allowlisted once saved). Only
        // that admin-only, nonce-checked request sets this flag, and the
        // private-network block above has already run for it.
        if ( ! empty( $args['aswp_notify_test'] ) && current_user_can( 'manage_options' ) ) {
            self::log_request( $url, $method, $caller, 'allowed', false );
            return false;
        }
        if ( ! self::is_domain_allowed( $url ) && ! self::is_admin_listed( $url ) ) {
            if ( $enforce ) {
                self::log_request( $url, $method, $caller, 'blocked', true );
                self::record_security_event( $url, $method, $caller, 'Outbound request to non-allowlisted domain blocked' );

                return new \WP_Error(
                    'aswp_outbound_blocked',
                    __( 'Outbound request blocked by security policy.', 'atlant-security' )
                );
            }

            // Log mode - record but allow.
            self::log_request( $url, $method, $caller, 'logged', false );
            return false;
        }

        // Domain is allowed - log and continue.
        self::log_request( $url, $method, $caller, 'allowed', false );

        return false;
    }

    /**
     * Hooked into `http_api_debug` to capture completed response codes.
     * Patches the matching in-memory buffer entry directly.
     *
     * @param array|\WP_Error $response HTTP response or WP_Error.
     * @param string          $context  'response' or 'transports'.
     * @param string          $class    Transport class name.
     * @param array           $args     Request arguments.
     * @param string          $url      The request URL.
     */
    public static function log_completed_request( $response, $context = '', $class = '', $args = [], $url = '' ): void {
        if ( 'response' !== $context || ! is_string( $url ) || '' === $url ) {
            return;
        }
        $args = is_array( $args ) ? $args : [];

        $response_code = 0;
        if ( ! is_wp_error( $response ) && isset( $response['response']['code'] ) ) {
            $response_code = (int) $response['response']['code'];
        }

        if ( 0 === $response_code ) {
            return;
        }

        // Patch the matching pending entry (most recent first).
        for ( $i = count( self::$pending_entries ) - 1; $i >= 0; $i-- ) {
            if ( self::$pending_entries[ $i ]['url'] === $url && 0 === self::$pending_entries[ $i ]['response_code'] ) {
                self::$pending_entries[ $i ]['response_code'] = $response_code;
                break;
            }
        }
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 2. DOMAIN ALLOWLIST
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Check whether a URL's domain matches the allowlist.
     *
     * @param string $url The target URL.
     * @return bool True if the domain is allowed.
     */
    public static function is_domain_allowed( string $url ): bool {
        $host = self::extract_host( $url );
        if ( '' === $host ) {
            return false;
        }

        $allowlist = self::get_allowlist();

        foreach ( $allowlist as $pattern ) {
            $pattern = strtolower( trim( $pattern ) );
            if ( '' === $pattern ) {
                continue;
            }

            // Exact match.
            if ( $pattern === $host ) {
                return true;
            }

            // fnmatch-style wildcard matching (e.g. *.wordpress.org).
            if ( fnmatch( $pattern, $host, FNM_CASEFOLD ) ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get the current domain allowlist, merging defaults with custom entries.
     *
     * @return string[]
     */
    public static function get_allowlist(): array {
        $custom = get_option( self::OPT_ALLOWLIST, '' );

        if ( is_string( $custom ) && '' !== $custom ) {
            $decoded = json_decode( $custom, true );
            if ( is_array( $decoded ) ) {
                $custom = $decoded;
            } else {
                $custom = [];
            }
        }

        if ( ! is_array( $custom ) || empty( $custom ) ) {
            $custom = self::DEFAULT_ALLOWLIST;
        }

        // Hosts WordPress / this plugin cannot function without are merged in
        // regardless of what the admin saved (a custom list used to REPLACE
        // the defaults entirely, so Enforce mode could cut off core updates).
        $custom = array_merge( self::essential_hosts(), $custom );

        // Notification endpoints the admin explicitly configured are allowed
        // by definition - configuring them is the consent.
        foreach ( [ 'aswp_slack_webhook_url', 'aswp_webhook_url' ] as $opt ) {
            $host = self::extract_host( (string) get_option( $opt, '' ) );
            if ( '' !== $host ) {
                $custom[] = $host;
            }
        }

        // Always include the site's own domain.
        $site_host = self::extract_host( site_url() );
        if ( '' !== $site_host && ! in_array( $site_host, $custom, true ) ) {
            $custom[] = $site_host;
        }

        return array_values( array_unique( $custom ) );
    }

    /**
     * True when the request targets this very site (loopback / self-ping):
     * the site's own host name, over http or https, on a port the site itself
     * is served on. Until 1.1.43 the host name alone decided, so with the
     * site's name resolving to an internal address (behind a proxy, in a
     * container) http://site.example:6379/ went out as "the site itself".
     */
    private static function is_self_request( string $url ): bool {
        $parts = wp_parse_url( $url );
        if ( ! is_array( $parts ) || ! isset( $parts['host'] ) || '' === (string) $parts['host'] ) {
            return false;
        }
        $scheme = strtolower( (string) ( $parts['scheme'] ?? '' ) );
        if ( 'http' !== $scheme && 'https' !== $scheme ) {
            return false;
        }
        $host  = strtolower( (string) $parts['host'] );
        $port  = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );
        $ports = self::own_hosts()[ $host ] ?? [];
        return in_array( $port, $ports, true );
    }

    /**
     * Save a custom domain allowlist.
     *
     * @param string[] $domains Array of domain patterns.
     * @return bool True on success.
     */
    public static function save_allowlist( array $domains ): bool {
        $sanitized = [];
        foreach ( $domains as $domain ) {
            $domain = strtolower( sanitize_text_field( trim( $domain ) ) );
            if ( '' !== $domain ) {
                $sanitized[] = $domain;
            }
        }

        $sanitized = array_values( array_unique( $sanitized ) );

        return update_option( self::OPT_ALLOWLIST, wp_json_encode( $sanitized ), false );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 3. SSRF PROTECTION
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Determine whether a URL targets a private/internal IP address.
     *
     * Resolves the hostname via DNS and checks the resulting IP against
     * private ranges, localhost aliases, and the cloud metadata endpoint.
     *
     * @param string $url The target URL.
     * @return bool True if the target is private/internal.
     */
    public static function is_private_target( string $url ): bool {
        $host = self::extract_host( $url );
        if ( '' === $host ) {
            return true; // No host = suspicious, treat as private.
        }

        // Check obvious hostname aliases.
        $lower = strtolower( $host );
        if ( in_array( $lower, [ 'localhost', '0.0.0.0', '[::1]' ], true ) ) {
            return true;
        }

        // Bracketed IPv6 literal - strip brackets before validation.
        if ( str_starts_with( $host, '[' ) && str_ends_with( $host, ']' ) ) {
            $host = substr( $host, 1, -1 );
        }

        // If host is already an IP, check directly.
        if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
            return self::is_private_ip( $host );
        }

        // "0", "127.1", "2130706433", "0x7f.1": see is_numeric_host().
        if ( self::is_numeric_host( $host ) ) {
            return true;
        }

        // Resolve hostname to BOTH IPv4 (A) and IPv6 (AAAA). gethostbynamel()
        // only returns A records - an attacker could stage a hostname that
        // resolves to a public A record and a private AAAA record, and some
        // HTTP transports prefer IPv6.
        $ips = self::resolve_all_ips( $host );
        if ( empty( $ips ) ) {
            // DNS resolution failed - treat as suspicious (could be DNS rebinding setup).
            return true;
        }

        foreach ( $ips as $ip ) {
            if ( self::is_private_ip( $ip ) ) {
                return true;
            }
        }

        // Cache the vetted IPs for `pin_curl_resolve()` so cURL connects
        // to exactly the addresses we already approved. This closes the
        // DNS-rebinding TOCTOU window between resolve-time and connect-time.
        self::$resolved_cache[ strtolower( $host ) ] = $ips;

        return false;
    }

    /**
     * `http_api_curl` filter: pin the cURL handle's resolution table to the
     * IPs we already vetted in `is_private_target()`. Without this, an
     * attacker-controlled DNS record can answer "public IP" during our
     * pre-flight check and "169.254.169.254" by the time cURL actually
     * connects (the canonical DNS-rebinding SSRF).
     */
    public static function pin_curl_resolve( $handle, $args, $url ): void {
        if ( ! is_resource( $handle ) && ! ( $handle instanceof \CurlHandle ) ) {
            return;
        }
        if ( ! defined( 'CURLOPT_RESOLVE' ) ) {
            return;
        }
        $parts = wp_parse_url( $url );
        if ( empty( $parts['host'] ) ) {
            return;
        }
        $host = strtolower( (string) $parts['host'] );
        if ( str_starts_with( $host, '[' ) && str_ends_with( $host, ']' ) ) {
            $host = substr( $host, 1, -1 );
        }
        if ( empty( self::$resolved_cache[ $host ] ) ) {
            return; // No vetted IPs - let cURL resolve normally (will be re-checked above).
        }

        $scheme = isset( $parts['scheme'] ) ? strtolower( (string) $parts['scheme'] ) : 'https';
        $port   = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );

        $entries = [];
        // CURLOPT_RESOLVE format: "HOST:PORT:IP1,IP2,..."
        $entries[] = $host . ':' . $port . ':' . implode( ',', self::$resolved_cache[ $host ] );

        // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- defensive: curl_setopt may fail on weird builds
        @curl_setopt( $handle, CURLOPT_RESOLVE, $entries );
    }

    /**
     * The name to give dns_get_record(): with a trailing dot when it has a dot
     * of its own, so the resolver asks for that name only.
     *
     * On Linux dns_get_record() is res_nsearch(): when the name has no record
     * of the type asked for (api.mollie.com has an IPv4 address and no IPv6
     * one), it goes on to try the name with each search domain of
     * /etc/resolv.conf appended. Shared hosts often list their own domain
     * there, with a wildcard record, so "no IPv6 address" came back as the
     * host's own web server. That address was pinned beside the real one,
     * cURL tries IPv6 first, and every request to that service failed with
     * "cURL error 60: no alternative certificate subject name matches target
     * hostname" (Mollie payments, forum report December 2026; until 1.1.50).
     * getaddrinfo(), which cURL uses on its own, asks for both types at once
     * and never got that far. A one-label name ("intranet") is left to the
     * search domains, as it is everywhere else; a name that already ends in a
     * dot is returned as it is.
     */
    public static function absolute_dns_name( string $host ): string {
        if ( '' === $host || str_ends_with( $host, '.' ) || ! str_contains( $host, '.' ) ) {
            return $host;
        }
        return $host . '.';
    }

    /**
     * Resolve a hostname to all A (IPv4) and AAAA (IPv6) addresses: the
     * addresses checked for private ranges and the ones cURL is pinned to.
     * Also used by Notifications::host_is_public().
     *
     * @param string $host Hostname to resolve.
     * @return string[] De-duplicated list of resolved IP addresses.
     */
    public static function resolve_all_ips( string $host ): array {
        $ips = [];

        if ( function_exists( 'dns_get_record' ) ) {
            // Asked as an absolute name first (see absolute_dns_name()).
            $query = self::absolute_dns_name( $host );
            $ips   = self::dns_addresses( $query );
            // A name that exists only with a search domain added ("db.internal"
            // meaning db.internal.corp.example) has no address as written:
            // then ask as cURL itself would, search domains included. Only when
            // the name has no address at all, so a missing IPv6 record of a
            // name that has an IPv4 one is never filled in from there.
            if ( empty( $ips ) && $query !== $host ) {
                $ips = self::dns_addresses( $host );
            }
        }

        // Fallback: at least pick up the IPv4 result gethostbynamel sees.
        if ( empty( $ips ) && function_exists( 'gethostbynamel' ) ) {
            $fallback = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS may fail
            if ( is_array( $fallback ) ) {
                $ips = array_merge( $ips, $fallback );
            }
        }

        return array_values( array_unique( array_filter( $ips ) ) );
    }

    /**
     * The A and AAAA addresses dns_get_record() returns for a name.
     *
     * @return string[]
     */
    private static function dns_addresses( string $name ): array {
        $ips = [];
        $records = @dns_get_record( $name, DNS_A ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS may fail
        foreach ( is_array( $records ) ? $records : [] as $rec ) {
            if ( ! empty( $rec['ip'] ) ) {
                $ips[] = (string) $rec['ip'];
            }
        }
        $records6 = @dns_get_record( $name, DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS may fail
        foreach ( is_array( $records6 ) ? $records6 : [] as $rec ) {
            if ( ! empty( $rec['ipv6'] ) ) {
                $ips[] = (string) $rec['ipv6'];
            }
        }
        return $ips;
    }

    /**
     * Check whether an IP address falls within private/reserved ranges.
     *
     * @param string $ip IP address.
     * @return bool True if private.
     */
    private static function is_private_ip( string $ip ): bool {
        // An IPv4 address written as an IPv6 one is tested as the IPv4
        // address it stands for. Until 1.1.43 "::ffff:10.0.0.1",
        // "::ffff:a9fe:a9fe" (169.254.169.254) and the NAT64 form
        // "64:ff9b::a00:1" all passed as public.
        $ip = self::embedded_ipv4( $ip );

        // Cloud metadata endpoint - always block.
        if ( in_array( $ip, self::METADATA_IPS, true ) ) {
            return true;
        }

        $bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on text that is not an address
        if ( false === $bin ) {
            return true; // Not an address at all.
        }

        if ( 16 === strlen( $bin ) ) {
            // Checked on the bytes, so every spelling of an address counts
            // ("0:0:0:0:0:0:0:1" is "::1").
            $first  = ord( $bin[0] );
            $second = ord( $bin[1] );
            if ( str_repeat( "\0", 15 ) . "\1" === $bin        // ::1 loopback
                || str_repeat( "\0", 16 ) === $bin              // :: unspecified
                || 0xfc === ( $first & 0xfe )                    // fc00::/7 unique local
                || ( 0xfe === $first && 0x80 === ( $second & 0xc0 ) ) // fe80::/10 link-local
            ) {
                return true;
            }
        } elseif ( 100 === ord( $bin[0] ) && 64 === ( ord( $bin[1] ) & 0xc0 ) ) {
            // 100.64.0.0/10: carrier-grade NAT space, never a public host
            // (Alibaba's metadata address sits in it; so do Tailscale networks).
            return true;
        }

        // Use PHP's built-in validation.
        if ( filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) === false ) {
            return true;
        }

        return false;
    }

    /**
     * The IPv4 address inside an IPv4-mapped (::ffff:a.b.c.d), NAT64
     * (64:ff9b::a.b.c.d) or IPv4-compatible (::a.b.c.d) IPv6 address, in
     * whatever way it is spelled. Any other input is returned unchanged.
     */
    public static function embedded_ipv4( string $ip ): string {
        $bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- warns on text that is not an address
        if ( false === $bin || 16 !== strlen( $bin ) ) {
            return $ip;
        }
        $head = substr( $bin, 0, 12 );
        $tail = substr( $bin, 12 );
        $is_embedded = str_repeat( "\0", 10 ) . "\xff\xff" === $head            // ::ffff:0:0/96
            || "\x00\x64\xff\x9b" . str_repeat( "\0", 8 ) === $head           // 64:ff9b::/96
            // ::/96, except "::" and "::1" themselves.
            || ( str_repeat( "\0", 12 ) === $head && "\0\0\0\0" !== $tail && "\0\0\0\1" !== $tail );
        if ( ! $is_embedded ) {
            return $ip;
        }
        $v4 = inet_ntop( $tail );
        return is_string( $v4 ) ? $v4 : $ip;
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 4. REQUEST LOGGING
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Buffer a log entry for later flush (runs once at shutdown instead of per-request).
     *
     * @param string $url     Target URL.
     * @param string $method  HTTP method.
     * @param string $caller  Detected caller (e.g. 'plugin:akismet').
     * @param string $status  'allowed', 'blocked', or 'logged'.
     * @param bool   $blocked Whether the request was blocked.
     */
    public static function log_request( string $url, string $method, string $caller, string $status, bool $blocked ): void {
        $host      = self::extract_host( $url );
        // CRITICAL: strip secrets before storage. Full URLs routinely carry API
        // keys, license keys, Slack/Discord webhook IDs, signed URL signatures,
        // and bearer tokens - persisting the raw URL turns the plugin's own log
        // into a leak sink. `sanitize_url_for_log()` drops query strings and
        // redacts known-secret-path hosts.
        $clean_url = self::sanitize_url_for_log( $url );

        self::$pending_entries[] = [
            'url'           => $clean_url,
            'domain'        => $host,
            'method'        => $method,
            'caller'        => $caller,
            'timestamp'     => current_time( 'mysql' ),
            'status'        => $status,
            'blocked'       => $blocked,
            'response_code' => 0,
        ];

        self::ensure_shutdown_flush();
    }

    /**
     * Strip secrets from a URL before storing it in logs.
     *
     * Rules:
     *   1. Entire path is redacted for hosts known to encode secrets in the path
     *      (Slack/Discord/Telegram webhooks).
     *   2. The query string is stripped - it almost always contains API keys,
     *      license keys, tokens, or signed-URL signatures.
     *   3. A small "[redacted]" marker is appended if the original URL had a query
     *      so admins know something was stripped.
     *
     * @param string $url Raw target URL.
     * @return string Sanitised URL safe for persistence.
     */
    public static function sanitize_url_for_log( string $url ): string {
        $parts = wp_parse_url( $url );
        if ( ! is_array( $parts ) || ! isset( $parts['host'] ) || '' === (string) $parts['host'] ) {
            return '[invalid-url]';
        }

        $scheme = $parts['scheme'] ?? 'https';
        $host   = strtolower( $parts['host'] );
        $port   = isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '';
        $path   = $parts['path'] ?? '/';

        // Hosts whose path carries the secret - redact the whole path.
        if ( isset( self::SECRET_PATH_HOSTS[ $host ] ) ) {
            $path = '/[redacted]';
        }

        // Drop the query string entirely - flag redaction if it had content.
        $suffix = '';
        if ( ! empty( $parts['query'] ) ) {
            $suffix = '?[redacted]';
        }

        $sanitized = $scheme . '://' . $host . $port . $path . $suffix;
        // Hard limit - logged URLs must not balloon out past the column width.
        return esc_url_raw( substr( $sanitized, 0, 512 ) );
    }

    /**
     * Get the most recent outbound request log entries from the database.
     *
     * @param int $limit Maximum entries to return.
     * @return array
     */
    private static function get_log( int $limit = 500 ): array {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security log, not cacheable
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT url, domain, method, caller, status, blocked, response_code, created_at
               FROM {$wpdb->prefix}aswp_outbound_log
              ORDER BY id DESC
              LIMIT %d",
            $limit
        ), ARRAY_A );

        return is_array( $rows ) ? $rows : [];
    }

    /**
     * Register the shutdown flush exactly once per request.
     */
    private static function ensure_shutdown_flush(): void {
        if ( self::$shutdown_registered ) {
            return;
        }
        self::$shutdown_registered = true;
        add_action( 'shutdown', [ __CLASS__, 'flush_log' ] );
    }

    /**
     * Flush all buffered log entries to the database table.
     * Each entry is a simple INSERT - no read-modify-write overhead.
     * Hooked to `shutdown` so the entire request's outbound activity is saved at once.
     */
    public static function flush_log(): void {
        if ( empty( self::$pending_entries ) ) {
            return;
        }

        global $wpdb;
        $table = $wpdb->prefix . 'aswp_outbound_log';

        foreach ( self::$pending_entries as $entry ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security log, not cacheable
            $wpdb->insert(
                $table,
                [
                    // Each cut to its column: $wpdb refuses a row with a
                    // longer value and says nothing, so requests to long
                    // host names were missing from the log.
                    'url'           => substr( (string) $entry['url'], 0, 8000 ),
                    'domain'        => substr( (string) $entry['domain'], 0, 255 ),
                    'method'        => substr( (string) $entry['method'], 0, 10 ),
                    'caller'        => substr( (string) $entry['caller'], 0, 120 ),
                    'status'        => substr( (string) $entry['status'], 0, 20 ),
                    'blocked'       => $entry['blocked'] ? 1 : 0,
                    'response_code' => (int) $entry['response_code'],
                    'created_at'    => $entry['timestamp'],
                ],
                [ '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s' ]
            );
        }

        // Clear buffer.
        self::$pending_entries     = [];
        self::$shutdown_registered = false;
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 5. CALLER DETECTION
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Walk the debug backtrace to identify which plugin, theme, or core
     * component initiated the outbound HTTP request.
     *
     * @return string Caller identifier: 'core', 'plugin:slug', 'theme:name', or 'unknown'.
     */
    public static function detect_caller(): string {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace
        $trace = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 30 );

        $plugin_dir  = wp_normalize_path( WP_PLUGIN_DIR );
        $mu_dir      = wp_normalize_path( WPMU_PLUGIN_DIR );
        $theme_dir   = wp_normalize_path( get_theme_root() );
        $wp_includes = wp_normalize_path( ABSPATH . 'wp-includes' );
        $wp_admin    = wp_normalize_path( ABSPATH . 'wp-admin' );

        foreach ( $trace as $frame ) {
            if ( empty( $frame['file'] ) ) {
                continue;
            }

            $file = wp_normalize_path( $frame['file'] );

            // Skip the OutboundMonitor itself and the WP HTTP API internals.
            if ( str_contains( $file, 'OutboundMonitor.php' ) ) {
                continue;
            }
            if ( str_contains( $file, 'class-wp-http.php' ) || str_contains( $file, 'class-http.php' ) ) {
                continue;
            }

            // Plugin match.
            if ( str_starts_with( $file, $plugin_dir . '/' ) ) {
                $relative = substr( $file, strlen( $plugin_dir ) + 1 );
                $slug     = explode( '/', $relative )[0];
                return 'plugin:' . sanitize_key( $slug );
            }

            // MU-plugin match.
            if ( str_starts_with( $file, $mu_dir . '/' ) ) {
                $relative = substr( $file, strlen( $mu_dir ) + 1 );
                $slug     = explode( '/', $relative )[0];
                // For single-file MU plugins, strip extension.
                if ( str_ends_with( $slug, '.php' ) ) {
                    $slug = basename( $slug, '.php' );
                }
                return 'plugin:' . sanitize_key( $slug );
            }

            // Theme match.
            if ( str_starts_with( $file, $theme_dir . '/' ) ) {
                $relative   = substr( $file, strlen( $theme_dir ) + 1 );
                $theme_name = explode( '/', $relative )[0];
                return 'theme:' . sanitize_key( $theme_name );
            }

            // Core match.
            if ( str_starts_with( $file, $wp_includes . '/' ) || str_starts_with( $file, $wp_admin . '/' ) ) {
                return 'core';
            }
        }

        return 'unknown';
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 6. AJAX HANDLERS
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * AJAX: Return the recent outbound request log.
     */
    public static function ajax_get_outbound_log(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- integer cast with min/max bounds
        $limit = isset( $_GET['limit'] ) ? min( 500, max( 1, (int) $_GET['limit'] ) ) : 100;
        $log   = self::get_log( $limit );

        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_outbound_log" );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $blocked = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_outbound_log WHERE blocked = 1" );

        wp_send_json_success( [
            'log'     => $log,
            'total'   => $total,
            'blocked' => $blocked,
            'mode'    => get_option( self::OPT_MODE, 'log' ),
        ] );
    }

    /**
     * AJAX: Save the domain allowlist.
     */
    public static function ajax_save_outbound_allowlist(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        // The page sends the list as a JSON array in "allowlist". Up to 1.1.38
        // it sent the textarea as newline-separated "domains", which this
        // handler never read, so every save on the Outbound Monitor page
        // failed with "No allowlist data provided." That shape is still
        // accepted, for a browser that has the old admin.js cached.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- JSON payload parsed and sanitized below
        $raw = isset( $_POST['allowlist'] ) ? wp_unslash( $_POST['allowlist'] ) : null;
        if ( null === $raw && isset( $_POST['domains'] ) && is_string( $_POST['domains'] ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each entry is sanitized by save_allowlist()
            $raw = preg_split( '/[\r\n,]+/', (string) wp_unslash( $_POST['domains'] ) );
        }

        if ( null === $raw ) {
            wp_send_json_error( [ 'message' => 'No allowlist data provided.' ] );
        }

        if ( is_string( $raw ) ) {
            $decoded = json_decode( $raw, true );
            if ( ! is_array( $decoded ) ) {
                wp_send_json_error( [ 'message' => 'Invalid JSON in allowlist field.' ] );
            }
            // Sanitize decoded values.
            $raw = array_map( 'sanitize_text_field', $decoded );
        }

        if ( ! is_array( $raw ) ) {
            wp_send_json_error( [ 'message' => 'Allowlist must be an array of domain patterns.' ] );
        }

        // Save mode if provided.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized via sanitize_key
        if ( isset( $_POST['mode'] ) ) {
            $mode = sanitize_key( wp_unslash( $_POST['mode'] ) );
            if ( in_array( $mode, [ 'log', 'enforce' ], true ) ) {
                update_option( self::OPT_MODE, $mode, false );
            }
        }

        // Save block_private setting if provided.
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized via rest_sanitize_boolean
        if ( isset( $_POST['block_private'] ) ) {
            $block_private = rest_sanitize_boolean( wp_unslash( $_POST['block_private'] ) );
            update_option( self::OPT_BLOCK_PRIVATE, $block_private, false );
        }

        // The "Enable Outbound Monitoring" switch on the same page (sent with
        // every save, and never stored before).
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized via rest_sanitize_boolean
        if ( isset( $_POST['enabled'] ) ) {
            update_option( self::OPT_ENABLED, rest_sanitize_boolean( wp_unslash( $_POST['enabled'] ) ) );
        }

        self::save_allowlist( $raw );

        // Audit log.
        self::audit( 'save_outbound_allowlist', 'outbound_monitor', '', sprintf(
            'Outbound Monitor settings saved (monitoring %s, mode %s, %d allowed domains)',
            get_option( self::OPT_ENABLED, true ) ? 'on' : 'off',
            (string) get_option( self::OPT_MODE, 'log' ),
            count( self::get_allowlist() )
        ) );

        wp_send_json_success( [
            'message'   => 'Outbound Monitor settings saved.',
            'allowlist' => self::get_allowlist(),
            'mode'      => get_option( self::OPT_MODE, 'log' ),
            'enabled'   => (bool) get_option( self::OPT_ENABLED, true ),
        ] );
    }

    /**
     * AJAX: Return aggregated outbound request statistics.
     * Uses SQL aggregation instead of loading all rows into PHP.
     */
    public static function ajax_get_outbound_stats(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        global $wpdb;
        $table = $wpdb->prefix . 'aswp_outbound_log';

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security log, not cacheable
        $total_requests = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
        $blocked_count  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE blocked = 1" );

        $top_domains = $wpdb->get_results(
            "SELECT domain, COUNT(*) AS count FROM {$table} WHERE domain != '' GROUP BY domain ORDER BY count DESC LIMIT 15",
            ARRAY_A
        );

        $top_callers = $wpdb->get_results(
            "SELECT caller, COUNT(*) AS count FROM {$table} GROUP BY caller ORDER BY count DESC LIMIT 15",
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        wp_send_json_success( [
            'total_requests' => $total_requests,
            'blocked_count'  => $blocked_count,
            'top_domains'    => is_array( $top_domains ) ? $top_domains : [],
            'top_callers'    => is_array( $top_callers ) ? $top_callers : [],
            'mode'           => get_option( self::OPT_MODE, 'log' ),
            'allowlist'      => self::get_allowlist(),
            'block_private'  => (bool) get_option( self::OPT_BLOCK_PRIVATE, true ),
            'timestamp'      => current_time( 'mysql' ),
        ] );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // 7. SECURITY EVENT LOGGING
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Record a security event in the aswp_events table.
     *
     * @param string $url         Target URL.
     * @param string $method      HTTP method.
     * @param string $caller      Detected caller.
     * @param string $description Event description.
     */
    private static function record_security_event( string $url, string $method, string $caller, string $description ): void {
        global $wpdb;

        $host      = self::extract_host( $url );
        $clean_url = self::sanitize_url_for_log( $url );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'outbound_blocked',
                'severity'    => 'high',
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'user_id'     => get_current_user_id(),
                'url'         => $clean_url,
                'method'      => substr( (string) $method, 0, 10 ),
                // 40 = the column. With the whole host name in it, a blocked
                // request to any host of more than 31 characters was not logged.
                'rule_id'     => substr( 'outbound_' . sanitize_key( $host ), 0, 40 ),
                'description' => sprintf(
                    '%s - Domain: %s, Caller: %s, Method: %s',
                    $description,
                    $host,
                    $caller,
                    $method
                ),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ]
        );

        do_action( 'aswp_security_event', 'outbound_blocked', sprintf(
            '%s. Domain: %s, called by: %s (%s). If this is a service you use, add the domain to the Outbound Monitor allowlist.',
            $description,
            $host,
            $caller,
            $method
        ), 'medium' );
    }

    // ═════════════════════════════════════════════════════════════════════════
    // PRIVATE HELPERS
    // ═════════════════════════════════════════════════════════════════════════

    /**
     * Extract and normalise the hostname from a URL.
     *
     * @param string $url URL string.
     * @return string Lowercase hostname or empty string.
     */
    private static function extract_host( string $url ): string {
        $parsed = wp_parse_url( $url );
        // Not empty(): the host "0" (which is 0.0.0.0) is empty to PHP, and
        // until 1.1.43 a redirect to http://0/ was followed unchecked.
        if ( ! is_array( $parsed ) || ! isset( $parsed['host'] ) || '' === (string) $parsed['host'] ) {
            return '';
        }
        return strtolower( (string) $parsed['host'] );
    }

    /**
     * Write an entry to the audit log table.
     *
     * @param string $action   Action identifier.
     * @param string $obj_type Object type.
     * @param string $obj_id   Object ID.
     * @param string $desc     Human-readable description.
     */
    private static function audit( string $action, string $obj_type, string $obj_id, string $desc ): void {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => get_current_user_id(),
                'username'    => wp_get_current_user()->user_login,
                'action'      => $action,
                'object_type' => $obj_type,
                'object_id'   => $obj_id,
                'description' => $desc,
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }
}

<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Logs every HTTP request to aswp_visitor_log.
 * Hooked at init priority 1 - very early.
 */
class RequestLogger {

    /** Extensions to skip when log_exclude_assets is on */
    private const ASSET_EXTENSIONS = [
        'css', 'js', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg',
        'ico', 'woff', 'woff2', 'ttf', 'eot', 'otf', 'mp4', 'mp3',
        'pdf', 'zip', 'map',
    ];

    /** Paths that are never useful to log */
    private const SKIP_PATHS = [
        '/wp-cron.php',
        '/wp-admin/admin-ajax.php',  // optionally skip AJAX pings (heartbeat)
    ];

    /**
     * Result of the block-list lookup for this request, shared between
     * enforce_block() and log_current_request() so the table is read once.
     *
     * @var array{ip:string,blocked:bool,reason:string}|null
     */
    private static ?array $block_state = null;

    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
    /**
     * Refuse a request from a blocked IP.
     *
     * Runs on `init` at priority 0, registered before any module, so it is the
     * first thing the plugin does: ahead of the firewall (a blocked address
     * costs no rule matching and is never tarpitted) and independent of the
     * visitor log. Until 1.1.42 the block list was enforced only at the end of
     * log_current_request(), after that function's own early exits, so a
     * blocked address was served whenever nothing was logged: logging switched
     * off, a path ending in a static-file extension, admin-ajax heartbeats.
     *
     * The escapes that protect the site owner are kept: Safe Mode, the
     * whitelist (which covers loopback and the admin-grace rule), and a
     * logged-in administrator, whose address is unblocked on the spot.
     *
     * One thing the old code let through is now refused on purpose: a
     * logged-in user who is NOT an administrator, working in wp-admin from a
     * blocked address (the logger skipped wp-admin requests of logged-in
     * users before it ever looked at the block list). A block that a
     * subscriber account can step around is not a block. An editor caught
     * by a block on a shared office address is released by an administrator
     * opening any page from that address, or by removing the block.
     *
     * wp-cron.php stays exempt on purpose. It runs nothing the caller controls,
     * and refusing it would stop scheduled tasks on a server whose own address
     * ended up on the list.
     */
    public static function enforce_block(): void {
        if ( defined( 'DOING_CRON' ) && DOING_CRON )       return;
        if ( defined( 'WP_CLI' )     && WP_CLI )           return;
        if ( defined( 'ASWP_INTERNAL' ) && ASWP_INTERNAL ) return;

        $ip = self::get_real_ip();

        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) {
            self::$block_state = [ 'ip' => $ip, 'blocked' => false, 'reason' => '' ];
            return;
        }

        $check             = self::check_blocked( $ip );
        self::$block_state = [ 'ip' => $ip, 'blocked' => $check['blocked'], 'reason' => $check['reason'] ];
        if ( ! $check['blocked'] ) {
            return;
        }

        // Safe Mode: nothing is enforced. The logger still records the request.
        if ( self::blocking_disabled() ) {
            return;
        }

        // A logged-in administrator is never locked out of their own site.
        if ( self::is_current_user_admin() ) {
            global $wpdb;
            $wpdb->delete( $wpdb->prefix . 'aswp_blocked_ips', [ 'ip' => $ip ], [ '%s' ] );
            self::$block_state = [ 'ip' => $ip, 'blocked' => false, 'reason' => '' ];
            return;
        }

        self::record_blocked_request( $ip, $check['reason'] );
        self::send_blocked_response( $check['reason'] );
    }

    private static function blocking_disabled(): bool {
        return ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED )
            || ( defined( 'ASWP_DISABLE_BLOCKING' ) && ASWP_DISABLE_BLOCKING );
    }

    /**
     * Write the visitor-log row for a refused request and bump the counter on
     * the block-list row. Unlike ordinary logging this ignores the "skip static
     * assets" rule: a refused request is worth a row whatever its path looks
     * like. It still honours the master logging switch.
     */
    private static function record_blocked_request( string $ip, string $reason ): void {
        global $wpdb;

        // The counter on the IP Block List page works without the visitor log.
        $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}aswp_blocked_ips SET request_count = request_count + 1, updated_at = %s WHERE ip = %s",
            current_time( 'mysql' ),
            $ip
        ) );

        if ( ! get_option( 'aswp_log_enabled', true ) ) {
            return;
        }

        // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- request logger reads raw request data
        $uri    = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
        $ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 500 ) : '';
        $ref    = isset( $_SERVER['HTTP_REFERER'] )    ? substr( esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ), 0, 500 ) : '';
        // phpcs:enable
        [ $is_bot, $bot_score, $ua_family, $os_family ] = self::analyze_ua( $ua );

        $suppress = $wpdb->suppress_errors( true ); // the table may not exist yet on a half-finished install
        $wpdb->insert(
            $wpdb->prefix . 'aswp_visitor_log',
            [
                'ip'           => $ip,
                'ip_long'      => self::ip_to_long( $ip ),
                'country'      => self::get_country( $ip ),
                'method'       => substr( $method, 0, 10 ),
                'url'          => home_url( $uri ),
                'referer'      => $ref,
                'user_agent'   => $ua,
                'ua_family'    => $ua_family,
                'os_family'    => $os_family,
                'user_id'      => 0,
                'username'     => '',
                'status_code'  => 403,
                'is_bot'       => $is_bot ? 1 : 0,
                'bot_score'    => $bot_score,
                'is_blocked'   => 1,
                'block_reason' => $reason,
                'created_at'   => current_time( 'mysql' ),
            ],
            [ '%s','%d','%s','%s','%s','%s','%s','%s','%s','%d','%s','%d','%d','%d','%d','%s','%s' ]
        );
        $wpdb->suppress_errors( $suppress );
    }

    public static function log_current_request(): void {
        // ── Hard bail-outs first ──────────────────────────────────────────────
        if ( defined( 'DOING_CRON' ) && DOING_CRON )   return;
        if ( defined( 'WP_CLI' )     && WP_CLI )        return;
        if ( defined( 'ASWP_INTERNAL' ) && ASWP_INTERNAL ) return;

        // Skip wp-admin backend requests for logged-in users - these are admin
        // operations (post edits, settings saves, etc.), not visitor traffic.
        // Unauthenticated wp-admin access is still logged (potential probe).
        if ( is_admin() && function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) return;

        // ── Safety: only run once DB tables exist ────────────────────────────
        global $wpdb;
        static $table_ok = null;
        if ( $table_ok === null ) {
            $table_ok = (bool) $wpdb->get_var( $wpdb->prepare(
                "SELECT TABLE_NAME FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
                $wpdb->prefix . 'aswp_visitor_log'
            ) );
        }
        if ( ! $table_ok ) return;

        if ( ! get_option( 'aswp_log_enabled', true ) ) return;

        // phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- request logger reads raw request data on every page load
        $uri = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';

        // Skip static assets if configured
        if ( get_option( 'aswp_log_exclude_assets', true ) ) {
            $ext = strtolower( pathinfo( strtok( $uri, '?' ), PATHINFO_EXTENSION ) );
            if ( in_array( $ext, self::ASSET_EXTENSIONS, true ) ) {
                return;
            }
        }

        // Check skip paths
        $path = strtok( $uri, '?' );
        foreach ( self::SKIP_PATHS as $skip ) {
            if ( $path === $skip ) {
                // For admin-ajax: skip heartbeat + all plugin's own AJAX calls (they're internal noise)
                if ( $skip === '/wp-admin/admin-ajax.php' ) {
                    $action = isset( $_POST['action'] ) ? sanitize_key( $_POST['action'] ) :
                              ( isset( $_GET['action'] )  ? sanitize_key( $_GET['action'] )  : '' );
                    if ( $action === 'heartbeat' || str_starts_with( $action, 'aswp_' ) ) {
                        return;
                    }
                    break; // non-heartbeat, non-plugin AJAX - continue logging
                }
                return; // skip all other SKIP_PATHS entries (e.g. wp-cron.php)
            }
        }

        global $wpdb;

        $ip     = self::get_real_ip();
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
        $ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 500 ) : '';
        $ref    = isset( $_SERVER['HTTP_REFERER'] )    ? substr( esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ), 0, 500 ) : '';
        // phpcs:enable
        $url    = home_url( $uri );

        // The database refuses a whole row when one value is longer than its
        // column or is not valid UTF-8, so a request with an 11-letter method
        // or a raw 0xFF byte in its address used to leave no trace in the log.
        $method = substr( $method, 0, 10 );
        if ( function_exists( 'wp_check_invalid_utf8' ) ) {
            $url = wp_check_invalid_utf8( $url, true );
            $ref = wp_check_invalid_utf8( $ref, true );
            $ua  = wp_check_invalid_utf8( $ua, true );
        }

        // Determine current user
        $user_id  = 0;
        $username = '';
        if ( is_user_logged_in() ) {
            $user     = wp_get_current_user();
            $user_id  = (int) $user->ID;
            $username = $user->user_login;
        }

        // Simple bot / UA detection
        [ $is_bot, $bot_score, $ua_family, $os_family ] = self::analyze_ua( $ua );

        // Block state. enforce_block() normally looked this up already (and
        // refused the request if it had to); the lookup here only runs when
        // this method is called on its own.
        if ( null !== self::$block_state && self::$block_state['ip'] === $ip ) {
            $block_check = self::$block_state;
        } else {
            // ── Whitelist bypass: whitelisted IPs are never blocked ───────────
            $is_whitelisted = class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip );
            $block_check    = ( ! $is_whitelisted ) ? self::check_blocked( $ip ) : [ 'blocked' => false, 'reason' => '' ];
        }
        $is_blocked   = $block_check['blocked'] ? 1 : 0;
        $block_reason = $block_check['reason'];

        // "Exclude Search Engine Crawlers": skip the log row, but nothing
        // else. The block check above and the 403 below still apply, so a
        // blocked IP cannot slip through by calling itself Googlebot. (The
        // setting existed since 1.0 and was never read until 1.1.36.)
        $skip_row = $is_bot && ! $is_blocked
            && get_option( 'aswp_log_exclude_bots', false )
            && self::is_search_engine_ua( $ua );

        // Page title & post ID will be empty at init, populated later if possible
        // We do a deferred update hook to enrich the log row after WP query runs.
        $row_id = null;

        // Insert
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom plugin table, not cacheable
        $inserted = $skip_row ? false : $wpdb->insert(
            $wpdb->prefix . 'aswp_visitor_log',
            [
                'ip'           => $ip,
                'ip_long'      => self::ip_to_long( $ip ),
                'country'      => self::get_country( $ip ),
                'method'       => $method,
                'url'          => $url,
                'referer'      => $ref,
                'user_agent'   => $ua,
                'ua_family'    => $ua_family,
                'os_family'    => $os_family,
                'user_id'      => $user_id,
                'username'     => $username,
                'status_code'  => $is_blocked ? 403 : ( http_response_code() ?: 200 ),
                'is_bot'       => $is_bot ? 1 : 0,
                'bot_score'    => $bot_score,
                'is_blocked'   => $is_blocked,
                'block_reason' => $block_reason,
                'created_at'   => current_time( 'mysql' ),
            ],
            [ '%s','%d','%s','%s','%s','%s','%s','%s','%s','%d','%s','%d','%d','%d','%d','%s','%s' ]
        );

        if ( $inserted ) {
            $row_id = $wpdb->insert_id;
            // Store row ID in a global so we can enrich it later
            $GLOBALS['aswp_current_log_id'] = $row_id;

            // Real-time increment: update the blocked_ips request counter immediately
            // so the IP Management page shows accurate counts without waiting for cron.
            if ( $is_blocked ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- must increment counter in real-time
                $wpdb->query( $wpdb->prepare(
                    "UPDATE {$wpdb->prefix}aswp_blocked_ips SET request_count = request_count + 1, updated_at = %s WHERE ip = %s",
                    current_time( 'mysql' ),
                    $ip
                ) );
            }
        }

        // Enrich with page title after WP loads the query
        add_action( 'wp', function () use ( $row_id ) {
            if ( ! $row_id ) return;
            global $wpdb, $post;
            $title   = '';
            $post_id = 0;
            if ( is_singular() && $post ) {
                $title   = get_the_title( $post );
                $post_id = $post->ID;
            } elseif ( is_home() || is_front_page() ) {
                $title = get_bloginfo( 'name' );
            } elseif ( is_archive() ) {
                $title = get_the_archive_title();
            } elseif ( is_search() ) {
                $title = 'Search: ' . get_search_query();
            } elseif ( is_404() ) {
                $title = '404 Not Found';
                // Update status code too
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom plugin table, not cacheable
                $wpdb->update(
                    $wpdb->prefix . 'aswp_visitor_log',
                    [ 'status_code' => 404 ],
                    [ 'id' => $row_id ],
                    [ '%d' ],
                    [ '%d' ]
                );
            }
            if ( $title || $post_id ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom plugin table, not cacheable
                $wpdb->update(
                    $wpdb->prefix . 'aswp_visitor_log',
                    [ 'page_title' => substr( $title, 0, 255 ), 'post_id' => $post_id ],
                    [ 'id' => $row_id ],
                    [ '%s', '%d' ],
                    [ '%d' ]
                );
            }
        }, 20 );

        // If blocked, send 403 and exit - but NEVER block logged-in administrators.
        // This prevents the plugin from locking the site owner out of their own site.
        if ( $is_blocked ) {
            // Safe-mode / emergency kill-switch - skip ALL blocking enforcement
            if ( self::blocking_disabled() ) {
                // Blocking disabled via wp-config.php - skip enforcement
            } elseif ( self::is_current_user_admin() ) {
                // Logged-in administrator - never enforce block, auto-unblock their IP
                global $wpdb;
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- custom plugin table, not cacheable
                $wpdb->delete(
                    $wpdb->prefix . 'aswp_blocked_ips',
                    [ 'ip' => $ip ],
                    [ '%s' ]
                );
            } else {
                self::send_blocked_response( $block_reason );
            }
        }
    }
    // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

    // ── Helpers ────────────────────────────────────────────────────────────────

    // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- IP detection must read raw server variables
    public static function get_real_ip(): string {
        $raw_remote = isset( $_SERVER['REMOTE_ADDR'] )
            ? (string) wp_unslash( $_SERVER['REMOTE_ADDR'] )
            : '0.0.0.0';
        $remote = self::normalize_ip( $raw_remote );

        // Cloudflare - ONLY trust CF-Connecting-IP if REMOTE_ADDR is actually a Cloudflare edge IP
        if ( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && get_option( 'aswp_cloudflare_integration', false ) ) {
            if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_cloudflare_ip( $remote ) ) {
                $cf_ip = self::normalize_ip( (string) wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
                if ( '' !== $cf_ip ) {
                    return $cf_ip;
                }
            }
            // REMOTE_ADDR is not a Cloudflare IP - ignore the header (possible spoof)
        }

        // Trusted proxy forwarded IP - walk the chain from right to left,
        // returning the rightmost IP that is NOT a known trusted proxy.
        // The trust list accepts:
        //   - exact IPs           (e.g. "10.0.0.5")
        //   - CIDR blocks         (e.g. "10.0.0.0/24" or "fd00::/8")
        //   - comma OR newline-separated values (admin Settings textarea)
        // CIDR support is required: admins routinely list "10.0.0.0/8"
        // because they don't know the exact NAT egress IP. Without it the
        // entire trusted-proxy feature silently does nothing.
        $trusted = self::trusted_proxy_list();
        if ( ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) && self::ip_matches_any( $remote, $trusted ) ) {
            $ips = array_map( 'trim', explode( ',', (string) wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) );
            // Walk right-to-left: each IP should be a trusted proxy until we hit the client
            for ( $i = count( $ips ) - 1; $i >= 0; $i-- ) {
                $candidate = self::normalize_ip( $ips[ $i ] );
                if ( '' === $candidate ) {
                    break; // Invalid IP in chain - stop and fall back to REMOTE_ADDR
                }
                if ( ! self::ip_matches_any( $candidate, $trusted ) ) {
                    return $candidate;
                }
            }
        }
        return $remote;
    }
    // phpcs:enable

    /**
     * Normalize an IP string to its canonical form.
     *
     * Two normalizations are applied:
     *   1. IPv4-mapped IPv6 (`::ffff:1.2.3.4`) collapses to its IPv4 form.
     *      This is critical: without it, every block in `aswp_blocked_ips`
     *      stored as `1.2.3.4` is bypassed by reaching the same host over
     *      IPv6 on a dual-stack server (the kernel delivers REMOTE_ADDR as
     *      `::ffff:1.2.3.4` and the SQL `WHERE ip = ...` lookup misses).
     *   2. Inet_pton round-trip canonicalises IPv6 representations
     *      (`2001:db8::1` vs `2001:0db8:0000::0001` etc.).
     *
     * Returns '' when the input is not a valid IP.
     */
    public static function normalize_ip( string $ip ): string {
        $ip = trim( $ip );
        if ( '' === $ip ) {
            return '';
        }
        // Strip IPv6 zone suffix (`fe80::1%eth0`) - irrelevant for blocklist matching.
        if ( false !== ( $pos = strpos( $ip, '%' ) ) ) {
            $ip = substr( $ip, 0, $pos );
        }
        // Collapse ::ffff:1.2.3.4 → 1.2.3.4
        if ( 0 === stripos( $ip, '::ffff:' ) ) {
            $candidate = substr( $ip, 7 );
            if ( filter_var( $candidate, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
                return $candidate;
            }
        }
        // Validate, then canonicalise IPv6.
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return '';
        }
        if ( str_contains( $ip, ':' ) ) {
            $packed = @inet_pton( $ip );
            if ( false !== $packed ) {
                $canonical = @inet_ntop( $packed );
                if ( is_string( $canonical ) && '' !== $canonical ) {
                    return $canonical;
                }
            }
        }
        return $ip;
    }

    /** True when $ip is listed under Settings > Trusted Proxy IPs. For Whitelist::proxy_hint(). */
    public static function is_trusted_proxy( string $ip ): bool {
        return self::ip_matches_any( self::normalize_ip( $ip ), self::trusted_proxy_list() );
    }

    /**
     * Parse the trusted-proxy option into a list of {ip|cidr} strings.
     */
    private static function trusted_proxy_list(): array {
        $raw = get_option( 'aswp_trust_proxy_ips', '' );
        if ( is_string( $raw ) ) {
            $list = preg_split( '/[\s,]+/', $raw ) ?: [];
        } else {
            $list = (array) $raw;
        }
        return array_values( array_filter( array_map( 'trim', $list ) ) );
    }

    /**
     * True when $ip matches any entry in $list (exact match OR CIDR).
     * Delegates CIDR math to Whitelist::ip_in_cidr() to avoid duplication.
     */
    private static function ip_matches_any( string $ip, array $list ): bool {
        if ( '' === $ip ) {
            return false;
        }
        foreach ( $list as $entry ) {
            if ( str_contains( $entry, '/' ) ) {
                if ( class_exists( '\\FortressWP\\Whitelist' )
                     && \FortressWP\Whitelist::ip_in_cidr( $ip, $entry ) ) {
                    return true;
                }
            } elseif ( self::normalize_ip( (string) $entry ) === $ip ) {
                // Compared in normalized form: until 1.1.43 "2001:DB8::5" or
                // "2001:0db8:0::5" in the list never matched the proxy
                // 2001:db8::5. An entry that is not an address normalizes to
                // '' and matches nothing ($ip is never '').
                return true;
            }
        }
        return false;
    }

    /**
     * Check if the current request is from a logged-in administrator.
     *
     * Uses the standard WP function first, with a direct auth-cookie
     * fallback for edge cases where the WP user system isn't fully
     * initialized at this early hook (init priority 1).
     */
    private static function is_current_user_admin(): bool {
        // Primary: standard WordPress check
        if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in()
             && function_exists( 'current_user_can' ) && current_user_can( 'manage_options' ) ) {
            return true;
        }

        // Fallback: validate the logged-in cookie directly.
        // This covers rare timing issues where the global $current_user
        // hasn't been populated yet but the cookie IS present and valid.
        if ( defined( 'LOGGED_IN_COOKIE' ) && ! empty( $_COOKIE[ LOGGED_IN_COOKIE ] )
             && function_exists( 'wp_validate_auth_cookie' ) ) {
            $uid = wp_validate_auth_cookie( sanitize_text_field( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ) ), 'logged_in' );
            if ( $uid && function_exists( 'user_can' ) && user_can( $uid, 'manage_options' ) ) {
                return true;
            }
        }

        return false;
    }

    private static function ip_to_long( string $ip ): int {
        if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
            return (int) ip2long( $ip );
        }
        return 0;
    }

    private static function get_country( string $ip ): string {
        // class_exists: GeoIP.php may be one the server will not let WordPress
        // read (1.1.46); the visitor is then logged without a country.
        if ( ! get_option( 'aswp_geoip_enabled', false ) || ! class_exists( '\FortressWP\GeoIP' ) ) {
            return '';
        }
        return \FortressWP\GeoIP::instance()->country( $ip );
    }

    /** Crawlers the "Exclude Search Engine Crawlers" setting leaves out of the log. */
    private const SEARCH_ENGINE_UAS = [
        'googlebot', 'adsbot-google', 'mediapartners-google', 'google-inspectiontool', 'googleother',
        'bingbot', 'bingpreview', 'msnbot', 'adidxbot',
        'duckduckbot', 'yandexbot', 'baiduspider', 'applebot', 'slurp',
    ];

    public static function is_search_engine_ua( string $ua ): bool {
        $ua = strtolower( $ua );
        foreach ( self::SEARCH_ENGINE_UAS as $needle ) {
            if ( str_contains( $ua, $needle ) ) {
                return true;
            }
        }
        return false;
    }

    private static function analyze_ua( string $ua ): array {
        if ( empty( $ua ) ) {
            return [ true, 90, 'Empty UA', 'Unknown' ];
        }

        $ua_lower  = strtolower( $ua );
        $is_bot    = false;
        $bot_score = 0;
        $ua_family = 'Unknown';
        $os_family = 'Unknown';

        // Known scanners - immediate high score
        $scanners = [ 'sqlmap', 'nikto', 'nmap', 'masscan', 'wpscan', 'dirbuster',
                      'gobuster', 'nuclei', 'acunetix', 'nessus', 'zap', 'burpsuite' ];
        foreach ( $scanners as $s ) {
            if ( str_contains( $ua_lower, $s ) ) {
                return [ true, 100, ucfirst( $s ), 'Scanner' ];
            }
        }

        // Headless browsers
        if ( str_contains( $ua_lower, 'headlesschrome' ) ) {
            $is_bot = true; $bot_score = 85; $ua_family = 'HeadlessChrome';
        } elseif ( str_contains( $ua_lower, 'phantomjs' ) ) {
            $is_bot = true; $bot_score = 90; $ua_family = 'PhantomJS';
        }

        // Common bots / crawlers (benign)
        $bots = [
            'googlebot' => 'Googlebot', 'bingbot' => 'Bingbot', 'slurp' => 'Yahoo',
            'duckduckbot' => 'DuckDuckBot', 'baiduspider' => 'Baidu',
            'yandexbot' => 'YandexBot', 'facebookexternalhit' => 'FacebookBot',
            'twitterbot' => 'Twitterbot', 'linkedinbot' => 'LinkedInBot',
            'applebot' => 'Applebot', 'ahrefsbot' => 'AhrefsBot',
            'semrushbot' => 'SEMrushBot', 'mj12bot' => 'MJ12Bot',
            'dotbot' => 'DotBot', 'rogerbot' => 'Rogerbot',
            'python-requests' => 'Python-requests', 'python-urllib' => 'Python-urllib',
            'curl/' => 'cURL', 'go-http-client' => 'Go HTTP',
            'java/' => 'Java HTTP', 'scrapy' => 'Scrapy',
            'wget' => 'Wget', 'libwww-perl' => 'Perl LWP',
            'gptbot' => 'GPTBot', 'chatgpt-user' => 'ChatGPT-User',
            'claudebot' => 'ClaudeBot', 'claude-web' => 'Claude-Web',
            'anthropic-ai' => 'Anthropic', 'ccbot' => 'CCBot',
            'google-extended' => 'Google-Extended', 'perplexitybot' => 'PerplexityBot',
            'bytespider' => 'Bytespider', 'diffbot' => 'Diffbot',
            'meta-externalagent' => 'Meta AI', 'cohere-ai' => 'Cohere',
            'ai2bot' => 'AI2Bot', 'omgilibot' => 'Omgilibot',
            'youbot' => 'YouBot', 'imagesiftbot' => 'ImagesiftBot',
            'amazonbot' => 'Amazonbot',
            // Google services (use HTTP library UAs but include service name)
            'google-http-java-client' => 'Google Service',
            'google-site-verification' => 'Google Verify',
            'google-inspectiontool'    => 'Google Inspector',
            'google-read-aloud'        => 'Google ReadAloud',
            'google-adwords'           => 'Google Ads',
            'adsbot-google'            => 'Google AdsBot',
            'apis-google'              => 'Google APIs',
            'mediapartners-google'     => 'Google AdSense',
            'feedfetcher-google'       => 'Google Feed',
            'googleother'              => 'GoogleOther',
            'google favicon'           => 'Google Favicon',
            // Microsoft services
            'microsoft-cryptoapi'      => 'MS CryptoAPI',
            'microsoft office'         => 'MS Office',
            'microsoft outlook'        => 'MS Outlook',
            'microsoft url control'    => 'MS URL Control',
            'microsoft bits'           => 'MS BITS',
            'bingpreview'              => 'Bing Preview',
            'msnbot'                   => 'MSNBot',
            'sharepoint'               => 'SharePoint',
            // Monitoring services
            'uptimerobot'              => 'UptimeRobot',
            'pingdom'                  => 'Pingdom',
            'statuscake'               => 'StatusCake',
            'site24x7'                 => 'Site24x7',
        ];

        foreach ( $bots as $needle => $name ) {
            if ( str_contains( $ua_lower, $needle ) ) {
                $is_bot    = true;
                $ua_family = $name;
                if ( $bot_score < 30 ) $bot_score = 30;
                break;
            }
        }

        // Browser family detection (simple). Edge and Opera also say "Chrome",
        // and every Android user agent also says "Linux", so the more specific
        // names are tested first.
        if ( ! $is_bot ) {
            if ( str_contains( $ua_lower, 'edg/' ) || str_contains( $ua_lower, 'edga/' ) || str_contains( $ua_lower, 'edgios/' ) || str_contains( $ua_lower, 'edge/' ) ) $ua_family = 'Edge';
            elseif ( str_contains( $ua_lower, 'opr/' ) || str_contains( $ua_lower, 'opera' ) ) $ua_family = 'Opera';
            elseif ( str_contains( $ua_lower, 'chrome' ) || str_contains( $ua_lower, 'crios/' ) ) $ua_family = 'Chrome';
            elseif ( str_contains( $ua_lower, 'firefox' ) || str_contains( $ua_lower, 'fxios/' ) ) $ua_family = 'Firefox';
            elseif ( str_contains( $ua_lower, 'safari' ) )    $ua_family = 'Safari';
            elseif ( str_contains( $ua_lower, 'msie' ) || str_contains( $ua_lower, 'trident' ) ) $ua_family = 'IE';

            // OS family
            if ( str_contains( $ua_lower, 'windows' ) )       $os_family = 'Windows';
            elseif ( str_contains( $ua_lower, 'android' ) )   $os_family = 'Android';
            elseif ( str_contains( $ua_lower, 'iphone' ) || str_contains( $ua_lower, 'ipad' ) || str_contains( $ua_lower, 'ipod' ) ) $os_family = 'iOS';
            elseif ( str_contains( $ua_lower, 'macintosh' ) ) $os_family = 'macOS';
            elseif ( str_contains( $ua_lower, 'cros ' ) )     $os_family = 'ChromeOS';
            elseif ( str_contains( $ua_lower, 'linux' ) )     $os_family = 'Linux';
        }

        return [ $is_bot, $bot_score, $ua_family, $os_family ];
    }

    private static function check_blocked( string $ip ): array {
        global $wpdb;
        $now = current_time( 'mysql' );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        // Errors are suppressed: on a half-finished install the table may not
        // exist yet, and with WP_DEBUG_DISPLAY on the SQL error would be
        // printed into every response.
        $suppress = $wpdb->suppress_errors( true );
        $row      = $wpdb->get_row( $wpdb->prepare(
            "SELECT reason, permanent, blocked_until
               FROM {$wpdb->prefix}aswp_blocked_ips
              WHERE ip = %s
                AND (permanent = 1 OR blocked_until IS NULL OR blocked_until > %s)
              LIMIT 1",
            $ip, $now
        ) );
        $wpdb->suppress_errors( $suppress );
        if ( $row ) {
            return [ 'blocked' => true, 'reason' => (string) $row->reason ];
        }
        return [ 'blocked' => false, 'reason' => '' ];
    }

    private static function send_blocked_response( string $reason ): void {
        if ( headers_sent() ) return;
        http_response_code( 403 );
        if ( function_exists( 'nocache_headers' ) ) {
            nocache_headers(); // a page cache must never store the refusal for other visitors
        }
        header( 'Content-Type: text/html; charset=utf-8' );
        wp_register_style( 'aswp-blocked-ip', ASWP_URL . 'includes/assets/css/blocked-ip-page.css', [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-blocked-ip' );
        echo '<html><head><title>Access Denied - Atlant Security</title>';
        wp_print_styles( 'aswp-blocked-ip' );
        echo '</head>
        <body><div class="box"><h1>🛡️ Access Denied</h1>
        <p>Your IP address has been blocked by Atlant Security.</p>
        <p><small>If you believe this is an error, please contact the site administrator.</small></p>
        <p><small>Site owner locked out? Add <code>define( \'ASWP_SAFE_MODE\', true );</code> to wp-config.php to pause all blocking, then remove the block.</small></p>
        </div></body></html>';
        exit;
    }
}

<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Sliding-window rate limiter.
 * Stores counters in WordPress transients (MySQL fallback).
 * Upgrades to APCu automatically if available.
 */
class RateLimiter {

    // Endpoint category => [ requests, window_seconds ]
    private const DEFAULTS = [
        'frontend'    => [ 60,  60   ],
        'login'       => [ 10,  300  ],
        'search'      => [ 15,  60   ],
        'feed'        => [ 10,  60   ],
        // Until 1.1.43 this was 5 per hour. A search engine reads the sitemap
        // index and then each part (a part holds 1,000 to 2,000 URLs, so a
        // large site has hundreds), and got a 429 after the fifth file.
        'sitemap'     => [ 600, 3600 ],
        'rest'        => [ 60,  60   ],
        'rest_unauth' => [ 30,  60   ],
        // Counts only order-placement POSTs (see categorize_request). The old
        // 5/min bucket counted every hit whose path contained "/checkout" -
        // page loads, shipping/coupon/payment-method refreshes - so a real
        // customer could be served a 429 mid-purchase.
        'woo_checkout'=> [ 20,  60   ],
        'xmlrpc'      => [ 3,   60   ],
        // No 'cron' entry: wp-cron.php defines DOING_CRON before plugins load
        // and check_request() returns on it, so the "wp-cron.php, 1 per
        // minute" row shown on the WAF page until 1.1.43 could never fire.
        // Cron Guard has the limit that works (aswp_cron_rate_limit).
    ];

    /**
     * Built-in limits of earlier versions. The WAF page saves every row it
     * shows, so on a site where that page was ever saved the old numbers are
     * stored as if the owner had chosen them. A stored pair equal to one of
     * these is read as "the default", which is what it was.
     */
    private const OLD_DEFAULTS = [
        'sitemap' => [ 5, 3600 ],
    ];

    /** How many request times are stored beyond a category's limit. */
    private const KEEP_EXTRA = 5;

    public static function init(): void {
        if ( ! get_option( 'aswp_rate_limit_enabled', true ) ) return;
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

        // Hook very early
        add_action( 'init', [ __CLASS__, 'check_request' ], 2 );
    }

    public static function check_request(): void {
        if ( defined( 'WP_CLI' ) && WP_CLI )       return;
        if ( defined( 'DOING_CRON' ) && DOING_CRON ) return;

        // Never rate-limit wp-admin paths (wp-login.php is handled by 'login' category)
        $raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $path    = strtok( $raw_uri, '?' );
        if ( str_starts_with( $path, '/wp-admin' ) ) return;

        $ip = \FortressWP\RequestLogger::get_real_ip();

        // Whitelisted IPs bypass rate limiting
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) return;
        $category = self::categorize_request();

        if ( ! $category ) return;

        $limits = self::get_limits( $category );
        if ( ! $limits ) return;

        [ $max_req, $window ] = $limits;

        if ( self::is_exceeded( $ip, $category, $max_req, $window ) ) {
            self::throttle_response( $category, $window );
        }
    }

    // ── Categorize the current request ────────────────────────────────────────
    // phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- rate limiter reads raw request data; nonce is not applicable
    private static function categorize_request(): ?string {
        $uri    = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '/';
        $path   = strtok( $uri, '?' );
        $method = strtoupper( $_SERVER['REQUEST_METHOD'] ?? 'GET' );

        if ( str_ends_with( $path, '/wp-login.php' ) ) {
            // Customer-reported bug: legitimate users were getting 429 on
            // the login page. Root cause - the previous version returned
            // 'login' for ANY hit to wp-login.php, sharing a 10-per-5-min
            // budget across:
            //   - GET (just opening the page)
            //   - the lostpassword / resetpass / register / logout flows
            //   - the actual credential POST
            //   - any second GET after a failed login re-renders the form
            // A single user with a typo, then a quick "Lost password"
            // click, could exhaust the budget in under a minute - and
            // shared-IP environments (corporate NAT, schools, hosting
            // shared by multiple admins) blew through it almost instantly.
            //
            // Brute-force defense is NOT this rate limit. LoginProtection
            // counts wp_login_failed events specifically and locks the IP
            // out at 5 failed credential attempts with progressive
            // backoff. That layer is the right place to defend against
            // password guessing and remains untouched.
            //
            // This bucket now only counts actual POST submissions, and
            // skips them for users who are already authenticated. GETs
            // fall through to the much more generous 'frontend' bucket.
            if ( $method !== 'POST' )    return null;
            if ( is_user_logged_in() )   return null;
            return 'login';
        }
        if ( str_ends_with( $path, '/xmlrpc.php' ) )               return 'xmlrpc';
        // admin-ajax.php lives under /wp-admin and is skipped by check_request()
        // before we get here - deliberately: Heartbeat and page-builder bursts
        // must never be throttled.
        if ( str_contains( $path, '/wp-json/' ) )                  return is_user_logged_in() ? 'rest' : 'rest_unauth';
        if ( isset( $_GET['s'] ) )                                  return 'search';
        // Feeds and sitemaps are matched by what they are, not by a word in
        // the address. Until 1.1.43 any path containing "/feed" was a feed
        // ("/feedback/", "/feeding-your-dog/") and any path containing
        // "sitemap" was a sitemap (an HTML page at "/sitemap/").
        if ( self::is_feed_path( $path ) || isset( $_GET['feed'] ) )       return 'feed';
        if ( self::is_sitemap_path( $path ) || isset( $_GET['sitemap'] ) ) return 'sitemap';
        // WooCommerce checkout: throttle only the actual order-placement
        // POST (card-testing defence). Page loads and the update_order_review /
        // apply_coupon refreshes are ordinary customer activity.
        $wc_ajax = isset( $_GET['wc-ajax'] ) ? (string) $_GET['wc-ajax'] : '';
        if ( $method === 'POST'
             && ( str_contains( $path, '/checkout' ) || $wc_ajax === 'checkout' )
             && ( $wc_ajax === '' || $wc_ajax === 'checkout' ) ) {
            return 'woo_checkout';
        }

        // Generic frontend (only GET, only non-admin)
        if ( $method === 'GET' && ! str_starts_with( $path, '/wp-admin' ) ) return 'frontend';

        return null;
    }
    // phpcs:enable

    /**
     * WordPress feed addresses: ".../feed/" and ".../feed/rss2/" (also rss,
     * rdf, atom), under any page, category or post.
     */
    private static function is_feed_path( string $path ): bool {
        return (bool) preg_match( '#/feed(?:/(?:feed|rdf|rss|rss2|atom))?/?$#i', $path );
    }

    /**
     * XML sitemaps and their stylesheets: WordPress core ("/wp-sitemap.xml",
     * "/wp-sitemap-posts-post-1.xml") and the SEO plugins ("/sitemap.xml",
     * "/sitemap_index.xml", "/post-sitemap.xml", "/product-sitemap12.xml").
     */
    private static function is_sitemap_path( string $path ): bool {
        return (bool) preg_match( '#/[\w\-]*sitemap[\w\-]*\.(?:xml|xsl)(?:\.gz)?$#i', $path );
    }

    // ── Sliding window counter ────────────────────────────────────────────────
    private static function is_exceeded( string $ip, string $cat, int $max, int $window ): bool {
        $key   = 'aswp_rl_' . hash( 'sha256', $ip . '|' . $cat );
        $now   = time();
        $floor = $now - $window;

        // Only the newest "limit + a few" request times are kept. That is all
        // it takes to know the limit is exceeded, and it keeps the stored row
        // small: until 1.1.43 the list grew with every request inside the
        // window (400 KB after 20,000 requests from a client that ignored the
        // 429) and was written back in full each time.
        $keep = $max + self::KEEP_EXTRA;

        // APCu path (fastest - no DB)
        if ( function_exists( 'apcu_fetch' ) ) {
            $hits = apcu_fetch( $key );
            $hits = is_array( $hits ) ? array_filter( $hits, fn( $t ) => $t > $floor ) : [];
            $hits[] = $now;
            $hits   = array_slice( $hits, -$keep );
            apcu_store( $key, $hits, $window + 10 );
            return count( $hits ) > $max;
        }

        // WordPress object cache / transients
        $hits  = get_transient( $key );
        $hits  = is_array( $hits ) ? array_values( array_filter( $hits, fn( $t ) => $t > $floor ) ) : [];
        $hits[] = $now;
        $hits   = array_slice( $hits, -$keep );
        set_transient( $key, $hits, $window + 10 );
        return count( $hits ) > $max;
    }

    private static function throttle_response( string $category, int $window ): void {
        global $wpdb;

        $ip = \FortressWP\RequestLogger::get_real_ip();

        // Log event
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'rate_limited',
                'severity'    => 'medium',
                'ip'          => $ip,
                'user_id'     => get_current_user_id(),
                'url'         => home_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/' ), // phpcs:ignore WordPress.Security.NonceVerification.Missing -- rate limiter runs on every request
                'method'      => substr( strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ) ), 0, 10 ), // phpcs:ignore WordPress.Security.NonceVerification.Missing
                'rule_id'     => 'ratelimit_' . $category,
                'description' => "Rate limit exceeded: $category endpoint",
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%d','%s','%s','%s','%s','%s' ]
        );

        if ( headers_sent() ) return;

        http_response_code( 429 );
        header( 'Retry-After: ' . $window );
        header( 'Content-Type: application/json; charset=utf-8' );
        echo wp_json_encode( [
            'error'       => 'Too Many Requests',
            'message'     => 'You have exceeded the request rate limit. Please slow down.',
            'retry_after' => $window,
        ] );
        exit;
    }

    private static function get_limits( string $cat ): ?array {
        // Admin can override each category limit
        $custom_max    = (int) get_option( "aswp_rate_{$cat}_max",    0 );
        $custom_window = (int) get_option( "aswp_rate_{$cat}_window", 0 );

        if ( $custom_max > 0 && $custom_window > 0
             && [ $custom_max, $custom_window ] !== ( self::OLD_DEFAULTS[ $cat ] ?? null ) ) {
            return [ $custom_max, $custom_window ];
        }
        return self::DEFAULTS[ $cat ] ?? null;
    }

    public static function get_defaults(): array { return self::DEFAULTS; }

    /**
     * [ max requests, window in seconds ] in force for a category: the saved
     * numbers, or the built-in ones. For the WAF page, so that it shows what
     * the limiter uses instead of reading the options itself.
     */
    public static function effective_limits( string $cat ): ?array {
        return self::get_limits( $cat );
    }
}

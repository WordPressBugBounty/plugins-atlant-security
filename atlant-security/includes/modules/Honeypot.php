<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Honeypot Protection
 * Invisible traps for bots:
 * 1. Hidden page link - any visit = instant ban
 * 2. Fake wp-login decoy - any access = instant ban
 * 3. Comment/form honeypot fields - catches spam bots
 * 4. Timing-based submission guard
 */
class Honeypot {

    /**
     * Known search engine / social / monitoring bots that legitimately crawl
     * page source and may follow hidden links. These must NEVER be banned by
     * the honeypot - they are good bots.
     *
     * We match on UA substrings (case-insensitive). The list is intentionally
     * conservative: only bots whose identity can be verified via reverse DNS
     * or whose presence is expected on every website.
     */
    private static array $safe_bot_patterns = [
        'googlebot',            // Google search
        'google-inspectiontool',// Google Search Console
        'googleother',          // Google misc
        'apis-google',          // Google APIs
        'mediapartners-google', // Google AdSense
        'adsbot-google',        // Google Ads
        'feedfetcher-google',   // Google Feed
        'bingbot',              // Bing search
        'msnbot',               // Bing (legacy)
        'bingpreview',          // Bing previews
        'slurp',                // Yahoo search
        'duckduckbot',          // DuckDuckGo search
        'baiduspider',          // Baidu search
        'yandexbot',            // Yandex search
        'yandexmobilebot',      // Yandex mobile
        'applebot',             // Apple search (not Extended - that's AI training)
        'facebookexternalhit',  // Facebook/Meta link previews
        'twitterbot',           // Twitter/X previews
        'linkedinbot',          // LinkedIn previews
        'pinterestbot',         // Pinterest
        'redditbot',            // Reddit previews
        'whatsapp',             // WhatsApp previews
        'telegrambot',          // Telegram previews
        'slackbot',             // Slack previews
        'discordbot',           // Discord previews
        'uptimerobot',          // Monitoring
        'jetmon',               // WordPress/Jetpack monitor
        'site24x7',             // Monitoring
        'pingdom',              // Monitoring
        'statuscake',           // Monitoring
    ];

    public static function init(): void {
        if ( ! get_option( 'aswp_honeypot_enabled', true ) ) return;
        // Safe Mode: no traps, no bans.
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

        // ── Hidden link in footer (only bots follow undiscoverable links) ──────
        if ( get_option( 'aswp_honeypot_link_enabled', true ) ) {
            add_action( 'wp_enqueue_scripts', [ __CLASS__, 'inject_honeypot_css' ] );
            add_action( 'wp_footer', [ __CLASS__, 'inject_hidden_link' ], 99 );
        }

        // ── Trap page handler ─────────────────────────────────────────────────
        add_action( 'init', [ __CLASS__, 'check_trap_url' ], 1 );

        // NOTE: Intentionally NOT adding honeypot slugs to robots.txt.
        // Doing so would reveal trap URLs to attackers who read robots.txt.

        // ── Fake login decoy ──────────────────────────────────────────────────
        if ( get_option( 'aswp_honeypot_fake_login', true ) ) {
            add_action( 'init', [ __CLASS__, 'check_fake_login' ], 1 );
        }

        // ── Comment form honeypot ─────────────────────────────────────────────
        if ( get_option( 'aswp_honeypot_comments', true ) ) {
            add_filter( 'comment_form_fields',  [ __CLASS__, 'inject_comment_honeypot' ] );
            add_filter( 'preprocess_comment',   [ __CLASS__, 'check_comment_honeypot'  ] );
        }

        // ── Contact Form 7 / WPForms honeypot ────────────────────────────────
        if ( get_option( 'aswp_honeypot_forms', true ) ) {
            add_filter( 'wpcf7_validate', [ __CLASS__, 'check_cf7_honeypot' ], 20, 2 );
        }

        // ── Scanner-specific traps ─────────────────────────────────────────
        // Fake plugin readme.txt: scanners probe /wp-content/plugins/{slug}/readme.txt
        // to fingerprint installed plugins. We inject a fake "honeypot plugin" slug
        // that only automated tools discover (via 403-based enumeration).
        if ( get_option( 'aswp_honeypot_scanner_trap', true ) ) {
            add_action( 'init', [ __CLASS__, 'check_scanner_trap' ], 1 );
        }
    }

    /**
     * Check if the given User-Agent belongs to a known safe bot that should
     * NEVER be banned by the honeypot.
     *
     * Checks two sources:
     * 1. Built-in list of search engines, social previews, and monitoring bots
     * 2. AI crawlers that the user has explicitly ALLOWED in their AI Crawler settings
     */
    private static function is_safe_bot( string $ua ): bool {
        // Check IP ranges first - crawlers don't always identify themselves in the UA.
        // Microsoft/Google services often use generic library UAs (Java/, okhttp, etc.)
        // or even empty UAs while crawling from their known IP ranges.
        if ( class_exists( 'FortressWP\\Whitelist' ) ) {
            $ip = \FortressWP\RequestLogger::get_real_ip();
            if ( \FortressWP\Whitelist::is_google_ip( $ip ) || \FortressWP\Whitelist::is_microsoft_ip( $ip ) ) {
                return true;
            }
        }

        if ( $ua === '' ) return false;

        $ua_lower = strtolower( $ua );

        // 1. Check against known search engine / social / monitoring bots.
        //
        // Policy: legitimate search-engine bots and AI-vendor crawlers (Google,
        // Anthropic, OpenAI, Bing, etc.) MUST be allowed through the honeypot
        // unless the site operator has explicitly opted in to block them.
        // A botnet that spoofs `User-Agent: Googlebot` to evade us is a real
        // threat - but the cost of FALSELY blocking a real Googlebot crawl
        // (lost SEO rankings, days of de-indexing, lost revenue) is much
        // higher than the cost of letting a spoofer past one trap-URL check
        // and into the rest of our defenses (WAF, rate-limiter, etc.).
        //
        // So we reverse-verify high-value spoofable UAs via rDNS, but we
        // FAIL OPEN on DNS errors. Real Googlebot during a transient DNS
        // outage MUST still be granted safe-bot status.
        foreach ( self::$safe_bot_patterns as $pattern ) {
            if ( str_contains( $ua_lower, $pattern ) ) {
                $needs_rdns_check = in_array( $pattern, [ 'googlebot', 'bingbot', 'yandexbot', 'baiduspider', 'duckduckbot', 'applebot' ], true );
                if ( $needs_rdns_check ) {
                    $ip = class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '';
                    if ( '' === $ip ) {
                        return true; // No IP context, can't verify - fail open.
                    }
                    $verdict = self::reverse_dns_matches_bot( $ip, $pattern );
                    // verdict: 'verified' (rDNS confirmed), 'mismatch' (rDNS
                    // succeeded but suffix or round-trip failed → spoofer),
                    // 'unknown' (DNS error, missing PTR - can't tell).
                    if ( 'mismatch' === $verdict ) {
                        return false;
                    }
                    // 'verified' OR 'unknown' → safe-bot. We refuse to ban a
                    // real Googlebot just because our resolver is having a
                    // bad day.
                }
                return true;
            }
        }

        // 2. Check against AI crawlers that the user has ALLOWED
        if ( class_exists( 'FortressWP\\modules\\AICrawlers' ) ) {
            $definitions = AICrawlers::get_crawler_definitions();
            $rules       = AICrawlers::get_crawler_rules();
            $block_all   = (bool) get_option( 'aswp_block_ai_crawlers', false );

            foreach ( $definitions as $crawler ) {
                if ( ! preg_match( $crawler['ua_pattern'], $ua ) ) {
                    continue;
                }

                // This UA matches a known AI crawler - check if it's allowed
                if ( isset( $rules[ $crawler['id'] ] ) ) {
                    // User has an explicit rule for this crawler
                    return $rules[ $crawler['id'] ] === 'allow';
                }

                // No explicit rule - fall back to global + default
                if ( $block_all ) {
                    return false; // block-all is on, this crawler has no exception
                }

                // Use the crawler's default action
                return ( $crawler['default_action'] ?? 'block' ) === 'allow';
            }
        }

        return false;
    }

    /**
     * True when the browser says this request was started by another site's
     * page, or is not a page load at all (an image, frame, script, fetch or
     * prefetch).
     *
     * Every trap here is a plain GET address. Without this check anyone could
     * put <img src="https://victim-site/trap-address"> on a forum, in an ad or
     * in an email, and each person who merely viewed it was banned from the
     * victim site for 24 hours (permanently on the third view). Browsers
     * state how a request came about in the Sec-Fetch-* headers, which page
     * scripts cannot forge; older browsers still send a Referer.
     *
     * Scanners and scripts send none of these headers and are banned as
     * before. A bot could add them to dodge the trap, but a bot that knows
     * the trap exists simply does not request it.
     */
    private static function request_was_induced(): bool {
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- compared against fixed strings only
        $site = isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ? strtolower( trim( (string) wp_unslash( $_SERVER['HTTP_SEC_FETCH_SITE'] ) ) ) : '';
        $mode = isset( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ? strtolower( trim( (string) wp_unslash( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ) ) : '';
        $dest = isset( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ? strtolower( trim( (string) wp_unslash( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ) ) : '';

        if ( 'cross-site' === $site ) {
            return true;
        }
        if ( '' !== $dest && 'document' !== $dest ) {
            return true;
        }
        if ( '' !== $mode && 'navigate' !== $mode ) {
            return true;
        }
        foreach ( [ 'HTTP_SEC_PURPOSE', 'HTTP_PURPOSE', 'HTTP_X_PURPOSE', 'HTTP_X_MOZ' ] as $header ) {
            if ( isset( $_SERVER[ $header ] ) && str_contains( strtolower( (string) wp_unslash( $_SERVER[ $header ] ) ), 'pre' ) ) {
                return true; // prefetch / prerender / preview
            }
        }

        // Browsers without Sec-Fetch-*: a Referer naming a different host.
        if ( '' === $site && ! empty( $_SERVER['HTTP_REFERER'] ) ) {
            $from = strtolower( (string) wp_parse_url( (string) wp_unslash( $_SERVER['HTTP_REFERER'] ), PHP_URL_HOST ) );
            $own  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
            if ( '' !== $from && '' !== $own && $from !== $own ) {
                return true;
            }
        }
        // phpcs:enable
        return false;
    }

    // ── Generate/get the trap slug ─────────────────────────────────────────────
    private static function trap_slug(): string {
        $slug = get_option( 'aswp_honeypot_slug', '' );
        if ( ! $slug ) {
            $slug = 'wp-' . wp_generate_password( 10, false );
            update_option( 'aswp_honeypot_slug', $slug );
        }
        return $slug;
    }

    // ── Inject invisible link into footer ──────────────────────────────────────
    public static function inject_hidden_link(): void {
        $slug = self::trap_slug();
        $url  = home_url( '/' . $slug );
        // Must use external stylesheet class - never inline style (smart bots detect inline)
        echo "\n";
        echo '<a href="' . esc_url( $url ) . '" class="aswp-hp-link" aria-hidden="true" tabindex="-1" rel="nofollow noopener"></a>' . "\n";
    }

    // ── Enqueue the CSS that hides the link ────────────────────────────────────
    public static function inject_honeypot_css(): void {
        wp_enqueue_style( 'aswp-honeypot-hidden', ASWP_URL . 'includes/assets/css/honeypot-hidden.css', [], ASWP_VERSION );
    }

    // ── Check if the trap URL was accessed ────────────────────────────────────
    public static function check_trap_url(): void {
        $slug = get_option( 'aswp_honeypot_slug', '' );
        if ( ! $slug ) return;

        $raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $path    = trim( strtok( $raw_uri, '?' ), '/' );

        if ( $path !== $slug ) return;

        $ip = \FortressWP\RequestLogger::get_real_ip();
        $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

        // Whitelisted IPs are never banned from the honeypot
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) {
            // Show a message to admins so they know the trap works
            http_response_code( 200 );
            echo '<!-- Atlant Security Honeypot trap active. Your IP is whitelisted so you are seeing this message. -->';
            exit;
        }

        // Safe bots (Googlebot, Bingbot, allowed AI crawlers, etc.) are
        // never banned by the honeypot. They follow links in page source
        // because that's their job - punishing them would hurt your SEO
        // and break allowed integrations.
        if ( self::is_safe_bot( $ua ) || self::request_was_induced() ) {
            // Serve a silent 404 - no block, no event logged
            status_header( 404 );
            nocache_headers();
            echo '<!DOCTYPE html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';
            exit;
        }

        // Log the event
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'honeypot_triggered',
                'severity'    => 'high',
                'ip'          => $ip,
                'url'         => home_url( '/' . $slug ),
                'rule_id'     => 'honeypot_link',
                'description' => "Honeypot trap accessed - IP flagged as automated bot.",
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%s','%s','%s','%s' ]
        );

        // Auto-ban the IP (24h first, permanent for repeat offenders)
        self::ban( $ip, 'Honeypot: accessed hidden trap URL', 'honeypot' );

        // Serve a realistic 404 - never acknowledge the trap
        status_header( 404 );
        nocache_headers();
        $template = get_404_template();
        if ( $template ) {
            include $template;
        } else {
            echo '<!DOCTYPE html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';
        }
        exit;
    }

    // ── Fake wp-login decoy ────────────────────────────────────────────────────
    public static function check_fake_login(): void {
        // An empty decoy address equals the home page's path. Until 1.1.42 the
        // field could be saved empty (or as "0"), and every visitor to the
        // home page was then banned for 24 hours. The stored value is cleaned
        // here as well as on save, so a site that already has an empty one is
        // safe as soon as the plugin updates.
        $decoy = \FortressWP\SettingsSpec::slug( get_option( 'aswp_honeypot_fake_login_slug', 'wp-login-secure' ) );
        if ( '' === $decoy ) return;

        $raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $path    = strtolower( trim( (string) strtok( $raw_uri, '?' ), '/' ) );

        if ( $path !== $decoy ) return;

        $ip = \FortressWP\RequestLogger::get_real_ip();
        $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) return;

        // Safe bots (search engines, allowed AI crawlers) get a 404 - not a ban.
        // So does a browser that was sent here by another site's page.
        if ( self::is_safe_bot( $ua ) || self::request_was_induced() ) {
            status_header( 404 );
            nocache_headers();
            echo '<!DOCTYPE html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';
            exit;
        }

        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'honeypot_triggered',
                'severity'    => 'critical',
                'ip'          => $ip,
                'url'         => home_url( '/' . $decoy ),
                'rule_id'     => 'honeypot_fake_login',
                'description' => "Fake login decoy accessed - automatic IP ban applied.",
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%s','%s','%s','%s' ]
        );

        // Ban - only bots try unknown login URLs (24h first, permanent on repeat)
        self::ban( $ip, 'Honeypot: accessed fake login decoy page', 'honeypot_login' );

        // Show a convincing fake login page to waste bot time, then 403
        http_response_code( 403 );
        wp_register_style( 'aswp-honeypot-login', ASWP_URL . 'includes/assets/css/honeypot-fake-login.css', [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-honeypot-login' );
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Log In</title>';
        wp_print_styles( 'aswp-honeypot-login' );
        echo '</head><body><div class="lc">
<h1>Log In</h1>
<div class="err">ERROR: Invalid username or incorrect password.</div>
<form method="post">
<label>Username</label><input type="text" name="log" />
<label>Password</label><input type="password" name="pwd" />
<input class="btn" type="submit" value="Log In" />
</form></div></body></html>';
        exit;
    }

    // ── Comment honeypot injection ─────────────────────────────────────────────
    public static function inject_comment_honeypot( $fields ) {
        if ( ! is_array( $fields ) ) return $fields;
        // The trap field has a plausible name. CSS hides it from humans, bots fill it.
        $honeypot_field = '<p class="comment-form-website" style="display:none!important;visibility:hidden!important;">
            <label for="aswp_website_url">Website</label>
            <input id="aswp_website_url" name="aswp_hp_website" type="text" value="" autocomplete="off" tabindex="-1" aria-hidden="true" />
        </p>';

        // Timing token: embed the current time to detect sub-3-second submissions
        $token = base64_encode( time() . '|' . wp_create_nonce( 'aswp_comment_time' ) );
        $honeypot_field .= '<input type="hidden" name="aswp_hp_time" value="' . esc_attr( $token ) . '" />';

        $fields['email'] = ( $fields['email'] ?? '' ) . $honeypot_field;
        return $fields;
    }

    public static function check_comment_honeypot( $comment_data ) {
        if ( ! is_array( $comment_data ) ) return $comment_data;
        // 1. Filled honeypot field = bot
        if ( ! empty( $_POST['aswp_hp_website'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- comment nonce is verified by WordPress core and within the timing check below
            self::block_commenter( 'Honeypot field was filled' );
            wp_die( 'Spam detected.', 'Spam', [ 'response' => 403 ] );
        }

        // 2. Submission in under 3 seconds = bot
        if ( ! empty( $_POST['aswp_hp_time'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- comment nonce is verified by wp_verify_nonce() below
            $raw = base64_decode( sanitize_text_field( wp_unslash( $_POST['aswp_hp_time'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
            if ( $raw && str_contains( $raw, '|' ) ) {
                [ $ts, $nonce ] = explode( '|', $raw, 2 );
                $submitted_at = (int) $ts;

                // Verify the nonce to prevent forged timing tokens
                // A token that does not verify is refused but NOT banned. It
                // fails for ordinary visitors too: the token lasts 12 to 24
                // hours and is tied to the login state, so a page served from
                // a cache for longer, a tab left open overnight, or logging in
                // after the form loaded all produce one. Until 1.1.42 each of
                // those earned a 24-hour ban.
                if ( ! wp_verify_nonce( $nonce, 'aswp_comment_time' ) ) {
                    wp_die(
                        'This comment form has expired. Please go back, reload the page and send your comment again.',
                        'Comment form expired',
                        [ 'response' => 403, 'back_link' => true ]
                    );
                }

                if ( ( time() - $submitted_at ) < 3 ) {
                    self::block_commenter( 'Comment submitted in under 3 seconds (bot timing)' );
                    wp_die( 'Please take more time to write your comment.', 'Too Fast', [ 'response' => 429 ] );
                }
            }
        }

        return $comment_data;
    }

    /**
     * Escalating honeypot ban. A first trip earns 24 hours; an IP with two or
     * more earlier honeypot events on record (30-day event retention) is
     * banned permanently. A permanent ban on the very first hit punished the
     * site owner's own SEO/QA crawlers (Screaming Frog, link checkers) that
     * mechanically follow every href in the HTML, with no way back short of
     * the block list.
     */
    private static function ban( string $ip, string $reason, string $rule_id ): void {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $prior = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE ip = %s AND rule_id LIKE %s",
            $ip,
            $wpdb->esc_like( 'honeypot' ) . '%'
        ) );
        // The current trip has already been logged by the caller, so >= 3 means two earlier ones.
        $permanent = $prior >= 3;
        if ( IPManager::block_ip( $ip, $reason, $permanent ? 0 : DAY_IN_SECONDS, $rule_id, 0 ) ) {
            do_action( 'aswp_security_event', 'honeypot_triggered', sprintf(
                'IP %s was banned %s: %s.',
                $ip,
                $permanent ? 'permanently (third trap in a row)' : 'for 24 hours',
                $reason
            ), 'low' );
        }
    }

    private static function block_commenter( string $reason ): void {
        $ip = \FortressWP\RequestLogger::get_real_ip();
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) return;
        IPManager::block_ip( $ip, 'Honeypot comment: ' . $reason, 86400, 'honeypot_comment', 0 );
    }

    // ── CF7 honeypot check ─────────────────────────────────────────────────────
    public static function check_cf7_honeypot( $result, $tag ): mixed {
        if ( ! empty( $_POST['aswp_hp_website'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- CF7 handles its own nonce verification
            $result->invalidate( $tag, 'Spam detected.' );
        }
        return $result;
    }

    // ── Scanner trap (fake plugin honeypot) ────────────────────────────────
    /**
     * Catches scanners that enumerate plugins via directory probing.
     *
     * Both WPScan and WPProbe check for the existence of plugins by requesting
     * /wp-content/plugins/{slug}/ and checking for 403 (exists) vs 404 (missing).
     * If the slug returns 403, they follow up with readme.txt for version info.
     *
     * We create a fake plugin slug that:
     * 1. Is NOT listed on WordPress.org (so it won't appear in public wordlists)
     * 2. Returns 403 on directory access (looks like a real plugin)
     * 3. Returns a fake readme.txt with a canary version string
     * 4. Any access = instant ban (only automated scanners would find it)
     *
     * The slug looks realistic: "developer-toolkit-pro" - a name that could
     * plausibly be a private/premium plugin not in the public repo.
     */
    public static function check_scanner_trap(): void {
        $raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $path    = rtrim( strtok( $raw_uri, '?' ), ' ' );

        // The fake plugin slug - looks like a plausible premium plugin.
        $fake_slug = \FortressWP\SettingsSpec::slug( get_option( 'aswp_honeypot_fake_plugin', 'developer-toolkit-pro' ) );
        if ( '' === $fake_slug ) {
            return; // an empty name would turn the whole plugins folder into a trap
        }
        $base      = '/wp-content/plugins/' . $fake_slug;

        // Match: /wp-content/plugins/{fake_slug}/ (directory probe)
        //   and: /wp-content/plugins/{fake_slug}/readme.txt (version extraction)
        //   and: /wp-content/plugins/{fake_slug}/readme.txt variants
        // The folder itself or something inside it - not a different plugin
        // whose name merely starts the same way.
        if ( $path !== $base && ! str_starts_with( $path, $base . '/' ) ) {
            return;
        }

        $ip = \FortressWP\RequestLogger::get_real_ip();
        $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

        // Whitelisted IPs always pass
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) {
            return;
        }

        // Safe bots get a normal 404, and so does a browser that was sent
        // here by another site's page.
        if ( self::is_safe_bot( $ua ) || self::request_was_induced() ) {
            status_header( 404 );
            nocache_headers();
            echo '<!DOCTYPE html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';
            exit;
        }

        // Log event
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'honeypot_triggered',
                'severity'    => 'critical',
                'ip'          => $ip,
                'url'         => home_url( $path ),
                'rule_id'     => 'honeypot_scanner_trap',
                'description' => 'Scanner trap: probed fake plugin "' . $fake_slug . '" - only automated scanners discover this.',
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%s','%s','%s','%s' ]
        );

        // Ban - no legitimate user would ever hit this path (24h first, permanent on repeat).
        self::ban( $ip, 'Honeypot: scanner probed fake plugin "' . $fake_slug . '"', 'honeypot_scanner' );

        // For the directory request, return 403 (makes the scanner think
        // it found a real plugin and follow up with readme.txt - which also bans).
        // For readme.txt, return a fake readme body to waste scanner time.
        $relative = substr( $path, strlen( $base ) );
        if ( preg_match( '/readme\.txt/i', $relative ) ) {
            // Serve a fake readme.txt - the scanner will parse it thinking it succeeded.
            nocache_headers();
            header( 'Content-Type: text/plain; charset=utf-8' );
            echo "=== Developer Toolkit Pro ===\n";
            echo "Contributors: developer-team\n";
            echo "Tags: development, tools, admin\n";
            echo "Requires at least: 6.0\n";
            echo "Tested up to: 6.9\n";
            echo "Stable tag: 4.2.1\n";
            echo "License: GPLv2 or later\n\n";
            echo "== Description ==\n\n";
            echo "Premium developer toolkit for advanced WordPress administration.\n";
            exit;
        }

        // Directory probe: return 403 (scanner thinks plugin exists)
        status_header( 403 );
        nocache_headers();
        echo '<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>';
        exit;
    }

    // ── Admin helpers ──────────────────────────────────────────────────────────
    public static function get_trap_url(): string {
        return home_url( '/' . self::trap_slug() );
    }

    public static function get_stats(): array {
        global $wpdb;
        $event_type = 'honeypot_triggered';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        return [
            'total'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s", $event_type ) ),
            'today'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s AND DATE(created_at) = %s", $event_type, wp_date( 'Y-m-d' ) ) ),
            'last_hit'=> $wpdb->get_var( $wpdb->prepare( "SELECT created_at FROM {$wpdb->prefix}aswp_events WHERE event_type = %s ORDER BY created_at DESC LIMIT 1", $event_type ) ),
            'top_ips' => $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) as hits FROM {$wpdb->prefix}aswp_events WHERE event_type = %s GROUP BY ip ORDER BY hits DESC LIMIT 5", $event_type ) ),
        ];
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
    }

    public static function regenerate_slug(): string {
        $slug = 'wp-' . wp_generate_password( 10, false );
        update_option( 'aswp_honeypot_slug', $slug );
        return $slug;
    }

    /**
     * Verify a major-search-engine bot via reverse DNS.
     *
     *   1. `gethostbyaddr($ip)` → must end with the crawler's canonical domain
     *      (.googlebot.com, .search.msn.com, etc.).
     *   2. `gethostbyname($host)` → must round-trip back to the same $ip
     *      (proves the rDNS isn't an attacker-controlled lie).
     *
     * Returns a TRI-STATE verdict so the caller can fail open on errors:
     *   - 'verified' - rDNS confirmed, this IS a real bot from that vendor
     *   - 'mismatch' - rDNS succeeded but suffix or round-trip failed → spoofer
     *   - 'unknown'  - DNS error, missing PTR, no PHP DNS funcs → can't tell
     *
     * Result is cached in a transient (24h positive, 1h unknown) because
     * rDNS round-trips cost ~50ms - too slow to do on every honeypot hit.
     */
    private static function reverse_dns_matches_bot( string $ip, string $bot ): string {
        // Per-bot canonical reverse-DNS suffixes. Sources: each crawler's
        // own documentation, last verified 2025-Q1.
        static $bot_suffixes = [
            'googlebot'   => [ '.googlebot.com', '.google.com' ],
            'bingbot'     => [ '.search.msn.com' ],
            'yandexbot'   => [ '.yandex.com', '.yandex.ru', '.yandex.net' ],
            'baiduspider' => [ '.crawl.baidu.com', '.crawl.baidu.jp' ],
            'duckduckbot' => [ '.duckduckgo.com' ],
            'applebot'    => [ '.applebot.apple.com' ],
        ];

        if ( empty( $bot_suffixes[ $bot ] ) ) {
            return 'unknown';
        }

        $cache_key = 'aswp_rdns_' . md5( $bot . '|' . $ip );
        $cached    = get_transient( $cache_key );
        if ( false !== $cached && in_array( $cached, [ 'verified', 'mismatch', 'unknown' ], true ) ) {
            return (string) $cached;
        }

        if ( ! function_exists( 'gethostbyaddr' ) || ! function_exists( 'gethostbyname' ) ) {
            // DNS funcs disabled - cache "unknown" briefly so we don't keep
            // re-checking, and let the caller fail open.
            set_transient( $cache_key, 'unknown', HOUR_IN_SECONDS );
            return 'unknown';
        }

        $hostname = @gethostbyaddr( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS may fail
        if ( ! is_string( $hostname ) || '' === $hostname || $hostname === $ip ) {
            // No PTR record → return UNKNOWN, not mismatch. Caller fails open.
            // We cache for only 1 hour so a transient DNS issue doesn't
            // lock out a real bot for the full 24h.
            set_transient( $cache_key, 'unknown', HOUR_IN_SECONDS );
            return 'unknown';
        }
        $hostname_lc = strtolower( $hostname );

        $suffix_match = false;
        foreach ( $bot_suffixes[ $bot ] as $suffix ) {
            if ( str_ends_with( $hostname_lc, strtolower( $suffix ) ) ) {
                $suffix_match = true;
                break;
            }
        }
        if ( ! $suffix_match ) {
            // PTR exists and points elsewhere - definite spoof attempt.
            set_transient( $cache_key, 'mismatch', DAY_IN_SECONDS );
            return 'mismatch';
        }

        // Round-trip check - the canonical anti-spoofing step.
        $forward = @gethostbyname( $hostname ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        if ( ! is_string( $forward ) || $forward === $hostname ) {
            // Forward lookup failed - be charitable, treat as unknown so
            // the caller fails open. Cache only 1h.
            set_transient( $cache_key, 'unknown', HOUR_IN_SECONDS );
            return 'unknown';
        }
        $verdict = ( $forward === $ip ) ? 'verified' : 'mismatch';
        set_transient( $cache_key, $verdict, DAY_IN_SECONDS );
        return $verdict;
    }
}

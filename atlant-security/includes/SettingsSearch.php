<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * The search box at the top of the plugin's sidebar: type part of a setting's
 * name or description and jump straight to it, on whichever of the 24 pages it
 * lives.
 *
 * The index is built from the admin page templates themselves (panel titles,
 * toggle labels, field labels and their descriptions), so a setting added to a
 * page is searchable without anyone maintaining a list. It is cached per
 * plugin version and served to the browser once per session.
 */
class SettingsSearch {

    /** View file => [ page slug, page name, extra search words ]. */
    private const PAGES = [
        'dashboard.php'        => [ 'aswp-security',                 'Dashboard',        'overview status live visitors traffic chart' ],
        'ai-crawlers.php'      => [ 'aswp-security-ai-crawlers',     'AI Crawlers',      'gptbot chatgpt claudebot anthropic openai perplexity bytespider ccbot ai bots llm robots.txt scraping' ],
        'audit-log.php'        => [ 'aswp-security-audit',           'Audit Log',        'activity log history who changed export' ],
        'cron-guard.php'       => [ 'aswp-security-cron',            'Cron Guard',       'wp-cron cron scheduled tasks jobs system cron' ],
        'geoip-settings.php'   => [ 'aswp-security-geoip',           'GeoIP Database',   'maxmind license key country geolocation geo ip' ],
        'hardening.php'        => [ 'aswp-security-hardening',       'Hardening',        'xml-rpc xmlrpc file editor ssl https author username enumeration php uploads directory listing auto update debug' ],
        'honeypot.php'         => [ 'aswp-security-honeypot',        'Honeypot',         'trap bots fake login decoy comment spam contact form 7' ],
        'ip-management.php'    => [ 'aswp-security-ip-mgmt',         'IP Block List',    'block ip ban blocklist blacklist blocked unblock' ],
        'whitelist.php'        => [ 'aswp-security-whitelist',       'IP Whitelist',     'allowlist trusted ip my ip whitelist lockout' ],
        'login-security.php'   => [ 'aswp-security-login',           'Login Security',   'brute force lockout unlock captcha recaptcha turnstile custom login url hide wp-login failed logins' ],
        'notifications.php'    => [ 'aswp-security-notifications',   'Notifications',    'email alerts slack webhook digest test severity' ],
        'outbound-monitor.php' => [ 'aswp-security-outbound',        'Outbound Monitor', 'ssrf outbound requests http allowlist domains enforce' ],
        'password-policy.php'  => [ 'aswp-security-password-policy', 'Password Policy',  'password strength length complexity passphrase common passwords' ],
        'post-breach.php'      => [ 'aswp-security-post-breach',     'Post-Breach',      'hacked compromised incident lockdown rotate keys salts terminate sessions force password reset reinstall report quarantine quarantined restore' ],
        'rest-api.php'         => [ 'aswp-security-rest-api',        'REST API',         'wp-json rest api endpoints policies routes' ],
        'security-headers.php' => [ 'aswp-security-headers',         'Security Headers', 'csp content security policy hsts x-frame-options clickjacking permissions policy referrer coop corp' ],
        'session-security.php' => [ 'aswp-security-sessions',        'Session Security', 'cookies sessions logged in logout idle timeout samesite httponly binding' ],
        'two-factor.php'       => [ 'aswp-security-2fa',             'Two-Factor Auth',  '2fa mfa totp authenticator otp two factor google authenticator recovery codes' ],
        'visitor-log.php'      => [ 'aswp-security-visitor-log',     'Visitor Log',      'traffic requests log export csv country filter' ],
        'vuln-audit.php'       => [ 'aswp-security-vuln-audit',      'Vuln Audit',       'vulnerability audit score grade checks core file integrity checksums php in uploads folders' ],
        'waf.php'              => [ 'aswp-security-waf',             'WAF',              'firewall waf block mode tarpit log only rules sql injection xss rate limit rate limiting 429 throttle too many requests feed sitemap search auto block' ],
        'settings.php'         => [ 'aswp-security-settings',        'Settings',         'retention proxy cloudflare x-forwarded-for trusted proxies uninstall delete data' ],
        'about.php'            => [ 'aswp-security-about',           'About',            'version features' ],
        'setup-wizard.php'     => [ 'aswp-security-setup',           'Setup Wizard',     'setup wizard recommended settings onboarding' ],
    ];

    /** Pages whose content duplicates other pages; listed as a page only. */
    private const PAGE_ONLY = [ 'setup-wizard.php', 'about.php' ];

    public static function init(): void {
        add_action( 'wp_ajax_aswp_settings_index', [ __CLASS__, 'ajax_index' ] );
    }

    public static function ajax_index(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        wp_send_json_success( [ 'items' => self::index(), 'version' => self::cache_key() ] );
    }

    /** Changes with every release, and with any edit to a view during development. */
    public static function cache_key(): string {
        $stamp = 0;
        foreach ( array_keys( self::PAGES ) as $file ) {
            $path   = ASWP_DIR . 'admin/views/' . $file;
            $stamp += is_readable( $path ) ? (int) filemtime( $path ) : 0;
        }
        return ASWP_VERSION . '-' . $stamp;
    }

    /**
     * @return array<int, array{page: string, slug: string, panel: string, label: string, desc: string, kind: string, words: string}>
     */
    public static function index(): array {
        $key    = 'aswp_settings_index_' . md5( self::cache_key() );
        $cached = get_transient( $key );
        if ( is_array( $cached ) ) {
            return $cached;
        }

        $items = [];
        foreach ( self::PAGES as $file => [ $slug, $page, $words ] ) {
            $items[] = [ 'page' => $page, 'slug' => $slug, 'panel' => '', 'label' => $page, 'desc' => '', 'kind' => 'page', 'words' => $words ];
            if ( in_array( $file, self::PAGE_ONLY, true ) ) {
                continue;
            }
            $path = ASWP_DIR . 'admin/views/' . $file;
            if ( ! is_readable( $path ) ) {
                continue;
            }
            $source = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading our own template
            foreach ( self::extract( $source, $file ) as $entry ) {
                $items[] = $entry + [ 'page' => $page, 'slug' => $slug, 'words' => '' ];
            }
        }

        // Options described once in the catalogue (labels shown on Settings,
        // Hardening and the Vulnerability Audit) point at the Hardening page.
        if ( class_exists( '\FortressWP\HardeningCatalog' ) ) {
            foreach ( HardeningCatalog::options() as $meta ) {
                $items[] = [ 'page' => 'Hardening', 'slug' => 'aswp-security-hardening', 'panel' => 'Hardening checklist', 'label' => $meta['label'], 'desc' => $meta['desc'], 'kind' => 'setting', 'words' => '' ];
            }
        }

        $items = self::dedupe( $items );
        set_transient( $key, $items, WEEK_IN_SECONDS );
        return $items;
    }

    /**
     * Pull panel titles and labelled fields out of a template, in page order,
     * remembering which panel each field sits in.
     *
     * @return array<int, array{panel: string, label: string, desc: string, kind: string}>
     */
    private static function extract( string $source, string $file ): array {
        $out   = [];
        $panel = '';

        // Modals sit at the end of a view and hold forms that are not
        // settings (the block-IP dialog's "Reason", "Duration").
        $cut = strpos( $source, 'class="aswp-modal-overlay"' );
        if ( false !== $cut ) {
            $source = substr( $source, 0, $cut );
        }

        // Tokens, in page order. A field label's description is looked up
        // separately below, between the label and the next token, so it can
        // never swallow the panel title or field that follows it.
        $pattern = '~(?<panel><h2 class="aswp-panel__title"[^>]*>(?<ptext>.*?)</h2>)'
            . '|(?<toggle><strong>(?<ttext>(?:(?!</strong>).){2,140})</strong>\s*<p class="aswp-desc"[^>]*>(?<tdesc>.*?)</p>)'
            . '|(?<label><label class="aswp-label"[^>]*>(?<ltext>.*?)</label>)'
            . "|(?<helper>aswp_(?:toggle|number)\(\s*'(?<hopt>[a-z0-9_]+)'\s*,\s*'(?<hlabel>(?:[^'\\\\]|\\\\.)*)'\s*,\s*'(?<hdesc>(?:[^'\\\\]|\\\\.)*)')"
            . '~s';

        if ( ! preg_match_all( $pattern, $source, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL ) ) {
            return $out;
        }

        $count = count( $matches );
        foreach ( $matches as $i => $m ) {
            if ( null !== $m['panel'][0] ) {
                $panel = self::clean( (string) $m['ptext'][0] );
                if ( '' !== $panel ) {
                    $out[] = [ 'panel' => '', 'label' => $panel, 'desc' => '', 'kind' => 'section' ];
                }
                continue;
            }
            if ( null !== $m['toggle'][0] ) {
                $out[] = [ 'panel' => $panel, 'label' => self::clean( (string) $m['ttext'][0] ), 'desc' => self::clean( (string) $m['tdesc'][0] ), 'kind' => 'setting' ];
                continue;
            }
            if ( null !== $m['label'][0] ) {
                $from  = $m['label'][1] + strlen( $m['label'][0] );
                $until = $i + 1 < $count ? (int) $matches[ $i + 1 ][0][1] : strlen( $source );
                $gap   = substr( $source, $from, max( 0, min( $until - $from, 1200 ) ) );
                $desc  = preg_match( '~<p class="aswp-desc"[^>]*>(.*?)</p>~s', $gap, $d ) ? self::clean( $d[1] ) : '';
                $out[] = [ 'panel' => $panel, 'label' => self::clean( (string) $m['ltext'][0] ), 'desc' => $desc, 'kind' => 'setting' ];
                continue;
            }
            if ( null !== $m['helper'][0] ) {
                $opt   = (string) $m['hopt'][0];
                $label = stripslashes( (string) $m['hlabel'][0] );
                $desc  = stripslashes( (string) $m['hdesc'][0] );
                // aswp_toggle() shows the catalogue's label and text when it has them.
                if ( class_exists( '\FortressWP\HardeningCatalog' ) && isset( HardeningCatalog::options()[ $opt ] ) ) {
                    $label = HardeningCatalog::get( $opt )['label'];
                    $desc  = HardeningCatalog::get( $opt )['desc'];
                }
                $out[] = [ 'panel' => $panel, 'label' => self::clean( $label ), 'desc' => self::clean( $desc ), 'kind' => 'setting' ];
            }
        }

        return array_values( array_filter( $out, static fn( $e ) => mb_strlen( $e['label'] ) >= 3 ) );
    }

    /** Template fragment to plain text: no PHP, no tags, no entities, no emoji. */
    private static function clean( string $html ): string {
        $text = (string) preg_replace( '~<\?php.*?\?>~s', ' ', $html );
        // Counters shown beside panel titles ("Live Visitors 12").
        $text = (string) preg_replace( '~<span[^>]*aswp-badge[^>]*>.*?</span>~s', ' ', $text );
        $text = wp_strip_all_tags( $text );
        $text = html_entity_decode( $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
        // Pictographs and dingbats used as icons in titles.
        $text = (string) preg_replace( '~[\x{1F000}-\x{1FAFF}\x{2600}-\x{27BF}\x{2B00}-\x{2BFF}\x{FE0F}\x{200D}]~u', '', $text );
        $text = trim( (string) preg_replace( '~\s+~u', ' ', $text ), " \t\n\r\0\x0B-:*" );
        return mb_substr( $text, 0, 240 );
    }

    private static function dedupe( array $items ): array {
        $seen = [];
        $out  = [];
        foreach ( $items as $item ) {
            if ( '' === $item['label'] ) continue;
            // WordPress has no fallback for mb_strtolower(): on a host without
            // mbstring this line was a fatal error and the search found nothing.
            $label = function_exists( 'mb_strtolower' ) ? mb_strtolower( $item['label'] ) : strtolower( $item['label'] );
            $k     = $item['slug'] . '|' . $label . '|' . $item['kind'];
            if ( isset( $seen[ $k ] ) ) continue;
            $seen[ $k ] = true;
            $out[]      = $item;
        }
        return $out;
    }
}

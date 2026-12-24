<?php
namespace FortressWP\Admin;

defined( 'ABSPATH' ) || exit;

class Admin {

    private static ?self $instance = null;

    public static function get_instance(): self {
        if ( null === self::$instance ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    public function boot(): void {
        add_action( 'admin_menu',            [ $this, 'register_menus' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_assets' ] );
        add_action( 'admin_notices',         [ $this, 'admin_notices'  ] );
        // proxy_notice() is printed by page_open(), inside the layout: as an
        // admin_notices notice it sat where admin.css hides core notices on
        // these pages, so from 1.1.44 to 1.1.45 nobody could see it.

        // Prevent caching on all plugin admin pages (must fire before headers are sent)
        add_action( 'admin_init', [ $this, 'nocache_plugin_pages' ], 0 );

        // First-run: one-time redirect to the Setup Wizard after activation,
        // and the no-JavaScript dismiss for the fallback notice.
        add_action( 'admin_init', [ $this, 'maybe_redirect_to_setup' ], 1 );
        // The Malware Scanner page is gone (1.1.49). WordPress refuses an unknown
        // page in wp-admin/includes/menu.php, before admin_init, and fires
        // admin_page_access_denied just before it does: redirect there.
        add_action( 'admin_page_access_denied', [ $this, 'redirect_removed_scanner_page' ], 0 );
        add_action( 'admin_init', [ $this, 'maybe_dismiss_setup_notice' ], 1 );
        add_action( 'admin_init', [ $this, 'maybe_dismiss_proxy_notice' ], 1 );
        add_action( 'admin_init', [ $this, 'maybe_enable_cloudflare' ], 1 );

        // Plugin list "Made by Atlant Security" links
        add_filter( 'plugin_row_meta', [ $this, 'plugin_row_meta' ], 10, 2 );

        // Deactivation dialog on plugins.php
        add_action( 'admin_footer-plugins.php', [ $this, 'deactivation_dialog' ] );
        add_action( 'wp_ajax_aswp_set_uninstall_pref', [ $this, 'ajax_set_uninstall_pref' ] );

        // AJAX for settings save
        add_action( 'wp_ajax_aswp_save_settings',        [ $this, 'ajax_save_settings' ] );
        add_action( 'wp_ajax_aswp_complete_setup',        [ $this, 'ajax_complete_setup' ] );
        add_action( 'wp_ajax_aswp_dismiss_setup_notice',  [ $this, 'ajax_dismiss_setup_notice' ] );
        add_action( 'wp_ajax_aswp_apply_recommended',     [ $this, 'ajax_apply_recommended' ] );
    }

    /**
     * The Malware Scanner page was removed in 1.1.49. Bookmarks and links in
     * older alert emails go to the Post-Breach page, where quarantined files
     * can still be restored, instead of WordPress's "not allowed" error.
     */
    public function redirect_removed_scanner_page(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only page routing
        $page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
        if ( 'aswp-security-scanner' !== $page || wp_doing_ajax() || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        wp_safe_redirect( admin_url( 'admin.php?page=aswp-security-post-breach' ) );
        exit;
    }

    /**
     * Send the administrator who just activated the plugin to the Setup
     * Wizard, exactly once.
     *
     * Every guard here exists for a reason:
     *   - The transient carries the activating user's ID, so a different
     *     administrator who happens to open wp-admin within the same minute is
     *     never yanked into someone else's first-run flow.
     *   - A request that cannot usefully be redirected (AJAX, cron, REST, CLI,
     *     network admin) leaves the hint in place for the page load that
     *     follows, rather than burning it.
     *   - Bulk activation is honoured: WordPress activates several plugins in
     *     one request, and redirecting would swallow the outcome for the rest.
     *     The hint is consumed so it cannot surprise anyone later.
     */
    public function maybe_redirect_to_setup(): void {
        $activated_by = (int) get_transient( 'aswp_activation_redirect' );
        if ( ! $activated_by ) {
            return;
        }

        // Not this administrator - leave the hint for the one who activated.
        if ( get_current_user_id() !== $activated_by ) {
            return;
        }

        // Not a request we can redirect - try again on the next page load.
        if ( wp_doing_ajax() || wp_doing_cron() ) {
            return;
        }
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return;
        }
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return;
        }
        if ( is_network_admin() ) {
            return;
        }

        // From here on the hint has served its purpose either way.
        delete_transient( 'aswp_activation_redirect' );

        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        // Activating several plugins at once: do not hijack that request.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- reading WordPress's own activation marker, not form input
        if ( isset( $_GET['activate-multi'] ) ) {
            return;
        }
        // Reactivation on a site that is already configured.
        if ( get_option( 'aswp_setup_complete' ) ) {
            return;
        }

        wp_safe_redirect( admin_url( 'admin.php?page=aswp-security-setup' ) );
        exit;
    }

    /**
     * Persist a dismissal of the first-run notice.
     *
     * Handled as a plain nonced link rather than AJAX because the notice also
     * shows on screens where the plugin's admin JavaScript is not enqueued.
     */
    public function maybe_dismiss_setup_notice(): void {
        if ( ! isset( $_GET['aswp_dismiss_setup'] ) ) {
            return;
        }
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        check_admin_referer( 'aswp_dismiss_setup' );

        update_user_meta( get_current_user_id(), 'aswp_dismiss_setup_notice', 1 );

        wp_safe_redirect( remove_query_arg( [ 'aswp_dismiss_setup', '_wpnonce' ] ) );
        exit;
    }

    /**
     * Prevent ALL caching on Atlant Security admin pages and AJAX endpoints.
     *
     * - Sends Cache-Control / Pragma / Expires headers (browser-level).
     * - Defines DONOTCACHEPAGE, DONOTCACHEOBJECT, DONOTCACHEDB constants
     *   respected by WP Super Cache, W3 Total Cache, WP Rocket, LiteSpeed
     *   Cache, WP Fastest Cache, Hummingbird, and most other caching plugins.
     * - Also sets the LSCACHE_NO_CACHE constant for LiteSpeed specifically.
     *
     * Hooked at admin_init priority 0 - runs before anything else can output.
     */
    public function nocache_plugin_pages(): void {
        // Check if we're on an Atlant admin page or handling an Atlant AJAX request
        $is_plugin_page = isset( $_GET['page'] ) && strpos( sanitize_key( $_GET['page'] ), 'aswp-security' ) === 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- reading page slug to set cache headers, not processing form data
        $is_plugin_ajax = wp_doing_ajax() && isset( $_REQUEST['action'] ) && strpos( sanitize_key( $_REQUEST['action'] ), 'aswp_' ) === 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- reading AJAX action name to set cache headers, not processing form data

        if ( ! $is_plugin_page && ! $is_plugin_ajax ) {
            return;
        }

        // ── Page-caching interop constants ──────────────────────────────────
        // These are well-known WordPress ecosystem constants used by WP Super
        // Cache, W3 Total Cache, LiteSpeed Cache and most other caching plugins
        // to signal "do not cache this response". They are NOT our own constants;
        // we are merely setting external constants as consumers of those APIs.
        // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- external WordPress caching ecosystem constants
        if ( ! defined( 'DONOTCACHEPAGE' ) )   define( 'DONOTCACHEPAGE', true );
        if ( ! defined( 'DONOTCACHEOBJECT' ) ) define( 'DONOTCACHEOBJECT', true );
        if ( ! defined( 'DONOTCACHEDB' ) )     define( 'DONOTCACHEDB', true );
        if ( ! defined( 'LSCACHE_NO_CACHE' ) ) define( 'LSCACHE_NO_CACHE', true );
        // phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound

        // ── HTTP headers (browser + CDN / reverse-proxy) ────────────────────
        if ( ! headers_sent() ) {
            header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
            header( 'Pragma: no-cache' );
            header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
            // Tell Cloudflare / Varnish / Nginx micro-cache not to cache
            header( 'X-Accel-Expires: 0' );                    // Nginx
            header( 'Surrogate-Control: no-store' );            // Varnish / Fastly
        }
    }

    public function register_menus(): void {
        add_menu_page(
            'Atlant Security',
            'Atlant Security',
            'manage_options',
            'aswp-security',
            [ $this, 'render_dashboard' ],
            'data:image/svg+xml;base64,' . base64_encode( '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="white"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/></svg>' ),
            80
        );

        // Dashboard always first
        add_submenu_page( 'aswp-security', 'Dashboard',        'Dashboard',         'manage_options', 'aswp-security',                 [ $this, 'render_dashboard'      ] );

        // Alphabetical A–Z
        add_submenu_page( 'aswp-security', 'AI Crawlers',      'AI Crawlers',       'manage_options', 'aswp-security-ai-crawlers',     [ $this, 'render_ai_crawlers'    ] );
        add_submenu_page( 'aswp-security', 'Audit Log',        'Audit Log',         'manage_options', 'aswp-security-audit',           [ $this, 'render_audit_log'      ] );
        add_submenu_page( 'aswp-security', 'Cron Guard',       'Cron Guard',        'manage_options', 'aswp-security-cron',            [ $this, 'render_cron_guard'     ] );
        add_submenu_page( 'aswp-security', 'GeoIP Database',   'GeoIP Database',    'manage_options', 'aswp-security-geoip',           [ $this, 'render_geoip'          ] );
        add_submenu_page( 'aswp-security', 'Hardening Status', 'Hardening Status',  'manage_options', 'aswp-security-hardening',       [ $this, 'render_hardening'      ] );
        add_submenu_page( 'aswp-security', 'Honeypot',         'Honeypot',          'manage_options', 'aswp-security-honeypot',        [ $this, 'render_honeypot'       ] );
        add_submenu_page( 'aswp-security', 'IP Block List',    'IP Block List',     'manage_options', 'aswp-security-ip-mgmt',         [ $this, 'render_ip_mgmt'        ] );
        add_submenu_page( 'aswp-security', 'IP Whitelist',     'IP Whitelist',      'manage_options', 'aswp-security-whitelist',       [ $this, 'render_whitelist'      ] );
        add_submenu_page( 'aswp-security', 'Login Security',   'Login Security',    'manage_options', 'aswp-security-login',           [ $this, 'render_login_security' ] );
        add_submenu_page( 'aswp-security', 'Notifications',    'Notifications',     'manage_options', 'aswp-security-notifications',   [ $this, 'render_notifications'  ] );
        add_submenu_page( 'aswp-security', 'Outbound Monitor', 'Outbound Monitor',  'manage_options', 'aswp-security-outbound',        [ $this, 'render_outbound'       ] );
        add_submenu_page( 'aswp-security', 'Password Policy',  'Password Policy',   'manage_options', 'aswp-security-password-policy', [ $this, 'render_password_policy'] );
        add_submenu_page( 'aswp-security', 'Post-Breach',      'Post-Breach',       'manage_options', 'aswp-security-post-breach',     [ $this, 'render_post_breach'    ] );
        add_submenu_page( 'aswp-security', 'REST API',         'REST API',          'manage_options', 'aswp-security-rest-api',        [ $this, 'render_rest_api'       ] );
        add_submenu_page( 'aswp-security', 'Security Headers', 'Security Headers',  'manage_options', 'aswp-security-headers',         [ $this, 'render_headers'        ] );
        add_submenu_page( 'aswp-security', 'Session Security', 'Session Security',  'manage_options', 'aswp-security-sessions',        [ $this, 'render_sessions'       ] );
        add_submenu_page( 'aswp-security', 'Two-Factor Auth',  'Two-Factor Auth',   'manage_options', 'aswp-security-2fa',             [ $this, 'render_2fa'            ] );
        add_submenu_page( 'aswp-security', 'Visitor Log',      'Visitor Log',       'manage_options', 'aswp-security-visitor-log',     [ $this, 'render_visitor_log'    ] );
        add_submenu_page( 'aswp-security', 'Vuln Audit',       'Vuln Audit',        'manage_options', 'aswp-security-vuln-audit',      [ $this, 'render_vuln_audit'     ] );
        add_submenu_page( 'aswp-security', 'WAF',              'WAF',               'manage_options', 'aswp-security-waf',             [ $this, 'render_waf'            ] );

        // Settings, About & Setup always last
        add_submenu_page( 'aswp-security', 'Settings',         'Settings',          'manage_options', 'aswp-security-settings',        [ $this, 'render_settings'       ] );
        add_submenu_page( 'aswp-security', 'About',            'About',             'manage_options', 'aswp-security-about',           [ $this, 'render_about'          ] );
        add_submenu_page( 'aswp-security', 'Setup Wizard',     'Setup Wizard',      'manage_options', 'aswp-security-setup',           [ $this, 'render_setup_wizard'   ] );

        // Force alphabetical order (WordPress may reorder the $submenu array internally)
        add_action( 'admin_menu', [ $this, 'sort_submenu' ], 999 );
    }

    /**
     * Hide submenu items from the WordPress sidebar visually.
     *
     * IMPORTANT: We must NOT remove entries from the global $submenu array.
     * WordPress uses $submenu for capability/permission checks - if a page
     * isn't in $submenu, WP returns "Sorry, you are not allowed to access
     * this page." All navigation is handled by our inner sidebar; WP's
     * submenu items are hidden via CSS (see admin.css).
     */
    public function sort_submenu(): void {
        // Intentionally empty - CSS hides the submenu items.
        // See: #adminmenu li.toplevel_page_aswp-security rules in admin.css.
    }

    public function enqueue_assets( $hook = '' ): void {
        // Untyped on purpose: a hook callback must tolerate whatever the caller
        // passes (admin_enqueue_scripts can be fired without a suffix).
        $hook = is_scalar( $hook ) ? (string) $hook : '';
        if ( strpos( $hook, 'aswp-security' ) === false ) return;

        wp_enqueue_style(
            'aswp-security-admin',
            ASWP_URL . 'admin/assets/css/admin.css',
            [],
            ASWP_VERSION
        );

        wp_enqueue_script(
            'chartjs',
            ASWP_URL . 'admin/assets/js/chart.min.js',
            [],
            '4.4.1',
            true
        );

        wp_enqueue_script(
            'aswp-security-admin',
            ASWP_URL . 'admin/assets/js/admin.js',
            [ 'jquery', 'chartjs' ],
            ASWP_VERSION,
            true
        );

        wp_localize_script( 'aswp-security-admin', 'aswp', [
            'ajax_url'   => admin_url( 'admin-ajax.php' ),
            'nonce'      => wp_create_nonce( 'aswp_nonce' ),
            'version'    => ASWP_VERSION,
            'site_url'   => site_url(),
            'admin_url'  => admin_url(),
            'login_url'  => wp_login_url(),
            'my_ip'      => \FortressWP\RequestLogger::get_real_ip(),
            'brand_url'  => ASWP_BRAND_URL,
            'brand_name' => ASWP_BRAND_NAME,
            // Site GMT offset in seconds. Stored timestamps are WP-local
            // wall-clock; the JS uses this to render them in the SITE
            // timezone rather than the visitor browser's timezone.
            'gmt_offset' => class_exists( '\\FortressWP\\Time' )
                ? \FortressWP\Time::offset()
                : (int) round( (float) get_option( 'gmt_offset', 0 ) * HOUR_IN_SECONDS ),
            'strings'    => [
                'confirm_block'   => __( 'Block this IP address?', 'atlant-security' ),
                'confirm_unblock' => __( 'Unblock this IP address?', 'atlant-security' ),
                'blocking'        => __( 'Blocking…', 'atlant-security' ),
                'unblocking'      => __( 'Unblocking…', 'atlant-security' ),
                'blocked'         => __( 'Blocked', 'atlant-security' ),
                'unblocked'       => __( 'Unblocked', 'atlant-security' ),
                'error'           => __( 'Error. Try again.', 'atlant-security' ),
                'live_label'      => __( 'Live - updating every 15s', 'atlant-security' ),
            ],
        ] );

        // Setup wizard script (standalone, no jQuery dependency).
        if ( strpos( $hook, 'aswp-security-setup' ) !== false ) {
            wp_enqueue_script(
                'aswp-security-wizard',
                ASWP_URL . 'admin/assets/js/wizard.js',
                [],
                ASWP_VERSION,
                true
            );
            wp_localize_script( 'aswp-security-wizard', 'aswpWizard', [
                'ajax_url'  => admin_url( 'admin-ajax.php' ),
                'nonce'     => wp_create_nonce( 'aswp_nonce' ),
                'admin_url' => admin_url(),
            ] );
        }
    }

    // ── Atlant Security footer - rendered inside .aswp-layout__main by page_close()
    private function admin_footer(): void {
        ?>
        <div class="aswp-admin-footer">
            <span class="aswp-admin-footer__text">
                Atlant Security v<?php echo esc_html( ASWP_VERSION ); ?> is made with ❤️ by
                <a href="<?php echo esc_url( ASWP_BRAND_URL ); ?>" target="_blank" rel="noopener"><?php echo esc_html( ASWP_BRAND_NAME ); ?></a>
            </span>
            <span class="aswp-admin-footer__links">
                <a href="<?php echo esc_url( ASWP_BRAND_DOCS ); ?>" target="_blank" rel="noopener">📖 Docs</a>
                <span>·</span>
                <a href="<?php echo esc_url( ASWP_BRAND_SUPPORT ); ?>" target="_blank" rel="noopener">💬 Support forum</a>
                <span>·</span>
                <a href="<?php echo esc_url( ASWP_BRAND_URL ); ?>" target="_blank" rel="noopener">atlantsecurity.com</a>
            </span>
        </div>
        <?php
    }

    // ── Extra links in the Plugins list ───────────────────────────────────────
    public function plugin_row_meta( array $links, string $file ): array {
        if ( plugin_basename( ASWP_FILE ) !== $file ) return $links;
        $links[] = '<a href="' . esc_url( ASWP_BRAND_DOCS ) . '" target="_blank">📖 Documentation</a>';
        $links[] = '<a href="' . esc_url( ASWP_BRAND_SUPPORT ) . '" target="_blank">💬 Support forum</a>';
        $links[] = '<a href="' . esc_url( ASWP_BRAND_URL ) . '" target="_blank" style="color:#0a3cff;font-weight:600">🔒 Atlant Security</a>';
        return $links;
    }

    /**
     * First-run prompt on the Plugins list and the WordPress dashboard.
     *
     * This is the fallback for every case the activation redirect deliberately
     * skips - bulk activation, a network-wide activation, or a request that
     * could not be redirected. Without it those admins got no indication the
     * plugin had anything to configure, because the only other prompt lives
     * inside our own dashboard and has to be found first.
     *
     * Our own pages are excluded: they carry the prompt inline instead (see
     * admin/views/dashboard.php), and the wizard itself must never nag.
     */
    public function admin_notices(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        if ( get_option( 'aswp_setup_complete' ) ) {
            return;
        }
        if ( get_user_meta( get_current_user_id(), 'aswp_dismiss_setup_notice', true ) ) {
            return;
        }

        $screen = get_current_screen();
        if ( ! $screen || ! in_array( $screen->id, [ 'plugins', 'plugins-network', 'dashboard' ], true ) ) {
            return;
        }

        $wizard  = admin_url( 'admin.php?page=aswp-security-setup' );
        $dismiss = wp_nonce_url( add_query_arg( 'aswp_dismiss_setup', 1 ), 'aswp_dismiss_setup' );
        ?>
        <div class="notice notice-info">
            <p>
                <strong><?php echo esc_html( aswp_brand_name() ); ?>:</strong>
                finish setting up in about two minutes. The Setup Wizard configures the firewall, login protection and hardening, and whitelists your current IP address so that aggressive settings can never lock you out of your own site.
            </p>
            <p>
                <a href="<?php echo esc_url( $wizard ); ?>" class="button button-primary">Run the Setup Wizard</a>
                <a href="<?php echo esc_url( $dismiss ); ?>" class="button">Dismiss</a>
            </p>
        </div>
        <?php
    }

    /**
     * Tell the administrator when their own request shows a proxy in front of
     * the site that the settings do not account for, and which setting
     * changes that. Until 1.1.43 nothing said so. Behind Cloudflare with
     * "Site is behind Cloudflare" off, or behind a load balancer that is not
     * listed, every visitor has the proxy's address: the per-IP rate limit
     * is a limit for all of them and one lockout refuses them all. Behind a
     * proxy on the same server every visitor is the server itself, which is
     * let through everything.
     *
     * The plugin changes nothing by itself: the visitor's address is worked
     * out exactly as in 1.1.42. (Development builds of 1.1.43 tried to work
     * the proxies out from administrators' requests; that was held back
     * until it has been tried on real ones.) The notice says what the plugin
     * saw on the page load being served and leaves the setting to the
     * administrator. Whitelist::proxy_hint() reads that one request and
     * stores nothing, so nothing a visitor sends can make this appear.
     */
    public function proxy_notice(): void {
        if ( ! current_user_can( 'manage_options' ) || ! is_callable( [ '\\FortressWP\\Whitelist', 'proxy_hint' ] ) ) {
            return;
        }
        // On the plugin's own pages only, and until this administrator
        // dismisses it. Where the address must not be listed (Docker, a NAT
        // router) there is nothing to change, and a notice that can never go
        // away teaches people to ignore notices.
        $screen = get_current_screen();
        if ( ! $screen || false === strpos( (string) $screen->id, 'aswp-security' ) ) {
            return;
        }

        // Left by development builds of 1.1.43, which stored what they had
        // learned about proxies. Nothing reads these any more.
        foreach ( [ 'aswp_proxy_state', 'aswp_proxy_hint' ] as $leftover ) {
            if ( false !== get_option( $leftover, false ) ) {
                delete_option( $leftover );
            }
        }

        $hint = \FortressWP\Whitelist::proxy_hint();
        if ( empty( $hint['remote'] ) || empty( $hint['kind'] ) ) {
            return;
        }
        // Dismissed per proxy address. Cloudflare has many addresses and the
        // notice is about the switch, so that one is dismissed as a whole.
        $kind        = (string) $hint['kind'];
        // (A notice about the header Cloudflare did not send is another
        // matter from the one about the switch, and is dismissed apart.)
        $dismiss_key = 'cloudflare' === $kind ? 'cloudflare' : ( 'cloudflare_noheader' === $kind ? 'cloudflare-header' : (string) $hint['remote'] );
        if ( (string) get_user_meta( get_current_user_id(), 'aswp_dismiss_proxy_notice', true ) === $dismiss_key ) {
            return;
        }
        $dismiss = wp_nonce_url( add_query_arg( 'aswp_dismiss_proxy', rawurlencode( $dismiss_key ) ), 'aswp_dismiss_proxy' );

        $remote   = '<code>' . esc_html( $hint['remote'] ) . '</code>';
        $header   = '<code>' . esc_html( $hint['header'] ) . '</code>';
        $settings = admin_url( 'admin.php?page=aswp-security-settings' );
        $where    = '<strong>Settings &gt; Reverse-Proxy / Load-Balancer &gt; Trusted Proxy IPs</strong>';
        $button   = true;
        $enable   = '';

        // A request from the server's own address is let through everything
        // while no proxy is configured (or 127.0.0.1 is whitelisted), and is
        // one ordinary address otherwise: say the one that is true.
        $as_server = ( $hint['whitelisted'] ?? true )
            ? 'is let through the firewall, the rate limits and the IP block list'
            : 'counts as one and the same address, so the rate limits count all of them together and one login lockout would refuse them all';

        // Once the proxy is listed the plugin takes the last address in the
        // header that is not a listed proxy. Say which one that is on this
        // request ('via' is worked out by the same walk get_real_ip() does),
        // because it is not always the visitor: behind Cloudflare and a
        // proxy of the site's own it is a Cloudflare server, and "Site is
        // behind Cloudflare" does not help there (CF-Connecting-IP is read
        // only on requests that come straight from Cloudflare).
        $via  = isset( $hint['via'] ) ? '<code>' . esc_html( $hint['via'] ) . '</code>' : '';
        $next = '';
        if ( '' !== $via && ! empty( $hint['via_cloudflare'] ) ) {
            $next = 'On this request that is ' . $via . ', a Cloudflare address, so this site seems to be behind Cloudflare as well. In that case add Cloudflare\'s address ranges (published at www.cloudflare.com/ips) to the same list: <strong>Site is behind Cloudflare</strong> does not cover this setup, because it reads Cloudflare\'s header only on requests that reach WordPress straight from a Cloudflare address. '
                  . 'The other way is to have the proxy that Cloudflare connects to put the visitor\'s address back and pass it on (' . self::CLOUDFLARE_RESTORE_LINK . ' has the lines for nginx and Apache; they belong on that proxy). ';
        } elseif ( '' !== $via ) {
            $next = 'On this request that is ' . $via . '. If that is not your own IP address but another proxy or load balancer in front of this site, list it as well. ';
        }

        if ( 'cloudflare' === $kind ) {
            $text = 'the page you just opened came from ' . $remote . ', a Cloudflare address, with another address in the ' . $header . ' header, and <strong>Site is behind Cloudflare</strong> is switched off. '
                  . 'So the plugin took ' . $remote . ' for your address. Every visitor who comes through Cloudflare has the address of a Cloudflare server in the same way: the rate limits count those who share one together, and one login lockout or automatic block refuses them all. '
                  . 'If this site is behind Cloudflare, switch it on: the plugin then reads each visitor\'s own address from that header, and only on requests that come from Cloudflare\'s addresses. '
                  . 'With the switch on, a request from this server\'s own address is no longer let through automatically. '
                  . 'Nothing has to be set up at Cloudflare for this: it sends that header with every request.'
                  . self::cloudflare_whitelist_note();
            $enable = wp_nonce_url( add_query_arg( 'aswp_enable_cloudflare', '1' ), 'aswp_enable_cloudflare' );
        } elseif ( 'cloudflare_noheader' === $kind ) {
            $text = 'the page you just opened came from ' . $remote . ', a Cloudflare address, but without an address in the ' . $header . ' header, in which Cloudflare passes on each visitor\'s own address. '
                  . 'Without it the plugin cannot tell the visitors who come through Cloudflare apart, whatever <strong>Site is behind Cloudflare</strong> is set to: each has the address of a Cloudflare server, the rate limits count those who share one together, and one login lockout or automatic block refuses them all. '
                  . 'Cloudflare sends that header unless it was told not to. In the Cloudflare dashboard, open <strong>Rules &gt; Settings &gt; Managed Transforms</strong> and see that <strong>Remove visitor IP headers</strong> is off; then look through your Transform Rules for one that removes the header. Reload this page afterwards.';
            $button = false;
        } elseif ( 'local' === $kind ) {
            $text = 'the page you just opened reached WordPress from this server itself (' . $remote . '), with another address in the ' . $header . ' header: a proxy on this server stands in front of WordPress. '
                  . $remote . ' is not listed as a trusted proxy, so the plugin does not read that header. To it, every visitor who arrives this way is the server itself, and ' . $as_server . '. '
                  . 'If the proxy sets that header itself (in nginx: <code>proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;</code>), add ' . $remote . ' under ' . $where . ': the plugin then takes the last address in that header that is not a listed proxy for the visitor\'s. '
                  . $next
                  . 'Add ' . $remote . ' only if the proxy does set the header. If it passes on whatever the visitor sent, listing it would let any visitor choose the address the plugin sees.';
        } elseif ( 'unreadable' === $kind ) {
            $what = 'X-Real-IP' === $hint['header']
                ? 'with an address in the ' . $header . ' header, which the plugin does not read (it reads <code>X-Forwarded-For</code>, and only from a listed proxy)'
                : 'and in the ' . $header . ' header it carried the plugin meets an entry that is not an IP address before it finds a visitor\'s, so it cannot use that header';
            $text = 'the page you just opened reached WordPress from this server itself (' . $remote . '), ' . $what . '. '
                  . 'To the plugin, every visitor who arrives this way is the server itself, and ' . $as_server . '. '
                  . 'Set the proxy on this server to pass the visitor\'s IP address in <code>X-Forwarded-For</code> (in nginx: <code>proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;</code>), then add ' . $remote . ' under ' . $where . '.';
            $button = false;
        } elseif ( 'public' === $kind ) {
            $text = 'the page you just opened reached your site through ' . $remote . ', which passed another address on in the ' . $header . ' header. ' . $remote . ' is not listed as a trusted proxy, so the plugin took it for your address. '
                  . 'If ' . $remote . ' belongs to your CDN, firewall service or load balancer, add it under ' . $where . ': the plugin then takes the last address in that header that is not a listed proxy for the visitor\'s. ' . $next
                  . 'Until it is listed, everyone who comes through it looks like one address, so rate limits and automatic blocks hit all of them together. '
                  . 'If it is a proxy on your side (an office, VPN or mobile network), do nothing: listing a proxy that is not in front of your server would let its users pass themselves off as any visitor.';
        } else {
            $text = 'the page you just opened reached your site from ' . $remote . ', with another address in the ' . $header . ' header. ' . $remote . ' is not listed as a trusted proxy, so the plugin took ' . $remote . ' for your address. '
                  . 'If ' . $remote . ' is a proxy or load balancer in front of this site, every visitor looks like ' . $remote . ' in the same way: the rate limits count all of them together, and one automatic block would refuse everyone. In that case add it under ' . $where . ' (a load balancer can use several addresses: add each one, or its range, for example <code>10.0.0.0/24</code>): the plugin then takes the last address in that header that is not a listed proxy for the visitor\'s. ' . $next
                  . 'Add it only if it really is one. If it is a network gateway that does not write that header itself (Docker, a NAT router), or a proxy on your side (an office or VPN), listing it would let any visitor choose the address the plugin sees. Your host can tell you which it is.';
        }
        ?>
        <div class="notice notice-warning inline" style="margin:0 0 16px">
            <p><strong><?php echo esc_html( aswp_brand_name() ); ?>:</strong> <?php echo wp_kses( $text, [ 'code' => [], 'strong' => [], 'a' => [ 'href' => [], 'target' => [], 'rel' => [] ] ] ); ?></p>
            <p>
                <?php if ( '' !== $enable ) : ?>
                    <a href="<?php echo esc_url( $enable ); ?>" class="button button-primary">Switch on &quot;Site is behind Cloudflare&quot;</a>
                    <a href="<?php echo esc_url( $settings ); ?>" class="button">Open Settings</a>
                <?php elseif ( $button ) : ?>
                    <a href="<?php echo esc_url( $settings ); ?>" class="button button-primary">Open Settings</a>
                <?php endif; ?>
                <a href="<?php echo esc_url( $dismiss ); ?>" class="button">Dismiss</a>
            </p>
        </div>
        <?php
    }

    /** Cloudflare's guide to having the web server put the visitor's address back (mod_remoteip, ngx_http_realip_module). */
    public const CLOUDFLARE_RESTORE_LINK = '<a href="https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/" target="_blank" rel="noopener noreferrer">Cloudflare\'s guide "Restoring original visitor IPs"</a>';

    /**
     * A sentence for an administrator about to switch "Site is behind
     * Cloudflare" on: an IP Whitelist entry that is a Cloudflare server was
     * meant to be the administrator (the plugin saw that address when "my
     * IP" was whitelisted), and stops covering them the moment the plugin
     * reads their own. '' when there is no such entry.
     *
     * @param array|null $status Whitelist::cloudflare_status(), when the caller has it.
     */
    public static function cloudflare_whitelist_note( ?array $status = null ): string {
        if ( null === $status ) {
            $status = is_callable( [ '\\FortressWP\\Whitelist', 'cloudflare_status' ] ) ? \FortressWP\Whitelist::cloudflare_status() : [];
        }
        $rows = array_map( 'esc_html', (array) ( $status['edge_rows'] ?? [] ) );
        if ( ! $rows ) {
            return '';
        }
        $own = '' !== ( $status['visitor'] ?? '' ) ? ' (<code>' . esc_html( (string) $status['visitor'] ) . '</code>)' : '';
        return ' Your IP Whitelist holds <code>' . implode( '</code>, <code>', $rows ) . '</code>: '
            . ( str_contains( implode( ' ', $rows ), '/' )
                ? ( 1 === count( $rows ) ? 'that holds Cloudflare servers' : 'those hold Cloudflare servers' )
                : ( 1 === count( $rows ) ? 'that is a Cloudflare server' : 'those are Cloudflare servers' ) )
            . ', not you. ' . ( 'working' === ( $status['state'] ?? '' ) ? 'The plugin sees your own address' : 'With the switch on the plugin sees your own address' ) . $own . ', which '
            . ( ! empty( $status['visitor_listed'] )
                ? 'is on the list as well, so nothing more is needed; the Cloudflare ' . ( 1 === count( $rows ) ? 'entry' : 'entries' ) . ' can go.'
                : ( 1 === count( $rows ) ? 'that entry does' : 'those entries do' ) . ' not cover, so add your own address under <strong>IP Whitelist</strong> if you rely on being whitelisted (for the login page, for example).' );
    }

    /**
     * The box under "Site is behind Cloudflare" on the Settings page: what
     * this page load shows about Cloudflare and what to do about it. Built
     * from the administrator's own request (Whitelist::cloudflare_status());
     * '' when the request carries no sign of Cloudflare.
     *
     * Every sentence has to be true for the address logic as it is: the
     * switch is offered only where it changes something (a request that
     * arrives straight from a Cloudflare address with the visitor's address
     * in the header), and "nothing to change" is said only where the plugin
     * did read the visitor's address.
     *
     * @param array|null $status For tests; read from the request when null.
     */
    public static function cloudflare_box( ?array $status = null ): string {
        if ( null === $status ) {
            $status = is_callable( [ '\\FortressWP\\Whitelist', 'cloudflare_status' ] ) ? \FortressWP\Whitelist::cloudflare_status() : [];
        }
        $state = (string) ( $status['state'] ?? 'none' );
        if ( 'none' === $state ) {
            return '';
        }
        $remote  = '<code>' . esc_html( (string) ( $status['remote'] ?? '' ) ) . '</code>';
        $visitor = '<code>' . esc_html( (string) ( $status['visitor'] ?? '' ) ) . '</code>';
        $used    = '<code>' . esc_html( (string) ( $status['used'] ?? '' ) ) . '</code>';
        $note    = self::cloudflare_whitelist_note( $status );

        switch ( $state ) {
            case 'switch_off':
                $text = 'This page load came from ' . $remote . ', a Cloudflare server, and Cloudflare passed your own address on as ' . $visitor . ' in its <code>CF-Connecting-IP</code> header. The switch above is off, so the plugin used ' . $used . ': to it, every visitor who comes through Cloudflare is one of Cloudflare\'s servers, and a rate limit or a login lockout hits visitors together. '
                      . '<strong>Switch on "Site is behind Cloudflare", save, and reload this page.</strong> Nothing has to be set up at Cloudflare: it sends that header with every request.' . $note;
                break;
            case 'header_missing':
                $text = 'This page load came from ' . $remote . ', a Cloudflare server, but without an address in the <code>CF-Connecting-IP</code> header, in which Cloudflare passes on the visitor\'s address. Without it the plugin cannot tell visitors apart, whatever the switch above is set to: it used ' . $used . ' for this page load. '
                      . 'Cloudflare sends that header unless it was told not to: in the Cloudflare dashboard open <strong>Rules &gt; Settings &gt; Managed Transforms</strong> and see that <strong>Remove visitor IP headers</strong> is off, then look through your Transform Rules for one that removes the header. Reload this page afterwards.';
                break;
            case 'working':
                $text = 'This page load came through Cloudflare, and the plugin used your own address, ' . $visitor . ': the one Cloudflare reports for you. Nothing to change.' . $note;
                break;
            case 'behind_proxy':
                $text = 'This page load carried Cloudflare\'s headers but reached WordPress from ' . $remote . ': a proxy on this server or in its network stands between Cloudflare and WordPress. The switch above does not cover that (it reads Cloudflare\'s header only on requests that arrive straight from a Cloudflare address). For this page load the plugin used ' . $used . '. '
                      . 'Two things then have to be right. The proxy that Cloudflare connects to has to take the visitor\'s address from Cloudflare: ' . self::CLOUDFLARE_RESTORE_LINK . ' has the lines for nginx (<code>real_ip_header CF-Connecting-IP</code> with <code>set_real_ip_from</code> for each of Cloudflare\'s ranges) and for Apache (<code>mod_remoteip</code>); they belong on that proxy, not on the server behind it. '
                      . 'And that proxy has to hand the address on to WordPress. How depends on the server, so ask your host, or see Reverse-Proxy / Load-Balancer below: list a proxy there only if it is your own and sets the <code>X-Forwarded-For</code> header itself, because a proxy that passes on whatever a visitor sent lets any visitor choose the address the plugin sees.';
                break;
            default: // 'elsewhere'
                $has_visitor = '' !== (string) ( $status['visitor'] ?? '' );
                $same        = $has_visitor && (string) $status['visitor'] === (string) ( $status['used'] ?? '' );
                $text        = 'This page load carried Cloudflare\'s headers and reached WordPress from ' . $remote . ( ! empty( $status['from_edge'] ) ? ', a Cloudflare server' : ', which is not a Cloudflare address' ) . '. The plugin used ' . $used . ' for it'
                      . ( $has_visitor ? ', and Cloudflare reports your address as ' . $visitor . '. ' : '. ' )
                      . ( $same
                          ? 'The two are the same. Nothing to change.'
                          : 'If the address the plugin used is not your own, another proxy stands between Cloudflare and WordPress, or one that is listed under Reverse-Proxy / Load-Balancer below leads the plugin to another address. See that panel, or have the proxy that Cloudflare connects to put the visitor\'s address back as ' . self::CLOUDFLARE_RESTORE_LINK . ' describes.' );
        }

        return '<div class="aswp-notice ' . ( 'working' === $state ? 'aswp-notice--success' : 'aswp-notice--info' ) . '" id="aswp-cloudflare-status" style="margin:4px 0 14px">'
            . '<strong>Behind Cloudflare:</strong> '
            . wp_kses( $text, [ 'code' => [], 'strong' => [], 'a' => [ 'href' => [], 'target' => [], 'rel' => [] ] ] )
            . '</div>';
    }

    /** The "Dismiss" link of proxy_notice(): remembered per administrator and per proxy address ("cloudflare" and "cloudflare-header" for those two notices). */
    public function maybe_dismiss_proxy_notice(): void {
        if ( ! isset( $_GET['aswp_dismiss_proxy'] ) || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        check_admin_referer( 'aswp_dismiss_proxy' );

        $remote = sanitize_text_field( wp_unslash( (string) $_GET['aswp_dismiss_proxy'] ) );
        if ( in_array( $remote, [ 'cloudflare', 'cloudflare-header' ], true ) || false !== filter_var( $remote, FILTER_VALIDATE_IP ) ) {
            update_user_meta( get_current_user_id(), 'aswp_dismiss_proxy_notice', $remote );
        }

        wp_safe_redirect( remove_query_arg( [ 'aswp_dismiss_proxy', '_wpnonce' ] ) );
        exit;
    }

    /**
     * The button of proxy_notice() for a site behind Cloudflare: switches
     * "Site is behind Cloudflare" on, the same option the Settings page
     * saves. A link with a nonce, for an administrator only; it sets that
     * one option and nothing else.
     */
    public function maybe_enable_cloudflare(): void {
        if ( ! isset( $_GET['aswp_enable_cloudflare'] ) || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        check_admin_referer( 'aswp_enable_cloudflare' );

        update_option( 'aswp_cloudflare_integration', true );

        wp_safe_redirect( remove_query_arg( [ 'aswp_enable_cloudflare', '_wpnonce' ] ) );
        exit;
    }

    // ── Inner sidebar layout wrapper ────────────────────────────────────────
    private function page_open( string $active_slug ): void {
        echo '<div class="aswp-wrap"><div class="aswp-layout">';
        require ASWP_DIR . 'admin/views/_sidebar.php';
        echo '<div class="aswp-layout__main">';
        // Plugin files that could not be loaded: admin.css hides core notices
        // on these pages, so the message is printed here as well.
        if ( method_exists( '\FortressWP\Plugin', 'unloadable_files_box' ) ) {
            echo \FortressWP\Plugin::unloadable_files_box(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts
        }
        $this->proxy_notice();
    }

    /**
     * Print one page's view. A page whose view uses a module the server
     * would not let WordPress load (Plugin::has_unloadable()) says so instead
     * of ending in WordPress's "critical error" screen; any other error is
     * left alone, so real bugs still show.
     */
    private function view( string $file ): void {
        ob_start();
        try {
            require_once ASWP_DIR . 'admin/views/' . $file;
        } catch ( \Error $e ) {
            // Only "class not found" for a class whose file could not be
            // loaded: anything else is a real bug and must surface as before.
            $rel = preg_match( '/^Class "FortressWP\\\\(.+)" not found$/', $e->getMessage(), $m )
                ? 'includes/' . str_replace( '\\', '/', $m[1] ) . '.php'
                : '';
            if ( '' === $rel || ! method_exists( '\FortressWP\Plugin', 'is_unloadable' ) || ! \FortressWP\Plugin::is_unloadable( $rel ) ) {
                ob_end_flush();
                throw $e;
            }
            ob_end_clean(); // a half-printed page would break the layout
            error_log( '[Atlant Security] page ' . $file . ' not shown: ' . $rel . ' cannot be loaded' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            echo '<div class="aswp-notice aswp-notice--error">' . esc_html( 'This page needs ' . $rel . ', which WordPress cannot load (see the box above), so it cannot be shown until that file is replaced.' ) . '</div>';
            return;
        }
        ob_end_flush();
    }

    private function page_close(): void {
        // Footer lives inside the layout (not in WP's #wpfooter)
        $this->admin_footer();
        echo '</div><!-- .aswp-layout__main -->';
        echo '</div><!-- .aswp-layout -->';
        echo '</div><!-- .aswp-wrap -->';
    }

    // ── Page Renderers (each wrapped with inner sidebar) ────────────────────
    public function render_dashboard(): void      { $this->page_open( 'aswp-security' );                 $this->view( 'dashboard.php' );        $this->page_close(); }
    public function render_visitor_log(): void    { $this->page_open( 'aswp-security-visitor-log' );     $this->view( 'visitor-log.php' );      $this->page_close(); }
    public function render_whitelist(): void      { $this->page_open( 'aswp-security-whitelist' );       $this->view( 'whitelist.php' );        $this->page_close(); }
    public function render_ip_mgmt(): void        { $this->page_open( 'aswp-security-ip-mgmt' );         $this->view( 'ip-management.php' );    $this->page_close(); }
    public function render_login_security(): void { $this->page_open( 'aswp-security-login' );           $this->view( 'login-security.php' );   $this->page_close(); }
    public function render_hardening(): void      { $this->page_open( 'aswp-security-hardening' );       $this->view( 'hardening.php' );        $this->page_close(); }
    public function render_audit_log(): void      { $this->page_open( 'aswp-security-audit' );           $this->view( 'audit-log.php' );        $this->page_close(); }
    public function render_ai_crawlers(): void    { $this->page_open( 'aswp-security-ai-crawlers' );     $this->view( 'ai-crawlers.php' );      $this->page_close(); }
    public function render_rest_api(): void      { $this->page_open( 'aswp-security-rest-api' );        $this->view( 'rest-api.php' );         $this->page_close(); }
    public function render_sessions(): void      { $this->page_open( 'aswp-security-sessions' );        $this->view( 'session-security.php' ); $this->page_close(); }
    public function render_outbound(): void      { $this->page_open( 'aswp-security-outbound' );        $this->view( 'outbound-monitor.php' ); $this->page_close(); }
    public function render_cron_guard(): void    { $this->page_open( 'aswp-security-cron' );            $this->view( 'cron-guard.php' );       $this->page_close(); }
    public function render_settings(): void       { $this->page_open( 'aswp-security-settings' );        $this->view( 'settings.php' );         $this->page_close(); }
    public function render_about(): void          { $this->page_open( 'aswp-security-about' );           $this->view( 'about.php' );            $this->page_close(); }
    public function render_post_breach(): void    { $this->page_open( 'aswp-security-post-breach' );     $this->view( 'post-breach.php' );      $this->page_close(); }
    public function render_password_policy(): void { $this->page_open( 'aswp-security-password-policy' ); $this->view( 'password-policy.php' );  $this->page_close(); }
    public function render_honeypot(): void      { $this->page_open( 'aswp-security-honeypot' );        $this->view( 'honeypot.php' );         $this->page_close(); }
    public function render_headers(): void       { $this->page_open( 'aswp-security-headers' );         $this->view( 'security-headers.php' ); $this->page_close(); }
    public function render_2fa(): void           { $this->page_open( 'aswp-security-2fa' );             $this->view( 'two-factor.php' );       $this->page_close(); }
    public function render_notifications(): void { $this->page_open( 'aswp-security-notifications' );   $this->view( 'notifications.php' );    $this->page_close(); }
    public function render_geoip(): void         { $this->page_open( 'aswp-security-geoip' );           $this->view( 'geoip-settings.php' );   $this->page_close(); }
    public function render_waf(): void           { $this->page_open( 'aswp-security-waf' );             $this->view( 'waf.php' );              $this->page_close(); }
    public function render_vuln_audit(): void   { $this->page_open( 'aswp-security-vuln-audit' );     $this->view( 'vuln-audit.php' );       $this->page_close(); }

    // Setup wizard - no sidebar (standalone first-run experience)
    public function render_setup_wizard(): void  { $this->proxy_notice(); $this->view( 'setup-wizard.php' ); }

    // ── Complete setup AJAX ────────────────────────────────────────────────────
    public function ajax_complete_setup(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        update_option( 'aswp_setup_complete', true );
        wp_send_json_success( [ 'message' => 'Setup complete!' ] );
    }

    // ── Apply recommended settings preset ────────────────────────────────────
    public function ajax_apply_recommended(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        $applied = \FortressWP\Installer::apply_recommended();
        update_option( 'aswp_setup_complete', true );

        wp_send_json_success( [
            'message' => 'Atlant Recommended Settings applied successfully.',
            'applied' => $applied,
            'count'   => count( $applied ),
        ] );
    }

    // ── Dismiss setup notice (per-user) ────────────────────────────────────────
    public function ajax_dismiss_setup_notice(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        update_user_meta( get_current_user_id(), 'aswp_dismiss_setup_notice', 1 );
        wp_send_json_success();
    }

    // ── Deactivation dialog on plugins.php ─────────────────────────────────────
    public function deactivation_dialog(): void {
        $plugin_file = plugin_basename( ASWP_FILE );
        $nonce       = wp_create_nonce( 'aswp_nonce' );
        $ajax_url    = admin_url( 'admin-ajax.php' );
        ?>
        <div id="aswp-deactivate-modal" style="display:none;position:fixed;inset:0;z-index:999999;background:rgba(0,0,0,.6);align-items:center;justify-content:center;">
            <div style="background:#fff;border-radius:12px;padding:32px 36px;max-width:480px;width:90%;box-shadow:0 20px 60px rgba(0,0,0,.3);">
                <h2 style="margin:0 0 8px;font-size:1.25rem;color:#1a1a2e;">Deactivating Atlant Security</h2>
                <p style="color:#555;margin:0 0 24px;font-size:.925rem;line-height:1.5;">
                    Would you like to keep your security data (settings, visitor logs, blocked IPs) for when you reactivate?
                </p>
                <div style="display:flex;flex-direction:column;gap:10px;">
                    <button id="aswp-deact-keep" style="padding:12px 20px;border-radius:8px;border:2px solid #1847F0;background:#1847F0;color:#fff;font-size:.925rem;font-weight:600;cursor:pointer;">
                        ✓ Keep Data &amp; Deactivate
                    </button>
                    <button id="aswp-deact-wipe" style="padding:12px 20px;border-radius:8px;border:2px solid #c0392b;background:#fff;color:#c0392b;font-size:.925rem;font-weight:600;cursor:pointer;">
                        🗑 Remove All Data &amp; Deactivate
                    </button>
                    <button id="aswp-deact-cancel" style="padding:8px 20px;border:none;background:none;color:#666;font-size:.875rem;cursor:pointer;margin-top:4px;">
                        Cancel
                    </button>
                </div>
            </div>
        </div>
        <?php
        // Output deactivation dialog script via wp_print_inline_script_tag (WordPress 5.7+ API).
        wp_print_inline_script_tag(
            '(function(){' .
            'var pluginFile=' . wp_json_encode( $plugin_file ) . ';' .
            'var ajaxUrl=' . wp_json_encode( $ajax_url ) . ';' .
            'var nonce=' . wp_json_encode( $nonce ) . ';' .
            'var modal=document.getElementById("aswp-deactivate-modal");' .
            'var deactUrl="";' .
            'var row=document.querySelector(\'tr[data-plugin="\'+pluginFile+\'"]\');' .
            'if(!row)return;' .
            'var link=row.querySelector(".deactivate a");' .
            'if(!link)return;' .
            'link.addEventListener("click",function(e){e.preventDefault();deactUrl=this.href;modal.style.display="flex";});' .
            'document.getElementById("aswp-deact-keep").addEventListener("click",function(){this.textContent="Deactivating\u2026";savePref(false,function(){window.location.href=deactUrl;});});' .
            'document.getElementById("aswp-deact-wipe").addEventListener("click",function(){if(!confirm("Are you sure? This will permanently delete ALL security data (logs, blocked IPs, settings) when the plugin is deleted."))return;this.textContent="Deactivating\u2026";savePref(true,function(){window.location.href=deactUrl;});});' .
            'document.getElementById("aswp-deact-cancel").addEventListener("click",function(){modal.style.display="none";});' .
            'modal.addEventListener("click",function(e){if(e.target===modal)modal.style.display="none";});' .
            'function savePref(wipe,cb){var fd=new FormData();fd.append("action","aswp_set_uninstall_pref");fd.append("nonce",nonce);fd.append("delete_data",wipe?"1":"0");fetch(ajaxUrl,{method:"POST",body:fd,credentials:"same-origin"}).then(function(){cb();}).catch(function(){cb();});}' .
            '})();'
        );
    }

    public function ajax_set_uninstall_pref(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [], 403 );
        }
        $delete = isset( $_POST['delete_data'] ) && $_POST['delete_data'] === '1';
        update_option( 'aswp_delete_data_on_uninstall', $delete );
        wp_send_json_success();
    }

    // ── Settings AJAX ──────────────────────────────────────────────────────────
    public function ajax_save_settings(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        $settings = isset( $_POST['settings'] ) ? (array) wp_unslash( $_POST['settings'] ) : []; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each value is sanitized individually in the loop below
        $saved    = [];
        $allowed  = array_keys( \FortressWP\Installer::default_settings() );

        // Fields that legitimately contain multi-line input - must NOT be run
        // through sanitize_text_field() which collapses newlines.
        $multiline_fields = [ 'aswp_trust_proxy_ips', 'aswp_scan_uploads_php_allowed' ];

        // Multi-line fields that the module reading them cleans up on save.
        // The stored form is sent back so the page shows what will apply.
        $normalizers = [
            'aswp_scan_uploads_php_allowed' => [ \FortressWP\KnownGoodFiles::class, 'normalize_uploads_php_allowed' ],
        ];
        $values = [];

        // Fields that are floats, not ints. Without this list `0.5` would be
        // truncated to 0 and any decimal score threshold becomes useless.
        $float_fields = [ 'aswp_captcha_v3_threshold' ];

        // Write-only secrets: the UI never echoes the stored value back into
        // the field (it shows a "•••• leave blank to keep" placeholder), so an
        // empty submission means "unchanged" - NOT "erase". Every settings
        // sweep on the page used to overwrite the CAPTCHA secret with ''.
        $write_only_secrets = [ 'aswp_captcha_secret_key' ];

        // Choice fields whose valid values must survive untouched (a single
        // space is a legitimate passphrase separator; sanitize_text_field
        // would trim it to '').
        $choice_fields = [ 'aswp_passphrase_separator' => [ '-', '.', '_', ' ' ] ];
        foreach ( [ 'geolocation', 'microphone', 'camera', 'payment', 'usb', 'accel', 'gyroscope', 'magneto', 'fullscreen', 'autoplay', 'clipboard' ] as $pp ) {
            $choice_fields[ 'aswp_pp_' . $pp ] = [ '()', '(self)', '*', '' ];
        }

        // URLs: kept as URLs, not run through the generic text sanitiser.
        $url_fields = [ 'aswp_csp_report_uri' ];

        // Honeypot trap addresses: option => built-in default.
        $slug_fields = [ 'aswp_honeypot_fake_login_slug' => 'wp-login-secure' ];

        // Plain-language remarks about values that were corrected or refused.
        $notes = [];

        foreach ( $settings as $key => $value ) {
            $key = sanitize_key( $key );
            if ( ! in_array( $key, $allowed, true ) ) continue;
            // Reject array values - all settings are scalar
            if ( is_array( $value ) ) continue;

            if ( in_array( $key, $write_only_secrets, true ) && '' === trim( (string) $value ) ) continue;

            if ( in_array( $key, $url_fields, true ) ) {
                $value = trim( (string) $value );
                update_option( $key, '' === $value ? '' : esc_url_raw( $value ) );
                $saved[] = $key;
                continue;
            }

            if ( isset( $choice_fields[ $key ] ) ) {
                if ( ! in_array( (string) $value, $choice_fields[ $key ], true ) ) continue;
                update_option( $key, (string) $value );
                $saved[] = $key;
                continue;
            }

            // Multi-line fields must be handled BEFORE the bool/numeric coercions
            // because a one-line textarea containing "0" would otherwise be
            // flipped to boolean false. `$settings` was already wp_unslash()'d
            // above, so do not unslash again here.
            if ( in_array( $key, $multiline_fields, true ) ) {
                $lines = preg_split( '/\r\n|\r|\n/', (string) $value ) ?: [];
                $lines = array_map( 'sanitize_text_field', $lines );
                $value = trim( implode( "\n", $lines ) );
                if ( isset( $normalizers[ $key ] ) && is_callable( $normalizers[ $key ] ) ) {
                    $value          = (string) call_user_func( $normalizers[ $key ], $value );
                    $values[ $key ] = $value;
                }
            } elseif ( in_array( $key, $float_fields, true ) ) {
                $value = is_numeric( $value ) ? max( 0.0, min( 1.0, (float) $value ) ) : 0.5;
            } elseif ( \FortressWP\SettingsSpec::is_int_setting( $key ) ) {
                // Before the boolean branch on purpose: "0" and "1" are numbers
                // here, and 0 or an emptied field must never be stored for a
                // setting where it means "delete everything" or "block for
                // ever". The stored value goes back so the field shows it.
                $value          = \FortressWP\SettingsSpec::clamp( $key, $value );
                $values[ $key ] = $value;
            } elseif ( isset( $slug_fields[ $key ] ) ) {
                // A trap address. An empty one matches the home page (every
                // visitor banned), and one that is a real address bans whoever
                // opens that page - so neither is ever stored.
                $slug    = \FortressWP\SettingsSpec::slug( $value );
                $problem = '' === $slug ? 'empty' : self::slug_collision( $slug );
                if ( '' !== $problem ) {
                    $values[ $key ] = (string) get_option( $key, $slug_fields[ $key ] );
                    $notes[]        = 'empty' === $problem
                        ? 'The fake login address cannot be empty, so the previous one was kept.'
                        : sprintf( 'The fake login address "%s" was not saved: %s. The previous one was kept.', $slug, $problem );
                    continue;
                }
                $value          = $slug;
                $values[ $key ] = $slug;
            } elseif ( in_array( $value, [ 'true', 'false', '1', '0', true, false ], true ) ) {
                $value = filter_var( $value, FILTER_VALIDATE_BOOLEAN );
            } elseif ( is_numeric( $value ) ) {
                $value = (int) $value;
            } else {
                $value = sanitize_text_field( (string) $value );
            }
            update_option( $key, $value );
            $saved[] = $key;
        }

        wp_send_json_success( [ 'saved' => $saved, 'count' => count( $saved ), 'values' => (object) $values, 'notes' => $notes ] );
    }

    /**
     * Why a honeypot trap address must not be used: it is an address that
     * real visitors open. Returns '' when the slug is free.
     */
    private static function slug_collision( string $slug ): string {
        $reserved = [ 'wp-login', 'wp-login.php', 'wp-admin', 'wp-json', 'wp-content', 'wp-includes', 'feed', 'index', 'index.php', 'robots', 'sitemap', 'wp-sitemap', 'xmlrpc', 'login', 'admin', 'dashboard', 'register', 'cart', 'checkout', 'my-account', 'shop' ];
        if ( in_array( $slug, $reserved, true ) ) {
            return 'it is an address WordPress or your shop uses';
        }
        if ( get_option( 'aswp_custom_login_enabled', false )
             && $slug === sanitize_title( (string) get_option( 'aswp_custom_login_slug', '' ) ) ) {
            return 'it is your real custom login address';
        }
        if ( function_exists( 'get_page_by_path' ) && get_page_by_path( $slug, OBJECT, [ 'page', 'post' ] ) ) {
            return 'a page or post already uses it';
        }
        return '';
    }
}

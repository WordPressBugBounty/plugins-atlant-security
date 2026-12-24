<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Core plugin class. Singleton.
 */
class Plugin {

    private static ?self $instance = null;

    public static function get_instance(): self {
        if ( null === self::$instance ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {}

    public function boot(): void {
        // NOTE: the custom `aswp_5min` cron interval is registered at file-parse
        // time in atlant-security.php, NOT here. Installer::install() schedules
        // events from the activation hook and from plugins_loaded priority 0 -
        // both run before boot() - and wp_schedule_event() silently refuses an
        // interval that isn't registered yet.

        // Flush rewrite rules if pending (after custom login URL slug change)
        add_action( 'init', function () {
            if ( get_option( 'aswp_flush_rewrite_pending' ) ) {
                delete_option( 'aswp_flush_rewrite_pending' );
                flush_rewrite_rules();
            }
        }, 20 );

        // Boot modules
        $this->boot_modules();

        // Admin
        if ( is_admin() ) {
            // Registered before Admin.php is loaded: the notice must work
            // when that file is the one that could not be read.
            add_action( 'admin_notices',         [ $this, 'unloadable_files_notice' ] );
            add_action( 'network_admin_notices', [ $this, 'unloadable_files_notice' ] );

            // Defensive: if admin/Admin.php has been mis-quarantined, we
            // still want WP itself to come up so the user can disable our
            // plugin or restore the missing file. Never fatal here.
            $admin_path = ASWP_DIR . 'admin/Admin.php';
            if ( file_exists( $admin_path ) && is_readable( $admin_path ) ) {
                require_once $admin_path;
                if ( class_exists( 'FortressWP\\Admin\\Admin' ) ) {
                    try {
                        Admin\Admin::get_instance()->boot();
                    } catch ( \Throwable $e ) {
                        if ( function_exists( 'error_log' ) ) {
                            error_log( '[Atlant Security] Admin boot failed: ' . $e->getMessage() );
                        }
                    }
                }
            } else {
                self::$unloadable['admin/Admin.php'] = file_exists( $admin_path ) ? 'unreadable' : 'missing';
                if ( function_exists( 'error_log' ) ) {
                    error_log( '[Atlant Security] missing admin/Admin.php - admin UI disabled, site still up' );
                }
            }

            // Anti-lockout: refresh admin grace cookie on every admin page load.
            // This cookie proves the browser was recently used by an admin -
            // if their session expires, CustomLoginURL lets them through to wp-login.php.
            add_action( 'admin_init', function () {
                if ( current_user_can( 'manage_options' )
                    && class_exists( 'FortressWP\\modules\\CustomLoginURL' )
                    && method_exists( 'FortressWP\\modules\\CustomLoginURL', 'set_admin_grace_cookie' ) ) {
                    modules\CustomLoginURL::set_admin_grace_cookie();
                }
            } );
        }

        // Cron hooks
        add_action( 'aswp_cleanup_logs',          [ $this, 'cleanup_logs' ] );
        add_action( 'aswp_update_blocked_counts',  [ $this, 'update_blocked_counts' ] );
        // IP-range refreshes only run when the matching integration is enabled -
        // avoids unnecessary outbound requests to Cloudflare / Google / Microsoft
        // for sites that never turned the integrations on.
        // class_exists in these cron callbacks: a file the server will not
        // let WordPress read must not end the cron run in an error (1.1.46).
        add_action( 'aswp_refresh_cloudflare_ips', function () {
            if ( get_option( 'aswp_cloudflare_integration', false ) && class_exists( Whitelist::class ) ) {
                Whitelist::refresh_cloudflare_ranges();
            }
        } );
        add_action( 'aswp_refresh_google_ips', function () {
            if ( get_option( 'aswp_google_integration', false ) && class_exists( Whitelist::class ) ) {
                Whitelist::refresh_google_ranges();
            }
        } );
        add_action( 'aswp_refresh_microsoft_ips', function () {
            if ( get_option( 'aswp_microsoft_integration', false ) && class_exists( Whitelist::class ) ) {
                Whitelist::refresh_microsoft_ranges();
            }
        } );
        add_action( 'aswp_update_geoip_db', function () {
            if ( class_exists( GeoIP::class ) ) {
                GeoIP::cron_update();
            }
        } );
    }

    /**
     * Safely require a plugin source file.
     *
     * If the file is missing (most often because a hosting malware scanner
     * removed or disabled a module by mistake), we log the breakage and continue
     * booting. The alternative - bare `require_once` - kills the entire
     * site (front-end and admin) the moment any single module file is
     * gone, leaving the user no way back in to fix it through WP itself.
     */
    private function safe_require( string $relative ): bool {
        $path = ASWP_DIR . ltrim( $relative, '/' );
        if ( ! is_file( $path ) || ! is_readable( $path ) ) {
            // Kept for this request only, so the notice is gone on the first
            // page load after the file is fixed. (Until 1.1.46 it went into
            // the aswp_missing_modules option, which nothing ever showed or
            // cleared.)
            $state = file_exists( $path ) ? 'unreadable' : 'missing';
            self::$unloadable[ $relative ] = $state;
            if ( function_exists( 'error_log' ) ) {
                error_log( '[Atlant Security] cannot load module file (continuing): ' . $relative . ' (' . $state . ')' );
            }
            return false;
        }
        require_once $path;
        return true;
    }

    /** Plugin files this request could not load: relative path => 'missing' | 'unreadable'. */
    private static array $unloadable = [];

    /**
     * Admin notice naming every plugin file this request could not load.
     *
     * The commonest cause is a hosting malware scanner: Imunify360, by
     * default, disables a file it flags by setting its permissions to 000.
     * The plugin keeps running without the module, so without this notice
     * the only trace was a line in the PHP error log.
     *
     * Shown twice on purpose: as a core notice (Dashboard, Plugins) and, from
     * Admin::page_open(), inside the plugin's own pages, where admin.css hides
     * core notices.
     */
    public function unloadable_files_notice(): void {
        $body = self::unloadable_files_message();
        if ( '' !== $body ) {
            echo '<div class="notice notice-error">' . $body . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts
        }
    }

    /** True when this request could not load one of the plugin's files. */
    public static function has_unloadable(): bool {
        return ! empty( self::$unloadable );
    }

    /** True when this request could not load that file ('includes/modules/WAF.php'). */
    public static function is_unloadable( string $relative ): bool {
        return isset( self::$unloadable[ ltrim( $relative, '/' ) ] );
    }

    /** The same message as a box for the plugin's own pages ('' when there is nothing to say). */
    public static function unloadable_files_box(): string {
        $body = self::unloadable_files_message();
        return '' === $body ? '' : '<div class="aswp-notice aswp-notice--error" style="margin-bottom:16px">' . $body . '</div>';
    }

    private static function unloadable_files_message(): string {
        // Everyone who can open the plugin's pages sees it (on multisite a
        // site administrator usually cannot replace plugin files, and is told
        // whom to ask instead).
        if ( empty( self::$unloadable ) || ! current_user_can( 'manage_options' ) ) {
            return '';
        }
        $can_replace = current_user_can( 'update_plugins' ) && current_user_can( 'upload_plugins' );
        $folder     = basename( rtrim( ASWP_DIR, '/\\' ) );
        $items      = '';
        $unreadable = false;
        foreach ( self::$unloadable as $relative => $state ) {
            $why         = 'missing' === $state
                ? 'the file is missing'
                : 'the server will not let WordPress read it (its permissions were changed, often to 000)';
            $unreadable  = $unreadable || 'unreadable' === $state;
            $items      .= '<li><code>' . esc_html( $folder . '/' . ltrim( $relative, '/' ) ) . '</code>: ' . esc_html( $why ) . '</li>';
        }
        $count = count( self::$unloadable );
        $out   = '<p><strong>' . esc_html( sprintf( 'Atlant Security cannot load %d of its files', $count ) ) . '</strong>'
            . esc_html( ', so the features and pages that need ' . ( 1 === $count ? 'it are' : 'them are' ) . ' switched off. The rest of the plugin keeps working.' ) . '</p>'
            . '<ul style="list-style:disc;margin:4px 0 8px 2em">' . $items . '</ul>';
        if ( $unreadable ) {
            // Never "just set it back to 644": a file the host disabled may
            // really be infected, and that would bring the infection back.
            $out .= '<p>' . esc_html(
                'Hosting malware scanners such as Imunify360 disable a file they flag by setting its permissions to 000. '
                . 'Do not simply set it back to 644: if your host found a real infection, that would switch it back on.'
            ) . '</p>';
        }
        $file_mods_off = defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS;
        if ( $file_mods_off ) {
            // Nobody can upload plugins in wp-admin on this site.
            $out .= '<p>' . esc_html( 'To fix it, replace the plugin\'s folder with a clean copy of Atlant Security from WordPress.org over SFTP or your host\'s deployment (plugin changes in wp-admin are switched off on this site). Settings are kept.' ) . '</p>';
        } elseif ( $can_replace ) {
            $out .= '<p>' . esc_html( 'To fix it, replace the plugin\'s files with a clean copy: download Atlant Security from ' )
                . '<a href="' . esc_url( 'https://wordpress.org/plugins/atlant-security/' ) . '" target="_blank" rel="noopener">WordPress.org</a>'
                . esc_html( ', then upload the zip under ' . ( is_multisite() ? 'Network Admin, Plugins' : 'Plugins' ) . ', Add New, Upload Plugin, and choose "Replace current with uploaded". Your settings are kept, and the new files can be read again.' )
                . '</p>';
        } else {
            $out .= '<p>' . esc_html( 'To fix it, ask whoever manages plugins on this site (on a network, the network administrator) to replace Atlant Security\'s files with a clean copy from WordPress.org, by uploading the zip again with "Replace current with uploaded". Settings are kept.' ) . '</p>';
        }
        return $out;
    }

    /**
     * Initialise a module class only if it actually loaded.
     *
     * Pair with safe_require() so a missing file never fatals the
     * bootstrap. Each ::init() call is wrapped in a class_exists()
     * check so that we degrade gracefully instead of dying.
     */
    private function safe_init( string $fqcn, string $method = 'init' ): void {
        if ( class_exists( $fqcn ) && method_exists( $fqcn, $method ) ) {
            try {
                $fqcn::$method();
            } catch ( \Throwable $e ) {
                if ( function_exists( 'error_log' ) ) {
                    error_log( '[Atlant Security] ' . $fqcn . '::' . $method . '() threw: ' . $e->getMessage() );
                }
            }
        }
    }

    private function boot_modules(): void {
        // Defence in depth: a single missing module file (e.g. one a host
        // scanner disabled) must NEVER take the site offline.
        // Every require is wrapped, every init is gated by class_exists().
        // Time helpers load first - views and modules depend on
        // FortressWP\Time for timezone-correct timestamp display.
        $this->safe_require( 'includes/Time.php' );
        $this->safe_require( 'includes/HardeningCatalog.php' );
        $this->safe_require( 'includes/AuditLogQuery.php' );
        $this->safe_require( 'includes/SettingsSearch.php' );
        $this->safe_require( 'includes/KnownGoodFiles.php' );
        $this->safe_require( 'includes/modules/CustomLoginURL.php' );
        $this->safe_require( 'includes/Whitelist.php' );
        $this->safe_require( 'includes/modules/LoginProtection.php' );
        $this->safe_require( 'includes/modules/Hardening.php' );
        $this->safe_require( 'includes/modules/UploadsGuard.php' );
        $this->safe_require( 'includes/modules/AuthorSlug.php' );
        $this->safe_require( 'includes/modules/IPManager.php' );
        $this->safe_require( 'includes/modules/WAF.php' );
        $this->safe_require( 'includes/modules/RateLimiter.php' );
        $this->safe_require( 'includes/modules/Notifications.php' );
        $this->safe_require( 'includes/Quarantine.php' );
        $this->safe_require( 'includes/modules/PostBreach.php' );
        $this->safe_require( 'includes/modules/SecurityHeaders.php' );
        $this->safe_require( 'includes/modules/Honeypot.php' );
        $this->safe_require( 'includes/modules/AICrawlers.php' );
        $this->safe_require( 'includes/modules/RestApiPolicy.php' );
        $this->safe_require( 'includes/modules/SessionSecurity.php' );
        $this->safe_require( 'includes/modules/OutboundMonitor.php' );
        $this->safe_require( 'includes/modules/CronGuard.php' );
        $this->safe_require( 'includes/modules/TwoFA.php' );
        $this->safe_require( 'includes/modules/PasswordPolicy.php' );
        $this->safe_require( 'includes/modules/VulnAudit.php' );
        $this->safe_require( 'includes/modules/AuditLogger.php' );
        $this->safe_require( 'includes/modules/Captcha.php' );
        $this->safe_require( 'includes/lib/MaxMindReader.php' );
        $this->safe_require( 'includes/GeoIP.php' );

        $this->safe_init( 'FortressWP\\modules\\CustomLoginURL' );
        $this->safe_init( 'FortressWP\\modules\\LoginProtection' );
        $this->safe_init( 'FortressWP\\modules\\Hardening' );
        $this->safe_init( 'FortressWP\\modules\\UploadsGuard' );
        // Loaded since 1.1.31 but never started until 1.1.46: "Hide Usernames
        // in Author URLs" did nothing, and its Rebuild and Restore buttons got
        // "error" (WordPress answers 400 for an action nobody registered).
        $this->safe_init( 'FortressWP\\modules\\AuthorSlug' );
        $this->safe_init( 'FortressWP\\modules\\IPManager' );
        $this->safe_init( 'FortressWP\\modules\\WAF' );
        $this->safe_init( 'FortressWP\\modules\\RateLimiter' );
        $this->safe_init( 'FortressWP\\modules\\Notifications' );
        // The malware scanner was removed in 1.1.49. Files it quarantined can
        // still be put back, from the Post-Breach page.
        $this->safe_init( 'FortressWP\\Quarantine' );
        $this->safe_init( 'FortressWP\\modules\\PostBreach' );
        $this->safe_init( 'FortressWP\\modules\\PostBreach', 'enforce_password_reset' );
        $this->safe_init( 'FortressWP\\modules\\PostBreach', 'enforce_lockdown' );
        $this->safe_init( 'FortressWP\\modules\\SecurityHeaders' );
        $this->safe_init( 'FortressWP\\modules\\Honeypot' );
        $this->safe_init( 'FortressWP\\modules\\AICrawlers' );
        $this->safe_init( 'FortressWP\\modules\\RestApiPolicy' );
        $this->safe_init( 'FortressWP\\modules\\SessionSecurity' );
        $this->safe_init( 'FortressWP\\modules\\OutboundMonitor' );
        $this->safe_init( 'FortressWP\\modules\\CronGuard' );
        $this->safe_init( 'FortressWP\\modules\\TwoFA' );
        $this->safe_init( 'FortressWP\\modules\\PasswordPolicy' );
        $this->safe_init( 'FortressWP\\modules\\VulnAudit' );
        $this->safe_init( 'FortressWP\\modules\\AuditLogger' );
        $this->safe_init( 'FortressWP\\modules\\Captcha' );
        $this->safe_init( 'FortressWP\\AuditLogQuery' );
        $this->safe_init( 'FortressWP\\SettingsSearch' );

        // Whitelist AJAX
        add_action( 'wp_ajax_aswp_add_whitelist',          [ $this, 'ajax_add_whitelist'    ] );
        add_action( 'wp_ajax_aswp_remove_whitelist',       [ $this, 'ajax_remove_whitelist' ] );
        add_action( 'wp_ajax_aswp_get_whitelist',          [ $this, 'ajax_get_whitelist'    ] );
        add_action( 'wp_ajax_aswp_whitelist_my_ip',        [ $this, 'ajax_whitelist_my_ip'  ] );
        add_action( 'wp_ajax_aswp_save_login_url',         [ 'FortressWP\\modules\\CustomLoginURL', 'ajax_save'       ] );
        add_action( 'wp_ajax_aswp_regenerate_login_url',   [ 'FortressWP\\modules\\CustomLoginURL', 'ajax_regenerate' ] );
        add_action( 'wp_ajax_aswp_regenerate_recovery_url', [ 'FortressWP\\modules\\CustomLoginURL', 'ajax_regenerate_recovery' ] );

        // GeoIP AJAX
        add_action( 'wp_ajax_aswp_download_geoip',  [ 'FortressWP\\GeoIP', 'ajax_download'    ] );
        add_action( 'wp_ajax_aswp_test_geoip',      [ 'FortressWP\\GeoIP', 'ajax_test_lookup' ] );

        // WAF AJAX
        add_action( 'wp_ajax_aswp_waf_toggle_rule', [ $this, 'ajax_waf_toggle_rule' ] );
    }

    // ── Whitelist AJAX handlers ────────────────────────────────────────────────
    public function ajax_add_whitelist(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        $ip    = isset( $_POST['ip'] )    ? sanitize_text_field( wp_unslash( $_POST['ip'] ) )    : '';
        $label = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';

        // One address, or a range such as 203.0.113.0/24 (1.1.51 on).
        $parsed = \FortressWP\Whitelist::parse_entry( $ip );
        if ( '' === $parsed['entry'] ) {
            wp_send_json_error( [ 'message' => $parsed['error'] ] );
        }
        $ip      = $parsed['entry'];
        $problem = \FortressWP\Whitelist::range_problem( $ip );
        if ( '' !== $problem ) {
            wp_send_json_error( [ 'message' => $problem ] );
        }

        $ok = \FortressWP\Whitelist::add( $ip, $label );
        if ( $ok ) {
            $size = self::range_size( $ip );
            self::audit_whitelist( 'whitelist_ip', $ip, "Whitelisted $ip" . ( '' !== $size ? " ($size)" : '' ) );
            wp_send_json_success( [
                'message'   => "$ip added to whitelist." . ( '' !== $size ? " It holds $size." : '' ),
                'entry'     => $ip,
                'whitelist' => \FortressWP\Whitelist::get_all(),
            ] );
        } else {
            wp_send_json_error( [ 'message' => 'Could not add IP - it may already be whitelisted.' ] );
        }
    }

    public function ajax_remove_whitelist(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        $id = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0;
        if ( ! $id ) wp_send_json_error( [ 'message' => 'Invalid ID.' ] );

        $value = \FortressWP\Whitelist::value_of( $id );
        $ok    = \FortressWP\Whitelist::remove( $id );
        if ( $ok && '' !== $value ) {
            self::audit_whitelist( 'unwhitelist_ip', $value, "Removed $value from the whitelist" );
        }
        wp_send_json_success( [
            'message'   => $ok ? 'Removed from whitelist.' : 'Entry not found.',
            'whitelist' => \FortressWP\Whitelist::get_all(),
        ] );
    }

    public function ajax_get_whitelist(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );
        wp_send_json_success( [
            'whitelist' => \FortressWP\Whitelist::get_all(),
            'my_ip'     => \FortressWP\Whitelist::my_ip(),
        ] );
    }

    public function ajax_whitelist_my_ip(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [], 403 );

        $ip    = \FortressWP\Whitelist::my_ip();
        $label = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : 'My admin IP';
        $ok    = \FortressWP\Whitelist::add( $ip, $label );

        wp_send_json_success( [
            'message'   => $ok ? "Your IP ($ip) has been whitelisted." : "Your IP ($ip) is already whitelisted.",
            'ip'        => $ip,
            'whitelist' => \FortressWP\Whitelist::get_all(),
        ] );
    }

    /** "65,536 addresses" for an IPv4 range, "a /48 range" for IPv6, '' for one address. */
    private static function range_size( string $entry ): string {
        if ( ! str_contains( $entry, '/' ) ) {
            return '';
        }
        $bits = (int) substr( $entry, strpos( $entry, '/' ) + 1 );
        if ( str_contains( $entry, ':' ) ) {
            return 'a /' . $bits . ' range';
        }
        return number_format( 2 ** ( 32 - $bits ) ) . ' addresses';
    }

    /** Whitelist changes on the IP Whitelist page go in the audit log, as the IP Block List's do. */
    private static function audit_whitelist( string $action, string $value, string $description ): void {
        if ( is_callable( [ '\FortressWP\modules\IPManager', 'audit' ] ) ) {
            \FortressWP\modules\IPManager::audit( $action, 'ip', $value, $description );
        }
    }

    // ── WAF AJAX handler ──────────────────────────────────────────────────────
    public function ajax_waf_toggle_rule(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        $rule_id = isset( $_POST['rule_id'] ) ? sanitize_key( $_POST['rule_id'] ) : '';
        $enabled = isset( $_POST['enabled'] ) ? ( $_POST['enabled'] === '1' ) : true;

        if ( empty( $rule_id ) ) {
            wp_send_json_error( [ 'message' => 'Missing rule ID.' ] );
        }

        // Validate against known rule IDs
        $valid_ids = array_column( \FortressWP\modules\WAF::get_rules(), 'id' );
        if ( ! in_array( $rule_id, $valid_ids, true ) ) {
            wp_send_json_error( [ 'message' => 'Unknown rule ID.' ], 400 );
        }

        $disabled = (array) get_option( 'aswp_waf_disabled_rules', [] );

        if ( $enabled ) {
            $disabled = array_values( array_diff( $disabled, [ $rule_id ] ) );
        } else {
            if ( ! in_array( $rule_id, $disabled, true ) ) {
                $disabled[] = $rule_id;
            }
        }

        update_option( 'aswp_waf_disabled_rules', $disabled );

        wp_send_json_success( [
            'message'  => $enabled ? "Rule $rule_id enabled." : "Rule $rule_id disabled.",
            'rule_id'  => $rule_id,
            'enabled'  => $enabled,
            'disabled_count' => count( $disabled ),
        ] );
    }

    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
    public function cleanup_logs(): void {
        global $wpdb;
        // Keeps the "there are whitelisted ranges" flag true to the table.
        if ( class_exists( 'FortressWP\\Whitelist' ) ) {
            \FortressWP\Whitelist::refresh_ranges();
        }
        // Limited to 1..365 on read: a stored 0 (possible before 1.1.42) made the
        // cutoff "now" and this hourly job deleted every log row.
        $days    = SettingsSpec::int( 'aswp_log_retention_days' );
        $cutoff  = wp_date( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
        $now     = current_time( 'mysql' );

        // Every retention DELETE runs in bounded batches. A single unbounded
        // DELETE on a multi-million-row visitor_log (first run after a big
        // backlog, or after the admin lowers the retention window) holds row
        // locks for minutes while every visitor is trying to INSERT into the
        // same table. Batching drains the backlog across hourly runs instead.
        $this->batched_delete( $wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}aswp_visitor_log WHERE created_at < %s",
            $cutoff
        ) );
        $this->batched_delete( $wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}aswp_events WHERE created_at < %s",
            $cutoff
        ) );
        // Expire temporary blocks
        $wpdb->query( $wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}aswp_blocked_ips WHERE permanent = 0 AND blocked_until IS NOT NULL AND blocked_until < %s",
            $now
        ) );
        // Decay brute-force counters. The per-IP failed-attempt rows are reset
        // on a successful login, but an IP that simply stops trying must also
        // age out - otherwise its lifetime count persists and the next failed
        // attempt days later re-triggers the highest lockout tier. Drop rows
        // with no failed attempt in the last 24h that are not currently locked.
        $attempt_cutoff = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
        $this->batched_delete( $wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}aswp_login_attempts
              WHERE last_attempt < %s
                AND ( locked_until IS NULL OR locked_until < %s )",
            $attempt_cutoff,
            $now
        ) );
        // Trim outbound request log to 500 most recent entries
        $min_keep_id = $wpdb->get_var( "SELECT id FROM {$wpdb->prefix}aswp_outbound_log ORDER BY id DESC LIMIT 1 OFFSET 500" );
        if ( $min_keep_id ) {
            $this->batched_delete( $wpdb->prepare(
                "DELETE FROM {$wpdb->prefix}aswp_outbound_log WHERE id <= %d",
                (int) $min_keep_id
            ) );
        }
        // Trim audit log older than retention period
        $this->batched_delete( $wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}aswp_audit_log WHERE created_at < %s",
            $cutoff
        ) );
    }

    /**
     * Run an already-prepared single-table DELETE in LIMIT-ed batches.
     * Stops when a batch comes back short (nothing left) or after $max_batches
     * so one cron run can never monopolise the table; the remainder is picked
     * up on the next hourly run.
     */
    private function batched_delete( string $prepared_sql, int $batch = 2000, int $max_batches = 50 ): void {
        global $wpdb;
        for ( $i = 0; $i < $max_batches; $i++ ) {
            $deleted = $wpdb->query( $prepared_sql . ' LIMIT ' . (int) $batch ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- $prepared_sql is already prepared by the caller
            if ( ! $deleted || $deleted < $batch ) {
                break;
            }
        }
    }
    // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

    public function update_blocked_counts(): void {
        global $wpdb;
        // Reconciliation: use GREATEST so the cron never lowers the real-time counter.
        // Counts only blocked requests (is_blocked = 1) - consistent with the inline increment in RequestLogger.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        // updated_at is assigned explicitly (and FIRST - MySQL evaluates SET
        // left to right against already-updated values) so the column holds
        // WP-local time like every other timestamp in the plugin, instead of
        // whatever the DB server's ON UPDATE CURRENT_TIMESTAMP zone happens to be.
        $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}aswp_blocked_ips b
             LEFT JOIN (
                 SELECT ip, COUNT(*) AS cnt
                   FROM {$wpdb->prefix}aswp_visitor_log
                  WHERE is_blocked = 1
                  GROUP BY ip
             ) vl ON vl.ip = b.ip
             SET b.updated_at    = IF( b.request_count < COALESCE(vl.cnt, 0), %s, b.updated_at ),
                 b.request_count = GREATEST( b.request_count, COALESCE(vl.cnt, 0) )",
            current_time( 'mysql' )
        ) );
    }
}

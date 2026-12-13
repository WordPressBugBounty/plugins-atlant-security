<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Handles plugin installation, upgrades, and uninstall.
 */
class Installer {

    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
    /**
     * Create/upgrade tables, seed defaults, schedule cron.
     *
     * @param bool $is_activation TRUE only when called from the activation
     *   hook (a deliberate admin action). install() is ALSO called from
     *   unauthenticated plugins_loaded hooks (DB-version upgrade after an
     *   auto-update, legacy migration, new-subsite provisioning), so the
     *   "safety net" actions that assume an admin is present - unblocking the
     *   requester's IP, lifting lockdown / forced-reset - must never run in
     *   those contexts: a blocked attacker could otherwise unblock themselves
     *   simply by being the first visitor after an update.
     */
    public static function install( bool $is_activation = false ): void {
        global $wpdb;
        $charset = $wpdb->get_charset_collate();

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        // ── 1. Visitor / Request Log ──────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_visitor_log (
            id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip          VARCHAR(45)     NOT NULL,
            ip_long     BIGINT          NOT NULL DEFAULT 0,
            country     VARCHAR(2)      NOT NULL DEFAULT '',
            city        VARCHAR(100)    NOT NULL DEFAULT '',
            method      VARCHAR(10)     NOT NULL DEFAULT 'GET',
            url         TEXT            NOT NULL,
            referer     TEXT            NOT NULL,
            user_agent  TEXT            NOT NULL,
            ua_family   VARCHAR(80)     NOT NULL DEFAULT '',
            os_family   VARCHAR(80)     NOT NULL DEFAULT '',
            user_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
            username    VARCHAR(60)     NOT NULL DEFAULT '',
            status_code SMALLINT        NOT NULL DEFAULT 200,
            is_bot      TINYINT(1)      NOT NULL DEFAULT 0,
            bot_score   TINYINT UNSIGNED NOT NULL DEFAULT 0,
            is_blocked  TINYINT(1)      NOT NULL DEFAULT 0,
            block_reason VARCHAR(120)   NOT NULL DEFAULT '',
            page_title  VARCHAR(255)    NOT NULL DEFAULT '',
            post_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
            created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY  (id),
            KEY ip       (ip),
            KEY ip_long  (ip_long),
            KEY created_at (created_at),
            KEY idx_created_ip (created_at, ip),
            KEY idx_post_created (post_id, created_at),
            KEY is_bot   (is_bot),
            KEY is_blocked (is_blocked),
            KEY user_id  (user_id)
        ) $charset;" );

        // ── 2. Blocked IPs ────────────────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_blocked_ips (
            id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip          VARCHAR(45)     NOT NULL,
            ip_range    VARCHAR(50)     NOT NULL DEFAULT '',
            reason      VARCHAR(255)    NOT NULL DEFAULT 'Manually blocked',
            rule_id     VARCHAR(40)     NOT NULL DEFAULT '',
            request_count INT UNSIGNED  NOT NULL DEFAULT 0,
            permanent   TINYINT(1)      NOT NULL DEFAULT 0,
            blocked_until DATETIME      NULL,
            created_by  BIGINT UNSIGNED NOT NULL DEFAULT 0,
            created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY ip (ip),
            KEY permanent (permanent),
            KEY blocked_until (blocked_until)
        ) $charset;" );

        // ── 3. Whitelist ──────────────────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_whitelist (
            id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            type        VARCHAR(20)     NOT NULL DEFAULT 'ip',
            value       VARCHAR(255)    NOT NULL,
            label       VARCHAR(100)    NOT NULL DEFAULT '',
            created_by  BIGINT UNSIGNED NOT NULL DEFAULT 0,
            created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY type_value (type, value(50))
        ) $charset;" );

        // ── 4. Login Attempts ─────────────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_login_attempts (
            id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            ip            VARCHAR(45)     NOT NULL,
            username_hash VARCHAR(64)     NOT NULL DEFAULT '',
            attempt_count INT UNSIGNED    NOT NULL DEFAULT 1,
            last_attempt  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            locked_until  DATETIME        NULL,
            PRIMARY KEY (id),
            UNIQUE KEY ip (ip),
            KEY locked_until (locked_until),
            KEY last_attempt (last_attempt)
        ) $charset;" );

        // ── 5. Security Events ────────────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_events (
            id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            event_type   VARCHAR(50)     NOT NULL,
            severity     VARCHAR(10)     NOT NULL DEFAULT 'medium',
            ip           VARCHAR(45)     NOT NULL DEFAULT '',
            user_id      BIGINT UNSIGNED NOT NULL DEFAULT 0,
            url          TEXT            NOT NULL,
            method       VARCHAR(10)     NOT NULL DEFAULT '',
            rule_id      VARCHAR(40)     NOT NULL DEFAULT '',
            description  TEXT            NOT NULL,
            country      VARCHAR(2)      NOT NULL DEFAULT '',
            created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY event_type (event_type),
            KEY severity   (severity),
            KEY ip         (ip),
            KEY created_at (created_at)
        ) $charset;" );

        // ── 6. Audit Log ──────────────────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_audit_log (
            id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
            username    VARCHAR(60)     NOT NULL DEFAULT '',
            action      VARCHAR(80)     NOT NULL,
            object_type VARCHAR(40)     NOT NULL DEFAULT '',
            object_id   VARCHAR(80)     NOT NULL DEFAULT '',
            description TEXT            NOT NULL,
            ip          VARCHAR(45)     NOT NULL DEFAULT '',
            created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY user_id    (user_id),
            KEY action     (action),
            KEY created_at (created_at)
        ) $charset;" );

        // ── 7. Outbound Request Log ─────────────────────────────────────────
        dbDelta( "CREATE TABLE {$wpdb->prefix}aswp_outbound_log (
            id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            url           TEXT            NOT NULL,
            domain        VARCHAR(255)    NOT NULL DEFAULT '',
            method        VARCHAR(10)     NOT NULL DEFAULT 'GET',
            caller        VARCHAR(120)    NOT NULL DEFAULT '',
            status        VARCHAR(20)     NOT NULL DEFAULT 'allowed',
            blocked       TINYINT(1)      NOT NULL DEFAULT 0,
            response_code SMALLINT        NOT NULL DEFAULT 0,
            created_at    DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY domain     (domain(50)),
            KEY status     (status),
            KEY created_at (created_at)
        ) $charset;" );

        // Migrate old wp_options outbound log to table (one-time).
        $old_log = get_option( 'aswp_outbound_log' );
        if ( is_array( $old_log ) && ! empty( $old_log ) ) {
            foreach ( array_slice( $old_log, -100 ) as $entry ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
                $wpdb->insert(
                    $wpdb->prefix . 'aswp_outbound_log',
                    [
                        'url'           => $entry['url'] ?? '',
                        'domain'        => $entry['domain'] ?? '',
                        'method'        => $entry['method'] ?? 'GET',
                        'caller'        => $entry['caller'] ?? '',
                        'status'        => $entry['status'] ?? 'allowed',
                        'blocked'       => ! empty( $entry['blocked'] ) ? 1 : 0,
                        'response_code' => (int) ( $entry['response_code'] ?? 0 ),
                        'created_at'    => $entry['timestamp'] ?? current_time( 'mysql' ),
                    ],
                    [ '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s' ]
                );
            }
            delete_option( 'aswp_outbound_log' );
        }

        // Detect: is this a genuine first install or a reactivation/upgrade?
        $is_fresh = ( get_option( 'aswp_installed_at' ) === false );

        update_option( 'aswp_db_version', ASWP_DB_VERSION );
        if ( $is_fresh ) {
            update_option( 'aswp_installed_at', current_time( 'mysql' ) );
        }

        // ── Safety: prevent admin lockout ────────────────────────────────
        // On fresh install: clear auto-blocks and set WAF to log mode.
        // On reactivation: only unblock the activating admin's own IP.
        if ( $is_fresh ) {
            $wpdb->query(
                "DELETE FROM {$wpdb->prefix}aswp_blocked_ips WHERE rule_id != 'manual'"
            );
            update_option( 'aswp_waf_mode', 'log' );
        }

        // The three "safety net" actions below assume a real administrator just
        // clicked Activate. They are gated on $is_activation because install()
        // is also invoked from unauthenticated plugins_loaded hooks (see the
        // docblock) where the "current visitor" could be anyone - including
        // the attacker whose IP we just blocked.
        if ( $is_activation ) {
            // Always lift any active emergency lockdown on (re)activation.
            // Lockdown is a deliberate, short-lived incident-response action that
            // shows a site-wide maintenance page. If it ever gets stuck (e.g. the
            // unlock control was unreachable in older versions, or the option
            // survived a delete + reinstall), the only remaining recovery was to
            // leave the plugin deactivated. register_activation_hook only fires on
            // a manual (re)activation by an admin in the dashboard - a deliberate
            // act - so clearing it here guarantees a recoverable state without
            // affecting routine auto-updates.
            delete_option( 'aswp_lockdown_active' );

            // Same recovery guarantee for "Force Password Reset for All Users":
            // its global flag only self-cleared when the LAST flagged user reset
            // their password, so one abandoned account could pin every admin to
            // profile.php forever (and it survived reinstall). Clear it on
            // (re)activation too. The per-user aswp_require_password_reset meta is
            // harmless once the flag is off (enforce_password_reset() returns
            // early), and the Post-Breach "Cancel Forced Reset" action clears the
            // meta explicitly.
            delete_option( 'aswp_force_pw_reset_active' );

            // Always unblock the activating admin's own IP (safety net).
            // Both the connecting address and, behind a proxy or Cloudflare,
            // the visitor address the plugin works with: blocks are stored
            // under the second, so removing only the first freed the proxy.
            $activating_ips = [];
            if ( isset( $_SERVER['REMOTE_ADDR'] ) ) {
                $activating_ips[] = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
            }
            if ( class_exists( RequestLogger::class ) ) {
                $activating_ips[] = (string) RequestLogger::get_real_ip();
            }
            foreach ( array_unique( array_filter( $activating_ips ) ) as $activating_ip ) {
                $wpdb->delete(
                    $wpdb->prefix . 'aswp_blocked_ips',
                    [ 'ip' => $activating_ip ],
                    [ '%s' ]
                );
            }
        }

        // Default settings. These are all small scalars that the modules read
        // on nearly every request, so they MUST be autoloaded: with
        // autoload=no each distinct option costs its own SELECT per request
        // (~20-25 extra queries per page view on sites without a persistent
        // object cache). Large payloads (scan results, cached IP ranges) are
        // stored elsewhere with autoload=no; nothing in this list is large.
        $defaults = self::default_settings();
        foreach ( $defaults as $key => $value ) {
            if ( get_option( $key ) === false ) {
                add_option( $key, $value, '', true );
            }
        }

        // Key used to encrypt TOTP secrets at rest (see TwoFA::protect_secret).
        // Network-wide on multisite because wp_usermeta is shared across
        // subsites - a secret enrolled on one site must verify on every site.
        // Deliberately NOT derived from the wp-config salts: rotating salts
        // (a routine post-incident step, and something this plugin's own
        // Post-Breach page offers) must not brick every user's 2FA.
        if ( false === get_site_option( 'aswp_2fa_enc_key' ) ) {
            add_site_option( 'aswp_2fa_enc_key', bin2hex( random_bytes( 32 ) ) );
        }

        // Schedule cron jobs
        if ( ! wp_next_scheduled( 'aswp_cleanup_logs' ) ) {
            wp_schedule_event( time(), 'hourly', 'aswp_cleanup_logs' );
        }
        if ( ! wp_next_scheduled( 'aswp_update_blocked_counts' ) ) {
            wp_schedule_event( time(), 'aswp_5min', 'aswp_update_blocked_counts' );
        }
        if ( ! wp_next_scheduled( 'aswp_refresh_cloudflare_ips' ) ) {
            wp_schedule_event( time(), 'weekly', 'aswp_refresh_cloudflare_ips' );
        }
        if ( ! wp_next_scheduled( 'aswp_refresh_google_ips' ) ) {
            wp_schedule_event( time(), 'weekly', 'aswp_refresh_google_ips' );
        }
        if ( ! wp_next_scheduled( 'aswp_refresh_microsoft_ips' ) ) {
            wp_schedule_event( time(), 'weekly', 'aswp_refresh_microsoft_ips' );
        }
        if ( ! wp_next_scheduled( 'aswp_update_geoip_db' ) ) {
            wp_schedule_event( time(), 'weekly', 'aswp_update_geoip_db' );
        }
    }
    // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

    public static function deactivate(): void {
        wp_clear_scheduled_hook( 'aswp_cleanup_logs' );
        wp_clear_scheduled_hook( 'aswp_update_blocked_counts' );
        wp_clear_scheduled_hook( 'aswp_refresh_cloudflare_ips' );
        wp_clear_scheduled_hook( 'aswp_refresh_google_ips' );
        wp_clear_scheduled_hook( 'aswp_refresh_microsoft_ips' );
        wp_clear_scheduled_hook( 'aswp_update_geoip_db' );
        wp_clear_scheduled_hook( 'aswp_daily_digest' );
        // The malware scanner's hooks (removed in 1.1.49), in case the update's
        // one-time cleanup has not run on this site yet.
        wp_clear_scheduled_hook( 'aswp_run_scan_batch' );
        wp_clear_scheduled_hook( 'aswp_run_db_scan' );
        wp_clear_scheduled_hook( 'aswp_scheduled_scan' );
        // One-off alert summaries, scheduled with arguments: wp_clear_scheduled_hook()
        // only removes the no-argument variant, wp_unschedule_hook() removes them all.
        wp_unschedule_hook( 'aswp_notify_rollup' );

        // Drop the custom-login rewrite rule from the persisted rewrite_rules
        // option; otherwise the old secret slug keeps routing to a query var
        // nobody handles after the plugin is gone.
        //
        // The stored rules are deleted, not rebuilt here: WordPress rebuilds
        // them on the site's next request. Until 1.1.43 this called
        // flush_rewrite_rules(). On a network deactivation this method runs
        // inside switch_to_blog() for every site, where WordPress's rewrite
        // object still holds the MAIN site's permalink structure and post
        // types, so every subsite was given the main site's rules and its
        // posts returned 404 until Permalinks was saved again there.
        delete_option( 'rewrite_rules' );
    }

    public static function default_settings(): array {
        return [
            'aswp_log_enabled'            => true,
            'aswp_log_retention_days'     => 30,
            'aswp_log_exclude_assets'     => true,   // don't log CSS/JS/image requests
            'aswp_log_exclude_bots'       => false,
            'aswp_waf_enabled'            => true,
            'aswp_waf_mode'               => 'log',
            'aswp_waf_autoblock'          => true,
            'aswp_auto_block_duration'    => 3600,
            'aswp_block_response_code'    => 403,
            'aswp_waf_whitelist_logged_in'=> false,
            'aswp_login_max_attempts'     => 5,
            'aswp_login_lockout_1'        => 300,
            'aswp_login_lockout_2'        => 1800,
            'aswp_login_lockout_3'        => 86400,
            'aswp_block_author_enum'      => true,
            // Opt-in: enabling it rewrites public author-archive URLs, which
            // would break inbound links on an established site. Surfaced as
            // a one-click action on the Hardening page instead.
            'aswp_mask_author_slug'       => false,
            'aswp_block_xmlrpc'           => true,
            'aswp_block_rest_users'       => true,
            'aswp_hide_wp_version'        => true,
            'aswp_disable_file_editor'    => true,
            'aswp_block_php_uploads'      => true,
            'aswp_force_ssl_admin'        => false,
            'aswp_notify_email'           => get_option( 'admin_email', '' ),

            // Notifications - all channels are OPT-IN. Nothing is emailed
            // unless the admin explicitly enables it. Sending email out of the
            // box (and a daily digest in particular) flooded operators - most
            // painfully on multisite, where every subsite mailed its own
            // digest to admin_email every morning. Off by default now.
            'aswp_notify_email_enabled'   => false,
            'aswp_notify_severity'        => 'medium',
            'aswp_notify_webhook_enabled' => false,
            'aswp_webhook_url'            => '',
            'aswp_notify_slack_enabled'   => false,
            'aswp_slack_webhook_url'      => '',
            'aswp_notify_digest'          => false,

            // Honeypot
            'aswp_honeypot_enabled'       => false,
            'aswp_honeypot_link_enabled'  => true,
            'aswp_honeypot_fake_login'    => false,
            'aswp_honeypot_fake_login_slug' => 'wp-login-secure',
            'aswp_honeypot_comments'      => true,
            'aswp_honeypot_forms'         => false,

            // Rate limiter. 0 = use the built-in default for that category
            // (RateLimiter::DEFAULTS); listed here so ajax_save_settings()
            // accepts them - until 1.1.36 nothing in the UI could set them.
            'aswp_rate_limit_enabled'     => true,
            'aswp_rate_frontend_max'      => 0, 'aswp_rate_frontend_window'     => 0,
            'aswp_rate_login_max'         => 0, 'aswp_rate_login_window'        => 0,
            'aswp_rate_search_max'        => 0, 'aswp_rate_search_window'       => 0,
            'aswp_rate_feed_max'          => 0, 'aswp_rate_feed_window'         => 0,
            'aswp_rate_sitemap_max'       => 0, 'aswp_rate_sitemap_window'      => 0,
            'aswp_rate_rest_max'          => 0, 'aswp_rate_rest_window'         => 0,
            'aswp_rate_rest_unauth_max'   => 0, 'aswp_rate_rest_unauth_window'  => 0,
            'aswp_rate_woo_checkout_max'  => 0, 'aswp_rate_woo_checkout_window' => 0,
            'aswp_rate_xmlrpc_max'        => 0, 'aswp_rate_xmlrpc_window'       => 0,
            'aswp_rate_cron_max'          => 0, 'aswp_rate_cron_window'         => 0,

            // Security Headers
            'aswp_headers_enabled'        => true,
            'aswp_hsts_enabled'           => false,
            'aswp_hsts_max_age'           => 31536000,
            'aswp_hsts_subdomains'        => false,
            'aswp_hsts_preload'           => false,
            'aswp_xframe_enabled'         => true,
            'aswp_xframe_value'           => 'SAMEORIGIN',
            'aswp_xcontent_enabled'       => true,
            'aswp_referrer_enabled'       => true,
            'aswp_referrer_value'         => 'strict-origin-when-cross-origin',
            'aswp_permissions_enabled'    => false,
            'aswp_csp_enabled'            => false,
            'aswp_csp_mode'               => 'report-only',
            // CSP directives and Permissions-Policy features. The module has
            // read these keys since 1.0; the page only gained fields for them
            // in 1.1.36 (before that they were "configurable in the code").
            'aswp_csp_default_src'        => "'self'",
            'aswp_csp_script_src'         => "'self' 'unsafe-inline' 'unsafe-eval'",
            'aswp_csp_style_src'          => "'self' 'unsafe-inline'",
            'aswp_csp_img_src'            => "'self' data: https:",
            'aswp_csp_font_src'           => "'self' data: https://fonts.gstatic.com",
            'aswp_csp_connect_src'        => "'self'",
            'aswp_csp_media_src'          => "'self'",
            'aswp_csp_object_src'         => "'none'",
            'aswp_csp_frame_src'          => "'self'",
            'aswp_csp_frame_ancestors'    => "'self'",
            'aswp_csp_report_uri'         => '',
            'aswp_pp_geolocation'         => '()',
            'aswp_pp_microphone'          => '()',
            'aswp_pp_camera'              => '()',
            'aswp_pp_payment'             => '()',
            'aswp_pp_usb'                 => '()',
            'aswp_pp_accel'               => '()',
            'aswp_pp_gyroscope'           => '()',
            'aswp_pp_magneto'             => '()',
            'aswp_pp_fullscreen'          => '(self)',
            'aswp_pp_autoplay'            => '(self)',
            'aswp_pp_clipboard'           => '(self)',
            'aswp_remove_powered_by'      => true,
            'aswp_remove_server'          => false,
            'aswp_corp_enabled'           => false,
            'aswp_coop_enabled'           => false,

            // Auto-Updates
            'aswp_auto_update_plugins'    => false,
            'aswp_auto_update_themes'     => false,

            // Two-Factor Authentication
            'aswp_twofa_enabled'          => false,
            'aswp_twofa_required_roles'   => 'administrator',
            // Off: an emailed code would let the mailbox stand in for the phone.
            'aswp_twofa_email_backup'     => false,

            // Whitelist
            'aswp_whitelist_admin_grace'  => true,
            'aswp_cloudflare_integration' => false,
            'aswp_google_integration'     => false,
            'aswp_microsoft_integration'  => false,
            // Trusted reverse-proxy / load-balancer IPs - stored as a
            // newline/comma-separated string (see Settings page). Empty by
            // default so X-Forwarded-For is NEVER trusted unless the site
            // operator explicitly declares their proxy addresses.
            'aswp_trust_proxy_ips'        => '',

            // AI Crawlers
            'aswp_block_ai_crawlers'      => false,

            // REST API Policies
            'aswp_rest_policies_enabled'  => true,

            // Session Security
            'aswp_session_security_enabled' => true,
            'aswp_session_httponly'        => true,
            'aswp_session_secure'         => true,
            'aswp_session_samesite'       => 'Lax',
            'aswp_session_binding'        => true,
            // IP binding defaults OFF: it invalidates the session whenever the
            // client IP changes, which happens constantly on mobile networks,
            // CGNAT, VPNs, dynamic ISP IPs, and rotating IPv6 privacy addresses.
            // The result is admins being logged out "every few minutes" for a
            // marginal security gain (User-Agent binding below stays on and is
            // stable). Site owners on fixed IPs can turn it on in Session Security.
            'aswp_session_bind_ip'        => false,
            'aswp_session_bind_ua'        => true,
            'aswp_max_sessions'           => 3,
            'aswp_max_sessions_action'    => 'destroy_oldest',
            // Admins are exempt from session restrictions by default, and idle
            // timeout is OFF by default. Enforcing a 30-minute idle logout and
            // subjecting admins to session binding / concurrent-session limits
            // out of the box produced constant "logged out of wp-admin"
            // complaints for marginal benefit. Site owners can tighten both in
            // Session Security if their threat model calls for it.
            'aswp_session_exempt_admins'  => true,
            'aswp_session_idle_timeout'   => 0,

            // Outbound Monitor
            'aswp_outbound_monitor_enabled' => true,
            'aswp_outbound_mode'          => 'log',
            'aswp_outbound_block_private' => true,

            // Audit Logger
            'aswp_audit_log_enabled'      => true,

            // Cron Guard
            'aswp_cron_guard_enabled'     => true,
            'aswp_cron_rate_limit'        => 60,

            // Password Policy
            'aswp_password_policy_enabled'  => false,
            'aswp_password_min_length'      => 12,
            'aswp_password_require_upper'   => true,
            'aswp_password_require_lower'   => true,
            'aswp_password_require_number'  => true,
            'aswp_password_require_special' => false,
            'aswp_password_block_common'    => true,
            'aswp_passphrase_words'         => 4,
            'aswp_passphrase_separator'     => '-',

            // GeoIP
            'aswp_geoip_enabled'          => false,
            'aswp_maxmind_license_key'    => '',
            'aswp_geoip_auto_update'      => true,

            // Data management
            'aswp_delete_data_on_uninstall' => false,

            // Setup wizard
            'aswp_setup_complete'         => false,

            // Vulnerability Audit > Audit Settings: uploads folders that hold
            // PHP on purpose. The name is from the malware scanner (removed
            // in 1.1.49), kept so saved lists stay.
            'aswp_scan_uploads_php_allowed'  => '',

            // CAPTCHA on login / register / lost password
            'aswp_captcha_provider'       => 'off',  // off | recaptcha_v2 | recaptcha_v3 | turnstile
            'aswp_captcha_site_key'       => '',
            'aswp_captcha_secret_key'     => '',
            'aswp_captcha_v3_threshold'   => 0.5,
            'aswp_captcha_on_login'       => true,
            'aswp_captcha_on_register'    => true,
            'aswp_captcha_on_lostpassword'=> true,
            'aswp_captcha_theme'          => 'auto',
            // WooCommerce forms: off until switched on, so a store whose theme
            // replaced WooCommerce's templates is never surprised by them.
            'aswp_captcha_on_wc_login'        => false,
            'aswp_captcha_on_wc_register'     => false,
            'aswp_captcha_on_wc_lostpassword' => false,
        ];
    }

    /**
     * Atlant Recommended Settings - opinionated production-ready preset.
     *
     * These override the conservative defaults with more aggressive
     * security settings suitable for most WordPress sites.
     *
     * @return array<string, mixed>
     */
    public static function recommended_settings(): array {
        // Exactly what the wizard's confirmation lists, no more and no less.
        // Until 1.1.43 the preset also reset the session idle timeout, forced
        // the administrator exemption on and switched "Remove Server header"
        // on, none of which the confirmation mentioned; and it promised
        // "Content-Security-Policy in report-only mode" without setting the
        // mode, so a site that had once used Enforce got an enforcing policy.
        return [
            'aswp_waf_enabled'             => true,
            'aswp_waf_mode'                => 'tarpit',
            'aswp_honeypot_enabled'        => true,
            'aswp_password_policy_enabled' => true,
            'aswp_hsts_enabled'            => true,
            'aswp_csp_enabled'             => true,
            'aswp_csp_mode'                => 'report-only',
            'aswp_block_ai_crawlers'       => true,
        ];
    }

    /**
     * Per-crawler block rules for the recommended preset.
     *
     * IMPORTANT POLICY: this preset is the ONLY place in the plugin where
     * GPTBot / ClaudeBot / anthropic-ai / Google-Extended are blocked by
     * default. It is applied only when the site operator explicitly clicks
     * the "Apply recommended" button - that click is their consent. The
     * button label and the surrounding UI describe exactly what the
     * preset does.
     *
     * Out-of-the-box (no preset applied) the plugin allows EVERY AI
     * crawler. We refuse to silently default to blocking legitimate
     * vendor bots because the SEO/discoverability/UX cost of doing so
     * (when the site operator never asked) is much higher than the
     * scraping cost of allowing them.
     *
     * @return array<string, string>
     */
    public static function recommended_crawler_rules(): array {
        return [
            'gptbot'            => 'block',
            'chatgpt_user'      => 'block',
            'google_extended'   => 'block',
            'claudebot'         => 'block',
            'claude_web'        => 'block',
            'anthropic'         => 'block',
            'perplexitybot'     => 'block',
            'amazonbot'         => 'block',
            'applebot_extended' => 'block',
        ];
    }

    /**
     * Apply the recommended settings preset.
     *
     * Sets all recommended options, configures AI crawler blocking rules,
     * and whitelists the current admin IP.
     *
     * @return string[] List of options/actions applied.
     */
    public static function apply_recommended(): array {
        $applied = [];

        // 1. Apply scalar settings.
        foreach ( self::recommended_settings() as $key => $value ) {
            update_option( $key, $value );
            $applied[] = $key;
        }

        // 2. Apply AI crawler per-crawler rules (merge with existing).
        $current_rules = \FortressWP\modules\AICrawlers::get_crawler_rules();
        $recommended   = self::recommended_crawler_rules();
        $merged        = array_merge( $current_rules, $recommended );
        \FortressWP\modules\AICrawlers::save_crawler_rules( $merged );
        $applied[] = 'aswp_ai_crawler_rules';

        // 3. Whitelist current admin IP.
        $ip    = \FortressWP\RequestLogger::get_real_ip();
        $label = 'Recommended settings';
        \FortressWP\Whitelist::add( $ip, $label );
        $applied[] = 'whitelist_ip';

        return $applied;
    }
}

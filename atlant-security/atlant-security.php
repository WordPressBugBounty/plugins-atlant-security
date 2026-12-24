<?php
/**
 * Plugin Name: Atlant Security
 * Plugin URI:  https://atlantsecurity.com/learn/we-are-releasing-the-best-security-plugin-for-wordpress-in-existence/
 * Description: Enterprise-grade WordPress security by Atlant Security. WAF, brute-force protection, real-time visitor log, IP blocking, bot detection, 2FA, vulnerability audit and post-breach recovery.
 * Version:     1.1.51
 * Author:      Atlant Security
 * Author URI:  https://atlantsecurity.com
 * License:     GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: atlant-security
 * Domain Path: /languages
 * Requires at least: 6.0
 * Tested up to:      7.1
 * Requires PHP:      8.0
 *
 * @package FortressWP
 */

defined( 'ABSPATH' ) || exit;

// ─── Safe Mode ───────────────────────────────────────────────────────────────
// Add  define( 'ASWP_SAFE_MODE', true );  to wp-config.php to disable ALL
// blocking features: custom login URL, IP blocking, WAF, rate limiting, brute-
// force login lockouts, REST API policies, honeypot bans, CAPTCHA, lockdown.
// This is the emergency override if you get locked out of your site. Every
// blocking module checks ASWP_BLOCKING_DISABLED - if you add a new one, gate it.
//
// Add  define( 'ASWP_DISABLE_NOTIFICATIONS', true );  to silence ALL Atlant
// emails / webhooks / Slack across the whole install (every multisite subsite)
// from one place - useful when a network is sending more mail than you want.
if ( defined( 'ASWP_SAFE_MODE' ) && ASWP_SAFE_MODE ) {
    // Load just enough to render admin pages - but skip every blocking hook.
    define( 'ASWP_BLOCKING_DISABLED', true );
}

// ─── Constants ────────────────────────────────────────────────────────────────
define( 'ASWP_VERSION',   '1.1.51' );
define( 'ASWP_FILE',      __FILE__ );
define( 'ASWP_DIR',       plugin_dir_path( __FILE__ ) );
define( 'ASWP_URL',       plugin_dir_url( __FILE__ ) );
define( 'ASWP_SLUG',      'atlant-security' );
define( 'ASWP_DB_VERSION', 3 );

// ─── Cron intervals (registered at parse time on purpose) ────────────────────
// Installer::install() schedules events from the activation hook and from
// plugins_loaded priority 0 - both run BEFORE Plugin::boot() - and
// wp_schedule_event() silently returns false for an interval that is not
// registered yet. Registering here guarantees `aswp_5min` exists first;
// previously it was registered inside boot(), so aswp_update_blocked_counts
// was never actually scheduled on activation.
add_filter( 'cron_schedules', function ( array $schedules ): array { // phpcs:ignore WordPress.WP.CronInterval.CronSchedulesInterval -- 5 minutes is intentional for the blocked-count reconciliation
    if ( ! isset( $schedules['aswp_5min'] ) ) {
        $schedules['aswp_5min'] = [
            'interval' => 300,
            'display'  => 'Every 5 Minutes (Atlant Security)',
        ];
    }
    // Core has shipped `weekly` since 5.4; keep a fallback for exotic setups.
    if ( ! isset( $schedules['weekly'] ) ) {
        $schedules['weekly'] = [
            'interval' => WEEK_IN_SECONDS,
            'display'  => 'Once Weekly',
        ];
    }
    return $schedules;
} );

// ─── Atlant Security Branding ─────────────────────────────────────────────────
define( 'ASWP_BRAND_NAME',    'Atlant Security' );
define( 'ASWP_BRAND_URL',     'https://atlantsecurity.com' );
define( 'ASWP_BRAND_SUPPORT', 'https://wordpress.org/support/plugin/atlant-security/' ); // Support is on the WordPress.org forum only.
define( 'ASWP_BRAND_DOCS',    'https://atlantsecurity.com/learn/we-are-releasing-the-best-security-plugin-for-wordpress-in-existence/' );
define( 'ASWP_BRAND_LOGO',    ASWP_URL . 'admin/assets/img/atlant-logo.png' );

/**
 * Brand helpers - pass the constants through filters so the Enterprise
 * white-label add-on (and any other extension) can re-skin the admin UI
 * without forking the plugin. Each helper falls back to the default constant
 * if no filter has been registered.
 */
if ( ! function_exists( 'aswp_brand_name' ) ) {
    function aswp_brand_name(): string {
        return (string) apply_filters( 'aswp_brand_name', ASWP_BRAND_NAME );
    }
}
if ( ! function_exists( 'aswp_brand_logo_url' ) ) {
    function aswp_brand_logo_url(): string {
        return (string) apply_filters( 'aswp_brand_logo_url', ASWP_BRAND_LOGO );
    }
}
if ( ! function_exists( 'aswp_brand_support_url' ) ) {
    function aswp_brand_support_url(): string {
        return (string) apply_filters( 'aswp_brand_support_url', ASWP_BRAND_SUPPORT );
    }
}
if ( ! function_exists( 'aswp_brand_url' ) ) {
    function aswp_brand_url(): string {
        return (string) apply_filters( 'aswp_brand_url', ASWP_BRAND_URL );
    }
}

// ─── Autoloader ──────────────────────────────────────────────────────────────
spl_autoload_register( function ( $class ) {
    $prefix = 'FortressWP\\';
    if ( strpos( $class, $prefix ) !== 0 ) {
        return;
    }
    $relative = str_replace( '\\', DIRECTORY_SEPARATOR, substr( $class, strlen( $prefix ) ) );
    $file     = ASWP_DIR . 'includes/' . $relative . '.php';
    // Readable as well as present. Hosting malware scanners (Imunify360 by
    // default) disable a file they flag by setting its permissions to 000: it
    // still exists, and require_once of a file that cannot be read is a fatal
    // error, so until 1.1.46 one disabled module took the whole site down. The
    // class now simply does not exist: a module file is recorded by
    // Plugin::safe_require(), a core file by aswp_unreadable_core_files(), and
    // a notice names it.
    if ( is_file( $file ) && is_readable( $file ) ) {
        require_once $file;
    }
} );

// ─── Activation / Deactivation ───────────────────────────────────────────────
/**
 * Run $fn once per site. On a network-wide (de)activation WordPress only
 * fires the hook for the current site, so tables/options/cron for every other
 * subsite would otherwise be left to chance. Bounded to 500 sites; anything
 * beyond that is provisioned lazily by the DB-version upgrade hook below on
 * the subsite's own first page load.
 */
function aswp_for_each_site( callable $fn, bool $network_wide ): void {
    if ( $network_wide && is_multisite() && function_exists( 'get_sites' ) ) {
        foreach ( get_sites( [ 'fields' => 'ids', 'number' => 500 ] ) as $blog_id ) {
            switch_to_blog( (int) $blog_id );
            try {
                $fn();
            } finally {
                restore_current_blog();
            }
        }
        return;
    }
    $fn();
}

register_activation_hook( __FILE__, function ( $network_wide = false ) {
    require_once ASWP_DIR . 'includes/Installer.php';
    aswp_for_each_site( static function () {
        // TRUE = a real admin clicked Activate; unlocks the safety-net actions.
        FortressWP\Installer::install( true );
    }, (bool) $network_wide );

    // Send the admin who just clicked Activate to the Setup Wizard, once.
    // The wizard is where the current IP gets whitelisted, which is what stops
    // the firewall and lockout settings from ever locking the owner out, so
    // landing there on a fresh install matters more than for a typical plugin.
    //
    // Only a hint is recorded here: Admin::maybe_redirect_to_setup() decides
    // whether to act on it. An unguarded activation redirect hijacks bulk
    // activation (WordPress activates several plugins in one request) and can
    // fire for the wrong administrator, which is why the earlier attempt at
    // this was removed in 1.1.2 rather than fixed.
    //
    // Skipped on a network-wide activation: that happens in network admin,
    // where there is no single site to send anyone to. Those admins get the
    // notice on the plugins screen instead.
    if ( ! $network_wide && ! get_option( 'aswp_setup_complete' ) ) {
        set_transient( 'aswp_activation_redirect', get_current_user_id(), 60 );
    }
} );

register_deactivation_hook( __FILE__, function ( $network_wide = false ) {
    require_once ASWP_DIR . 'includes/Installer.php';
    aswp_for_each_site( static function () {
        // CRITICAL: Disable custom login URL FIRST - prevents lockout if session
        // expires between deactivation and reactivation.  The option is preserved
        // in the DB so it re-enables automatically on next activation.
        update_option( 'aswp_custom_login_enabled', false );

        // Also clear the two site-gating incident-response states so a
        // deactivated plugin can never leave the site stuck behind a maintenance
        // page or a forced-reset redirect. Both are re-assertable from the
        // Post-Breach page if still needed.
        delete_option( 'aswp_lockdown_active' );
        delete_option( 'aswp_force_pw_reset_active' );

        FortressWP\Installer::deactivate();
    }, (bool) $network_wide );
} );

// Provision a subsite created AFTER network activation (tables, defaults, cron).
add_action( 'wp_initialize_site', function ( $new_site ) {
    if ( ! is_multisite() || ! is_object( $new_site ) || empty( $new_site->blog_id ) ) {
        return;
    }
    if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    if ( ! is_plugin_active_for_network( plugin_basename( __FILE__ ) ) ) {
        return;
    }
    switch_to_blog( (int) $new_site->blog_id );
    try {
        require_once ASWP_DIR . 'includes/Installer.php';
        FortressWP\Installer::install();
    } finally {
        restore_current_blog();
    }
}, 20 );

// ─── One-time: retire the surprise "on by default" daily digest ──────────────
// The Daily Digest (and email alerts) used to default ON, so upgrades kept
// mailing a morning summary nobody opted into - worst on multisite, where every
// subsite mailed its own. Turn the digest OFF once per site so operators don't
// have to edit wp-config or visit every subsite. This runs automatically on the
// next load after the plugin files update, and independently per subsite on
// multisite (options are per-site). Admins who actually want the digest just
// flip it back on with one toggle. Only the noisy digest is touched; per-event
// security alerts (severity-gated + deduped) are left alone.
add_action( 'plugins_loaded', function () {
    if ( get_option( 'aswp_notif_optout_migrated' ) ) {
        return;
    }
    if ( get_option( 'aswp_notify_digest' ) ) {
        update_option( 'aswp_notify_digest', false );
        // Drop the scheduled digest cron immediately so no more mail goes out.
        $ts = wp_next_scheduled( 'aswp_daily_digest' );
        if ( $ts ) {
            wp_unschedule_event( $ts, 'aswp_daily_digest' );
        }
    }
    update_option( 'aswp_notif_optout_migrated', 1, false );
}, 20 );

// ─── Migrate fwwp_ → aswp_ (runs before boot, skips when no old tables left) ─
add_action( 'plugins_loaded', function () {
    global $wpdb;

    // Once the sweep has confirmed there is nothing left to migrate we remember
    // that. Without this flag the 6 information_schema probes + 1 wp_options
    // LIKE scan below ran on EVERY request of every site, forever - including
    // sites that never had the old prefix.
    if ( get_option( 'aswp_fwwp_migrated' ) ) {
        return;
    }

    // Check if ANY old fwwp_ table still exists.
    $old_tables = [
        'visitor_log', 'blocked_ips', 'whitelist',
        'login_attempts', 'events', 'audit_log',
    ];

    $any_old = false;
    foreach ( $old_tables as $t ) {
        $old = $wpdb->prefix . 'fwwp_' . $t;
        // Use information_schema for a reliable existence check (no LIKE wildcards).
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin migration query
        $found = $wpdb->get_var( $wpdb->prepare(
            "SELECT TABLE_NAME FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
            $old
        ) );
        if ( $found ) {
            $any_old = true;
            break;
        }
    }

    // Also check if options still need migrating.
    // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- one-time migration queries using WP table name constants
    $old_opts = (int) $wpdb->get_var(
        "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'fwwp\_%'"
    );

    if ( ! $any_old && ! $old_opts ) {
        update_option( 'aswp_fwwp_migrated', 1, true );
        return; // nothing to migrate - and never look again
    }

    // ── 1. Migrate options/transients/meta FIRST (before install sets defaults). ──
    //    Step A: Delete stale fwwp_* options where an aswp_* version already exists
    //            (from a prior Installer::install() that set defaults).
    //    Step B: Rename the remaining fwwp_* options (no conflicts now).
    if ( $old_opts ) {
        // A. Remove old options that would cause duplicate-key on rename
        $wpdb->query(
            "DELETE old FROM {$wpdb->options} AS old
             INNER JOIN {$wpdb->options} AS new_opt
                ON new_opt.option_name = CONCAT('aswp_', SUBSTRING(old.option_name, 6))
             WHERE old.option_name LIKE 'fwwp\_%'"
        );
        // B. Rename remaining fwwp_* options (safe - no duplicates)
        $wpdb->query(
            "UPDATE {$wpdb->options}
             SET option_name = CONCAT('aswp_', SUBSTRING(option_name, 6))
             WHERE option_name LIKE 'fwwp\_%'"
        );
        // Transients
        $wpdb->query(
            "DELETE old FROM {$wpdb->options} AS old
             INNER JOIN {$wpdb->options} AS new_opt
                ON new_opt.option_name = REPLACE(old.option_name, '_transient_fwwp_', '_transient_aswp_')
             WHERE old.option_name LIKE '\\_transient\\_fwwp\\_%'"
        );
        $wpdb->query(
            "UPDATE {$wpdb->options}
             SET option_name = REPLACE(option_name, '_transient_fwwp_', '_transient_aswp_')
             WHERE option_name LIKE '\\_transient\\_fwwp\\_%'"
        );
        $wpdb->query(
            "DELETE old FROM {$wpdb->options} AS old
             INNER JOIN {$wpdb->options} AS new_opt
                ON new_opt.option_name = REPLACE(old.option_name, '_transient_timeout_fwwp_', '_transient_timeout_aswp_')
             WHERE old.option_name LIKE '\\_transient\\_timeout\\_fwwp\\_%'"
        );
        $wpdb->query(
            "UPDATE {$wpdb->options}
             SET option_name = REPLACE(option_name, '_transient_timeout_fwwp_', '_transient_timeout_aswp_')
             WHERE option_name LIKE '\\_transient\\_timeout\\_fwwp\\_%'"
        );
        $wpdb->query(
            "DELETE old FROM {$wpdb->options} AS old
             INNER JOIN {$wpdb->options} AS new_opt
                ON new_opt.option_name = REPLACE(old.option_name, '_site_transient_fwwp_', '_site_transient_aswp_')
             WHERE old.option_name LIKE '\\_site\\_transient\\_fwwp\\_%'"
        );
        $wpdb->query(
            "UPDATE {$wpdb->options}
             SET option_name = REPLACE(option_name, '_site_transient_fwwp_', '_site_transient_aswp_')
             WHERE option_name LIKE '\\_site\\_transient\\_fwwp\\_%'"
        );
        // User meta
        $wpdb->query(
            "DELETE old FROM {$wpdb->usermeta} AS old
             INNER JOIN {$wpdb->usermeta} AS new_meta
                ON new_meta.user_id = old.user_id
               AND new_meta.meta_key = CONCAT('aswp_', SUBSTRING(old.meta_key, 6))
             WHERE old.meta_key LIKE 'fwwp\_%'"
        );
        $wpdb->query(
            "UPDATE {$wpdb->usermeta}
             SET meta_key = CONCAT('aswp_', SUBSTRING(meta_key, 6))
             WHERE meta_key LIKE 'fwwp\_%'"
        );
    }
    // phpcs:enable

    // ── 2. Ensure new aswp_ tables exist (dbDelta is idempotent). ────────
    //    Now that options are renamed, install() will see existing settings
    //    and won't overwrite them with defaults.
    require_once ASWP_DIR . 'includes/Installer.php';
    FortressWP\Installer::install();

    // ── 3. Copy data from old tables into new ones. ──────────────────────
    foreach ( $old_tables as $t ) {
        $old = $wpdb->prefix . 'fwwp_' . $t;
        $new = $wpdb->prefix . 'aswp_' . $t;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin migration query
        $old_exists = $wpdb->get_var( $wpdb->prepare(
            "SELECT TABLE_NAME FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
            $old
        ) );

        if ( ! $old_exists ) {
            continue;
        }

        $old_count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `{$old}`" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $new_count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `{$new}`" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

        // Only copy if old table has data and new table is empty.
        if ( $old_count > 0 && $new_count === 0 ) {
            $wpdb->query( "INSERT INTO `{$new}` SELECT * FROM `{$old}`" ); // phpcs:ignore
        }

        // Drop old table regardless (data is now in new table or was empty).
        $wpdb->query( "DROP TABLE IF EXISTS `{$old}`" ); // phpcs:ignore
    }

    update_option( 'aswp_fwwp_migrated', 1, true );
}, 0 ); // priority 0 = before boot at priority 1

// ─── One-time: autoload the small per-request settings ───────────────────────
// Installer used to seed every default with autoload=no. The modules read
// ~20-25 of those tiny scalars on every page view, and without a persistent
// object cache each non-autoloaded option is its own SELECT. Flip them to
// autoload=yes once; large payloads (scan results, cached IP ranges) are not
// in default_settings() and stay non-autoloaded.
add_action( 'plugins_loaded', function () {
    if ( get_option( 'aswp_autoload_v1' ) || aswp_unreadable_core_files() ) {
        return;
    }
    require_once ASWP_DIR . 'includes/Installer.php';
    $keys = array_keys( FortressWP\Installer::default_settings() );

    if ( function_exists( 'wp_set_option_autoload_values' ) ) { // WP 6.4+
        wp_set_option_autoload_values( array_fill_keys( $keys, true ) );
    } else {
        global $wpdb;
        $placeholders = implode( ',', array_fill( 0, count( $keys ), '%s' ) );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- one-time migration; $placeholders is generated from array_fill('%s')
        $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->options} SET autoload = 'yes' WHERE autoload = 'no' AND option_name IN ($placeholders)",
            ...$keys
        ) );
        wp_cache_delete( 'alloptions', 'options' );
        foreach ( $keys as $k ) {
            wp_cache_delete( $k, 'options' );
        }
    }
    update_option( 'aswp_autoload_v1', 1, true );
}, 0 );

// ─── Whitelisted ranges flag (1.1.51) ────────────────────────────────────────
// Whitelist::is_allowed() reads ranges only while aswp_whitelist_has_ranges
// is set. It is created here once, autoloaded, so that a site without ranges
// does not ask the database for a missing option on every request.
add_action( 'plugins_loaded', function () {
    if ( false !== get_option( 'aswp_whitelist_has_ranges' ) || aswp_unreadable_core_files() ) {
        return;
    }
    if ( class_exists( 'FortressWP\\Whitelist' ) ) {
        FortressWP\Whitelist::refresh_ranges();
    }
}, 0 );

// ─── Ensure compound indexes exist (runs once, stores flag) ──────────────────
add_action( 'plugins_loaded', function () {
    if ( get_option( 'aswp_indexes_v2' ) ) {
        return; // already added
    }
    global $wpdb;
    $tbl = $wpdb->prefix . 'aswp_visitor_log';

    // Check if table exists before altering
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin migration query
    $exists = $wpdb->get_var( $wpdb->prepare(
        "SELECT TABLE_NAME FROM information_schema.TABLES
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
        $tbl
    ) );
    if ( ! $exists ) {
        return;
    }

    // Suppress errors: ALTER TABLE fails with "Duplicate key name" if indexes
    // already exist. Without suppression the SQL error text corrupts AJAX JSON.
    $suppress = $wpdb->suppress_errors( true );
    $wpdb->query( "ALTER TABLE `{$tbl}` ADD INDEX idx_created_ip (created_at, ip)" ); // phpcs:ignore
    $wpdb->query( "ALTER TABLE `{$tbl}` ADD INDEX idx_post_created (post_id, created_at)" ); // phpcs:ignore
    $wpdb->suppress_errors( $suppress );

    update_option( 'aswp_indexes_v2', true, true );
}, 0 );

// ─── Auto-upgrade: run install() when DB version changes ─────────────────────
add_action( 'plugins_loaded', function () {
    $stored = (int) get_option( 'aswp_db_version', 0 );
    if ( $stored < ASWP_DB_VERSION && ! aswp_unreadable_core_files() ) {
        require_once ASWP_DIR . 'includes/Installer.php';
        FortressWP\Installer::install();
    }
}, 0 );

// ─── One-time: remove request text the firewall stored before 1.1.43 ─────────
// Until 1.1.43 a firewall match wrote the first 200 characters of the matching
// form field, request body or cookie into the events table, in every mode
// including Log Only. For a login or checkout form that could be a password,
// for a cookie a session token. The rule and the address stay in the record;
// the stored text goes. Matches in the URL, user agent and referrer are kept:
// they are what an attack looks like and hold no secrets of the visitor's.
// Runs once per site, on the first load after the update.
add_action( 'plugins_loaded', function () {
    if ( get_option( 'aswp_waf_payloads_redacted' ) ) {
        return;
    }
    global $wpdb;
    $table    = $wpdb->prefix . 'aswp_events';
    $suppress = $wpdb->suppress_errors( true ); // the table may not exist yet on a half-finished install
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- one-time migration on the plugin's own table; no user input
    $done = $wpdb->query(
        "UPDATE `{$table}`
            SET description = CONCAT( SUBSTRING_INDEX( description, ' Payload: ', 1 ), ' (The stored request text was removed by the 1.1.43 update.)' )
          WHERE event_type IN ( 'waf_match', 'waf_block' )
            AND ( description LIKE 'WAF: % matched in post field. Payload: %'
               OR description LIKE 'WAF: % matched in body field. Payload: %'
               OR description LIKE 'WAF: % matched in cookie field. Payload: %' )"
    );
    $wpdb->suppress_errors( $suppress );
    // Remembered only when the query ran. If the table is not there yet (the
    // installer has not run on this site), the next load tries again.
    if ( false !== $done ) {
        update_option( 'aswp_waf_payloads_redacted', 1, true );
    }
}, 0 );

// ─── One-time: remove what the malware scanner left behind (1.1.49) ──────────
// The scanner was removed in 1.1.49. Its scheduled scans would otherwise stay
// in WP-Cron for ever, calling a hook nobody answers, and its findings and
// file lists (large, some of them hundreds of kilobytes) would stay in the
// options table. Kept on purpose: the list of quarantined files and the
// folder that holds them (the Post-Breach page can still restore them), and
// the uploads folder list (aswp_scan_uploads_php_allowed), which the
// Vulnerability Audit uses. Uninstall removes everything as before.
// Runs once per site, on the first load after the update.
add_action( 'plugins_loaded', function () {
    if ( get_option( 'aswp_scanner_removed' ) ) {
        return;
    }
    foreach ( [ 'aswp_scheduled_scan', 'aswp_run_scan_batch', 'aswp_run_db_scan' ] as $hook ) {
        wp_unschedule_hook( $hook );
    }
    foreach ( [
        'aswp_scan_state', 'aswp_scan_findings', 'aswp_scan_db_results', 'aswp_scan_db_seen',
        'aswp_scan_cursor', 'aswp_scan_files_list', 'aswp_scan_batch_lock', 'aswp_scan_ignored',
        'aswp_last_scan_completed', 'aswp_last_db_scan', 'aswp_last_scheduled_scan', 'aswp_known_admin_ids',
        'aswp_scan_core', 'aswp_scan_plugins', 'aswp_scan_themes', 'aswp_scan_uploads',
        'aswp_scan_files_per_batch', 'aswp_scan_schedule',
        'aswp_scan_use_core_checksums', 'aswp_scan_use_plugin_checksums',
    ] as $option ) {
        delete_option( $option );
    }
    global $wpdb;
    // The file list was stored in numbered chunks, and WordPress.org plugin
    // checksums were cached one transient per plugin version.
    foreach ( [ 'aswp_scan_files_list_', '_transient_aswp_plugin_sums_', '_transient_timeout_aswp_plugin_sums_' ] as $prefix ) {
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time cleanup of the plugin's own options
        $names = $wpdb->get_col( $wpdb->prepare(
            "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s",
            $wpdb->esc_like( $prefix ) . '%'
        ) );
        foreach ( (array) $names as $name ) {
            delete_option( (string) $name );
        }
    }
    update_option( 'aswp_scanner_removed', 1, true );
}, 0 );

// ─── Boot ─────────────────────────────────────────────────────────────────────
/**
 * Core files that modules use on every request without checking they exist.
 * If the server will not let WordPress read one of them (a hosting malware
 * scanner sets a file it flags to permissions 000), the plugin does not start
 * at all, and says so, rather than end every page in a critical error
 * (1.1.46). A module file is handled by Plugin::safe_require() instead: only
 * the features that need it are switched off.
 *
 * @return string[] the unreadable ones ('' path list when all can be read)
 */
function aswp_unreadable_core_files(): array {
    static $bad = null;
    if ( null === $bad ) {
        $bad = [];
        foreach ( [ 'includes/Plugin.php', 'includes/RequestLogger.php', 'includes/SettingsSpec.php', 'includes/Installer.php' ] as $rel ) {
            if ( ! is_file( ASWP_DIR . $rel ) || ! is_readable( ASWP_DIR . $rel ) ) {
                $bad[] = $rel;
            }
        }
    }
    return $bad;
}

add_action( 'plugins_loaded', function () {
    $bad = aswp_unreadable_core_files();
    if ( $bad ) {
        error_log( '[Atlant Security] cannot load ' . implode( ', ', $bad ) . ' (missing or unreadable): plugin not started' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- nothing else is running to report it
        $notice = function () use ( $bad ) {
            if ( ! current_user_can( 'manage_options' ) ) {
                return;
            }
            $folder = basename( rtrim( ASWP_DIR, '/\\' ) );
            $files  = implode( ', ', array_map( static fn( $r ) => $folder . '/' . $r, $bad ) );
            echo '<div class="notice notice-error"><p><strong>' . esc_html( 'Atlant Security is not running:' ) . '</strong> '
                . esc_html( 'WordPress cannot load ' . $files . '. Hosting malware scanners such as Imunify360 disable a file they flag by setting its permissions to 000. Do not simply set it back to 644: if the host found a real infection, that would switch it back on. Replace the plugin\'s files with a clean copy from WordPress.org (upload the zip again with "Replace current with uploaded", or replace the folder over SFTP). Settings are kept.' )
                . '</p></div>';
        };
        add_action( 'admin_notices', $notice );
        add_action( 'network_admin_notices', $notice );
        return;
    }
    require_once ASWP_DIR . 'includes/Plugin.php';
    FortressWP\Plugin::get_instance()->boot();
}, 1 );

// ─── Refuse blocked IPs before anything else runs ─────────────────────────────
// Priority 0, and registered here at file load, so it runs ahead of every
// module's own init callbacks (the firewall is also on init 0 but registers
// later, during boot). It does not depend on visitor logging being on.
add_action( 'init', function () {
    if ( aswp_unreadable_core_files() ) { // the plugin is not running (see above)
        return;
    }
    FortressWP\RequestLogger::enforce_block();
}, 0 );

// ─── Log the current request as early as possible ─────────────────────────────
// We log on init (priority 1) so we capture even failed auth attempts.
add_action( 'init', function () {
    if ( aswp_unreadable_core_files() ) {
        return;
    }
    FortressWP\RequestLogger::log_current_request();
}, 1 );

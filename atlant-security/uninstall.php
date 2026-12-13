<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- uninstall script local variables
/**
 * Atlant Security - Uninstall Handler
 *
 * Fired when the plugin is deleted (not deactivated) via the WordPress admin.
 * Only removes data if the user has explicitly enabled "Delete data on uninstall"
 * in Settings. This prevents accidental data loss when updating via delete + reinstall.
 *
 * On multisite WordPress runs this file ONCE (for the main site), so every
 * subsite is visited explicitly below - each subsite's own opt-in decides
 * whether its OWN data is removed (aswp_uninstall_current_site()).
 *
 * Data the whole network shares (aswp_uninstall_shared_data(): user meta with
 * every user's 2FA secret and recovery codes, the 2FA encryption key, the
 * quarantine and wp-config backup folders) is removed only when every site
 * that holds plugin data opted in. Until 1.1.43 one subsite's opt-in removed
 * it for all sites, although the others had chosen to keep their data. "Every
 * site" and not "the main site", because keeping can be put right later and
 * deleting cannot: a site that kept its settings (for example "administrators
 * must use 2FA") needs its users' 2FA secrets and the key that decrypts them
 * to still be there after a reinstall.
 *
 * @package FortressWP
 */

// Exit if not called by WordPress uninstall process.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

/**
 * Remove what belongs to the CURRENT site only, if that site opted in: its
 * tables, options, transients, scheduled tasks and its own uploads folders.
 */
function aswp_uninstall_current_site(): void {
    // ── Guard: only delete data if the user opted in ────────────────────────
    // Default is OFF - data is preserved on plugin deletion so users can safely
    // delete → reinstall without losing settings, visitor logs, or blocked IPs.
    if ( ! get_option( 'aswp_delete_data_on_uninstall', false ) ) {
        return;
    }

    global $wpdb;

    // ── 1. Drop custom database tables ──────────────────────────────────────
    $tables = [
        $wpdb->prefix . 'aswp_visitor_log',
        $wpdb->prefix . 'aswp_blocked_ips',
        $wpdb->prefix . 'aswp_whitelist',
        $wpdb->prefix . 'aswp_login_attempts',
        $wpdb->prefix . 'aswp_events',
        $wpdb->prefix . 'aswp_audit_log',
        $wpdb->prefix . 'aswp_outbound_log',
    ];

    foreach ( $tables as $table ) {
        $wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- dropping plugin tables on uninstall
    }

    // Also drop old fwwp_ tables if migration never ran
    $old_tables = [
        $wpdb->prefix . 'fwwp_visitor_log',
        $wpdb->prefix . 'fwwp_blocked_ips',
        $wpdb->prefix . 'fwwp_whitelist',
        $wpdb->prefix . 'fwwp_login_attempts',
        $wpdb->prefix . 'fwwp_events',
        $wpdb->prefix . 'fwwp_audit_log',
    ];

    foreach ( $old_tables as $table ) {
        $wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- dropping plugin tables on uninstall
    }

    // ── 2. Delete all plugin options (both old and new prefixes) ────────────
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'aswp\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'fwwp\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

    // ── 3. Delete all plugin transients (both old fwwp_ and new aswp_ prefixes) ─
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_aswp\_%'" );         // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_timeout_aswp\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_site_transient_aswp\_%'" );    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    // Clean up any leftover old-prefix transients
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_fwwp\_%'" );         // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_transient_timeout_fwwp\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '_site_transient_fwwp\_%'" );    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

    // ── 4. User meta is shared by the whole network: see aswp_uninstall_shared_data().

    // ── 5. Clear scheduled cron hooks ───────────────────────────────────────
    $cron_hooks = [
        'aswp_cleanup_logs',
        'aswp_update_blocked_counts',
        'aswp_run_scan_batch',
        'aswp_run_db_scan',
        'aswp_scheduled_scan',
        'aswp_daily_digest',
        'aswp_refresh_cloudflare_ips',
        'aswp_refresh_google_ips',
        'aswp_refresh_microsoft_ips',
        'aswp_update_geoip_db',
    ];

    foreach ( $cron_hooks as $hook ) {
        wp_clear_scheduled_hook( $hook );
    }
    // Scheduled with arguments, so removed by hook name.
    wp_unschedule_hook( 'aswp_notify_rollup' );

    // ── 6. Remove this site's own folders in its uploads directory ──────────
    // Use WP_Filesystem for directory removal (required by WordPress coding standards).
    require_once ABSPATH . 'wp-admin/includes/file.php';
    WP_Filesystem();
    global $wp_filesystem;

    $uploads_base = wp_upload_dir()['basedir'];

    $dirs_to_purge = [
        // LEGACY quarantine (uploads/aswp-quarantine/, used by versions <= 1.1.6
        // - the malware scanner, removed in 1.1.49, later moved it out of uploads).
        $uploads_base . '/aswp-quarantine/',
        // GeoIP database directories.
        $uploads_base . '/aswp-geoip/',
        $uploads_base . '/fwwp-geoip/',
    ];

    foreach ( $dirs_to_purge as $dir ) {
        if ( $wp_filesystem && $wp_filesystem->is_dir( $dir ) ) {
            $wp_filesystem->delete( $dir, true );
        }
    }
}

/**
 * Remove what is shared by every site of the installation. On a single site
 * this runs whenever the site opted in; on multisite only when every site
 * that holds plugin data did (see the file header).
 */
function aswp_uninstall_shared_data(): void {
    global $wpdb;

    // ── 4. Delete user meta (wp_usermeta is one table for the whole network) ─
    $wpdb->query( "DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE 'aswp\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared

    // The key that decrypts the 2FA secrets just deleted (a network option).
    delete_site_option( 'aswp_2fa_enc_key' );
    // Old author URLs of accounts that belong to several sites (1.1.46).
    delete_site_option( 'aswp_author_slug_retired_network' );

    // ── 6a. Folders outside any one site's uploads directory ────────────────
    require_once ABSPATH . 'wp-admin/includes/file.php';
    WP_Filesystem();
    global $wp_filesystem;

    $uploads_base = wp_upload_dir()['basedir'];

    $dirs_to_purge = [
        // Quarantine (WP_CONTENT_DIR/aswp-quarantine/, one folder for all sites).
        trailingslashit( WP_CONTENT_DIR ) . 'aswp-quarantine/',
        // Config-rotation backup directories.
        rtrim( dirname( ABSPATH ), DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR . 'aswp-config-backups',
        trailingslashit( WP_CONTENT_DIR ) . 'aswp-config-backups',
    ];

    foreach ( $dirs_to_purge as $dir ) {
        if ( $wp_filesystem && $wp_filesystem->is_dir( $dir ) ) {
            $wp_filesystem->delete( $dir, true );
        }
    }

    // ── 6b. Take our block out of wp-content/uploads/.htaccess ──────────────
    // One file at the top of uploads, protecting every site's uploads.
    // Written by "Block PHP in Uploads" (UploadsGuard). Anything else in the
    // file is kept; the file is removed only when nothing else is left.
    $aswp_uploads_root = preg_replace( '#[\\\\/]sites[\\\\/]\d+$#', '', wp_normalize_path( (string) $uploads_base ) );
    $aswp_htaccess     = trailingslashit( (string) $aswp_uploads_root ) . '.htaccess';
    if ( is_file( $aswp_htaccess ) && is_writable( $aswp_htaccess ) ) {
        $aswp_kept = preg_replace( '/\R?# BEGIN Atlant Security\R.*?# END Atlant Security\R?/s', '', (string) file_get_contents( $aswp_htaccess ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local .htaccess
        if ( is_string( $aswp_kept ) ) {
            if ( '' === trim( $aswp_kept ) ) {
                @unlink( $aswp_htaccess ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedFunctions.unlink_unlink -- removing a file this plugin created
            } else {
                file_put_contents( $aswp_htaccess, trim( $aswp_kept ) . "\n", LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- restoring the pre-plugin .htaccess
            }
        }
    }
}

/**
 * Old key-rotation backups left in the web root. Not data anyone chose to
 * keep, so on multisite this runs as soon as ANY site opted in (as it did
 * before 1.1.43), not only when all of them did.
 */
function aswp_uninstall_stale_config_backups(): void {
    // ── 7. Sweep up legacy wp-config backup files in the WP root ────────────
    // Versions <= 1.1.6 wrote `wp-config.php.aswp-backup-YYYYMMDD-HHMMSS` next to
    // wp-config.php itself - directly HTTP-accessible on Apache hosts. These
    // must be deleted on uninstall: leaving them behind leaks the OLD plaintext
    // secret keys to anyone who can guess the filename.
    foreach ( [ ABSPATH, dirname( ABSPATH ) . DIRECTORY_SEPARATOR ] as $hunt_dir ) {
        foreach ( (array) glob( $hunt_dir . 'wp-config.php.aswp-backup-*' ) as $stale ) {
            if ( is_file( $stale ) ) {
                // Best-effort delete - we don't surface errors here because
                // uninstall handlers run with admin privileges already.
                @unlink( $stale ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedFunctions.unlink_unlink -- defensive cleanup of stale backup files
            }
        }
    }
}

if ( is_multisite() && function_exists( 'get_sites' ) ) {
    $aswp_site_limit = 10000;
    $aswp_site_ids   = get_sites( [ 'fields' => 'ids', 'number' => $aswp_site_limit ] );
    $aswp_sites_data = 0; // sites that hold plugin data
    $aswp_sites_keep = 0; // of those, sites that did not ask for it to be deleted
    $aswp_any_opted  = false;
    foreach ( $aswp_site_ids as $aswp_blog_id ) {
        switch_to_blog( (int) $aswp_blog_id );
        if ( get_option( 'aswp_delete_data_on_uninstall', false ) ) {
            $aswp_sites_data++;
            $aswp_any_opted = true;
        } elseif ( false !== get_option( 'aswp_installed_at' ) || false !== get_option( 'aswp_db_version' ) ) {
            // The plugin ran on this site and the site keeps its data. A site
            // the plugin was never active on has neither option and no say.
            $aswp_sites_data++;
            $aswp_sites_keep++;
        }
        aswp_uninstall_current_site();
        restore_current_blog();
    }
    // Shared data goes only when no site keeps its data. A network with more
    // sites than were visited is treated as "some site may keep its data".
    if ( $aswp_sites_data > 0 && 0 === $aswp_sites_keep && count( $aswp_site_ids ) < $aswp_site_limit ) {
        aswp_uninstall_shared_data();
    }
    if ( $aswp_any_opted ) {
        aswp_uninstall_stale_config_backups();
    }
} else {
    // Read before the site's options are deleted.
    $aswp_opted_in = (bool) get_option( 'aswp_delete_data_on_uninstall', false );
    aswp_uninstall_current_site();
    if ( $aswp_opted_in ) {
        aswp_uninstall_shared_data();
        aswp_uninstall_stale_config_backups();
    }
}

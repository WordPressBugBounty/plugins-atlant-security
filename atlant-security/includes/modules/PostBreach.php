<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Post-Breach Recovery
 * 11 emergency actions for responding to a compromise.
 * Every action is logged to the audit trail.
 */
class PostBreach {

    /**
     * Actions that reach beyond the site they are started from: they write
     * wp-config.php, replace WordPress or plugin files, or switch plugins on
     * and off. On a multisite network only a network administrator (super
     * admin) may run them. Until 1.1.43 every action needed only
     * `manage_options`, which the administrator of any one subsite has, so a
     * subsite administrator could rewrite the whole network's secret keys or
     * reinstall its core and plugins.
     */
    private const NETWORK_ACTIONS = [
        'rotate_secret_keys',
        'forget_rotated_keys',
        'reinstall_core',
        'reinstall_plugins',
        'disable_plugins',
        'restore_plugins',
    ];

    /**
     * Value of `aswp_force_pw_reset_active` for a reset started by 1.1.43 or
     * later: flagged users get a new password through the emailed reset link
     * only. Any other true value is a reset started by an older version, which
     * keeps working as it did then, see enforce_password_reset().
     */
    private const RESET_BY_EMAIL = 2;

    private const RESET_NOTICE     = 'An administrator requires you to set a new password. Enter your username or email to receive a reset link.';
    private const RESET_API_NOTICE = 'An administrator requires this account to set a new password. Use "Lost your password?" on the login page to receive a reset link.';

    /** Whether the current user may run a Post-Breach action (see NETWORK_ACTIONS). */
    public static function can_run( string $action ): bool {
        if ( ! current_user_can( 'manage_options' ) ) {
            return false;
        }
        if ( is_multisite() && in_array( $action, self::NETWORK_ACTIONS, true ) ) {
            return current_user_can( 'manage_network' );
        }
        return true;
    }

    /**
     * The accounts a site-wide account action applies to: the users of this
     * site. On a multisite network a site administrator who is not a super
     * admin does not get to end super admins' sessions, flag their passwords
     * or delete their application passwords: those accounts belong to the
     * network, not to the one site.
     *
     * @return int[]
     */
    private static function target_user_ids(): array {
        $ids = array_map( 'intval', (array) get_users( [ 'fields' => 'ID' ] ) );
        if ( is_multisite() && ! current_user_can( 'manage_network' ) ) {
            $ids = array_values( array_filter( $ids, static fn( int $id ): bool => ! is_super_admin( $id ) ) );
        }
        return $ids;
    }

    /** Added to the answer when target_user_ids() left super admins out. */
    private static function super_admins_note(): string {
        return is_multisite() && ! current_user_can( 'manage_network' )
            ? ' Super admin accounts were left out: only a network administrator can do this for them.'
            : '';
    }

    public static function init(): void {
        add_action( 'wp_ajax_aswp_breach_action', [ __CLASS__, 'dispatch' ] );
        add_action( 'wp_ajax_aswp_download_incident_report', [ __CLASS__, 'ajax_download_report' ] );
        // Surface a restore reminder if "Deactivate All Non-Essential Plugins"
        // left a backup behind. Otherwise, after that destructive action, an
        // admin who deletes+reinstalls the plugin (instead of clicking Restore)
        // has no obvious way back - their plugins stay deactivated and the
        // restore affordance is buried on the Post-Breach page.
        add_action( 'admin_notices', [ __CLASS__, 'disabled_plugins_notice' ] );
    }

    /**
     * Persistent admin notice pointing to the one-click plugin restore while a
     * deactivation backup exists. Self-clears once the admin restores (which
     * deletes aswp_disabled_plugins_backup).
     */
    public static function disabled_plugins_notice(): void {
        if ( ! self::can_run( 'restore_plugins' ) ) return;
        if ( ! get_option( 'aswp_disabled_plugins_backup' ) ) return;
        // Don't nag on any Atlant Security admin page - the restore button is
        // right there on the Post-Breach page.
        $screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
        if ( $screen && isset( $screen->id ) && str_contains( (string) $screen->id, 'aswp-security' ) ) return;

        $url = esc_url( admin_url( 'admin.php?page=aswp-security-post-breach' ) );
        echo '<div class="notice notice-warning"><p><strong>Atlant Security:</strong> '
           . 'Plugins were deactivated by the Post-Breach "Deactivate All Non-Essential Plugins" action and a backup of your active-plugin list is saved. '
           . '<a href="' . $url . '">Restore them with one click</a> when your site is clean.</p></div>';
    }

    // ── Dispatcher ─────────────────────────────────────────────────────────────
    public static function dispatch(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );

        $action = isset( $_POST['breach_action'] ) ? sanitize_key( wp_unslash( $_POST['breach_action'] ) ) : '';
        $map = [
            'terminate_sessions'   => 'action_terminate_sessions',
            'force_password_reset' => 'action_force_password_reset',
            'rotate_secret_keys'   => 'action_rotate_secret_keys',
            'reinstall_core'       => 'action_reinstall_core',
            'reinstall_plugins'    => 'action_reinstall_plugins',
            'audit_admins'         => 'action_audit_admins',
            'revoke_app_passwords' => 'action_revoke_app_passwords',
            'clear_transients'     => 'action_clear_transients',
            'lockdown_site'        => 'action_lockdown_site',
            'unlock_site'          => 'action_unlock_site',
            'clear_force_reset'    => 'action_clear_force_reset',
            'forget_rotated_keys'  => 'action_forget_rotated_keys',
            'disable_plugins'      => 'action_disable_plugins',
            'restore_plugins'      => 'action_restore_plugins',
            'generate_report'      => 'action_generate_report',
        ];

        if ( ! isset( $map[ $action ] ) ) {
            wp_send_json_error( [ 'message' => 'Unknown action.' ] );
        }
        if ( ! self::can_run( $action ) ) {
            wp_send_json_error( [ 'message' => 'On a multisite network only a network administrator (super admin) can run this action.' ], 403 );
        }

        $result = call_user_func( [ __CLASS__, $map[ $action ] ] );
        self::audit( $action, $result['message'] ?? 'Completed.' );
        $result['success'] ? wp_send_json_success( $result ) : wp_send_json_error( $result );
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 1 - Terminate All Sessions
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_terminate_sessions(): array {
        $users = self::target_user_ids();
        foreach ( $users as $uid ) {
            delete_user_meta( $uid, 'session_tokens' );
        }
        return [
            'success'         => true,
            'message'         => count( $users ) . ' user session(s) destroyed immediately. Everyone has been logged out.' . self::super_admins_note(),
            'details'         => [ 'users_affected' => count( $users ) ],
            // The acting admin's own session is now invalid. The JS layer
            // must redirect to login - otherwise every subsequent AJAX call
            // fails with 403 and the admin sees nothing happen.
            'reload_required' => true,
            'redirect'        => wp_login_url(),
        ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 2 - Force Password Reset for All Users
    // ══════════════════════════════════════════════════════════════════════════
    //
    // Until 1.1.43 a flagged user was only redirected to the profile page
    // after logging in with the OLD password and could set the new one there:
    // whoever had stolen the password simply chose the next one. The account
    // also stayed usable over the REST API, admin-ajax, XML-RPC and the front
    // end. From 1.1.43 a flagged account cannot be used at all, and the only
    // way to a new password is WordPress's own emailed reset link, which
    // proves control of the mailbox (see enforce_password_reset()).
    //
    // How the accounts are flagged. Until 1.1.43 this was a loop with two
    // database writes per user, and the option that switches enforcement on
    // was written after the loop: on a site with many users the request ran
    // out of time part of the way through, users had been logged out and
    // nothing was enforced. Now the option is written first, and the flags
    // and the sessions are each done in ONE statement for all users, so
    // there is no half-way: a statement either ran or the page says it did
    // not. Batches the page continues were the alternative; they need the
    // page's script to drive them and leave a window in which some accounts
    // are flagged and others not.
    //
    // Both statements go around WordPress's user-meta cache, so that cache
    // is emptied afterwards (flush_user_meta_cache()). With a persistent
    // object cache (Redis, Memcached) that is what makes the flags and the
    // ended sessions visible to the other requests; on an install where the
    // cache refuses to be flushed, an account whose meta is still cached
    // stays usable until its cache entry expires.
    private static function action_force_password_reset(): array {
        global $wpdb;

        $actor = (int) get_current_user_id();
        $flag  = 'aswp_require_password_reset';

        // The administrator pressing the button is never flagged. A flag
        // left on that account by an earlier reset (deactivating the plugin
        // ends a reset and keeps the flags) is taken off BEFORE enforcement
        // is switched on: otherwise a second request of the same
        // administrator arriving in between (the heartbeat) is refused and
        // ends all their sessions.
        if ( $actor > 0 ) {
            delete_user_meta( $actor, $flag );
        }

        // Which kind of reset. The emailed-link kind needs this plugin to be
        // running where WordPress handles the link, which on a multisite
        // network is the MAIN site. Where it is not (the plugin active on
        // some subsites and not on the main one), nothing there could take
        // the flag off after the new password is set, and the user would be
        // sent back to "Lost your password?" for ever. There the reset is
        // started as the older kind, which is dealt with entirely on this
        // site (the profile page).
        $by_email = self::runs_on_main_site();

        // Enforcement first: from here on a flagged account is refused, and
        // a session that outlives the delete below is ended on its next
        // request (reset_gate_request()). The marker keeps settle_reset()
        // from calling the reset "over" before the flags are written.
        set_transient( 'aswp_force_pw_reset_starting', 1, 600 );
        update_option( 'aswp_force_pw_reset_active', $by_email ? self::RESET_BY_EMAIL : 1 );

        // Who: every user of this site except the administrator pressing the
        // button. On a multisite network "of this site" is having the site's
        // capabilities key, which is how WordPress itself tells; and a site
        // administrator who is not a super admin does not reach super admins.
        $member_join = '';
        $member_args = [];
        $skip        = [ $actor ];
        if ( is_multisite() ) {
            $member_join = " INNER JOIN {$wpdb->usermeta} c ON c.user_id = u.ID AND c.meta_key = %s";
            $member_args = [ $wpdb->get_blog_prefix() . 'capabilities' ];
            if ( ! current_user_can( 'manage_network' ) && function_exists( 'get_super_admins' ) ) {
                foreach ( (array) get_super_admins() as $login ) {
                    $super = get_user_by( 'login', $login );
                    if ( $super ) {
                        $skip[] = (int) $super->ID;
                    }
                }
            }
        }
        $skip_sql = implode( ',', array_unique( array_map( 'intval', $skip ) ) );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- one statement for all users; table names and a list of integers are interpolated, values are prepared
        // How many are flagged already (the button pressed over a reset that
        // is running): the answer names them, "0 account(s) flagged" alone
        // would read as if nothing were in force.
        $already = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->usermeta} f" . str_replace( 'u.ID', 'f.user_id', $member_join ) . "
             WHERE f.meta_key = %s AND f.user_id NOT IN ({$skip_sql})",
            array_merge( $member_args, [ $flag ] )
        ) );

        // 1. Flag every account that is not flagged yet.
        $flagged = $wpdb->query( $wpdb->prepare(
            "INSERT INTO {$wpdb->usermeta} (user_id, meta_key, meta_value)
             SELECT u.ID, %s, '1' FROM {$wpdb->users} u{$member_join}
             LEFT JOIN {$wpdb->usermeta} f ON f.user_id = u.ID AND f.meta_key = %s
             WHERE f.umeta_id IS NULL AND u.ID NOT IN ({$skip_sql})",
            array_merge( [ $flag ], $member_args, [ $flag ] )
        ) );

        if ( false === $flagged ) {
            // Nothing was flagged, so there is nothing to enforce.
            delete_transient( 'aswp_force_pw_reset_starting' );
            delete_option( 'aswp_force_pw_reset_active' );
            return [
                'success' => false,
                'message' => 'The accounts could not be flagged (the database refused the change), so no password reset is in force and nobody was logged out. Try again; if it fails again, check the database error log.',
            ];
        }

        // 2. End their sessions.
        if ( is_multisite() ) {
            $ended = $wpdb->query( $wpdb->prepare(
                "DELETE s FROM {$wpdb->usermeta} s INNER JOIN {$wpdb->usermeta} c ON c.user_id = s.user_id
                 WHERE s.meta_key = %s AND c.meta_key = %s AND s.user_id NOT IN ({$skip_sql})",
                'session_tokens',
                $member_args[0]
            ) );
        } else {
            $ended = $wpdb->query( $wpdb->prepare(
                "DELETE FROM {$wpdb->usermeta} WHERE meta_key = %s AND user_id NOT IN ({$skip_sql})",
                'session_tokens'
            ) );
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber

        $cache_emptied = self::flush_user_meta_cache();
        delete_transient( 'aswp_force_pw_reset_starting' );

        // The administrator who starts the reset is not flagged (see the
        // top) and keeps the session this request came in on. Otherwise, on
        // a site that cannot send email, nobody could get back in to cancel
        // the reset. Every OTHER session of that account is ended: one of
        // them may be the intruder's.
        if ( $actor > 0 && class_exists( '\\WP_Session_Tokens' ) && function_exists( 'wp_get_session_token' ) ) {
            \WP_Session_Tokens::get_instance( $actor )->destroy_others( wp_get_session_token() );
        }

        $message = (int) $flagged . ' account(s) flagged.';
        if ( $already > 0 ) {
            $message = (int) $flagged . ' account(s) newly flagged; ' . $already . ' were flagged already and stay flagged (' . ( (int) $flagged + $already ) . ' in all).';
        }
        if ( $by_email ) {
            $message .= ' Each of them has to set a new password through the "Lost your password?" email link before the account can be used again; the old password no longer opens it. Your own account was left signed in so that you can cancel this if the site cannot send email: change your own password now under Users > Profile. Reload this page to see the Cancel button.';
        } else {
            $message .= ' On this network Atlant Security is not active on the main site, and that is where WordPress handles password-reset links: the plugin is not running there and could not end the requirement. So this reset works the older way: after logging in, each flagged user is sent to their profile page and sets the new password there. For the stricter reset, in which the old password no longer opens the account, activate the plugin for the whole network or on the main site and press the button again. Your own account was left signed in: change your own password now under Users > Profile. Reload this page to see the Cancel button.';
        }
        $message .= self::super_admins_note();
        if ( false === $ended ) {
            $message .= ' Their open sessions could not be ended in one step (the database refused it): each is ended the next time it is used.';
        }
        if ( ! $cache_emptied ) {
            $message .= ' The object cache refused to be emptied, so an account whose data is still cached may stay usable until the cache entry expires: flush the object cache from your hosting panel or cache plugin now.';
        }

        return [
            'success' => true,
            'message' => $message,
            'details' => [ 'users_affected' => (int) $flagged, 'already_flagged' => $already, 'by_email' => $by_email ],
        ];
    }

    /**
     * Whether this plugin runs on the site where WordPress handles the
     * emailed password-reset link: always on a single site; on a multisite
     * network the main site, so the plugin has to be active for the whole
     * network or on the main site (or this IS the main site).
     *
     * Read from the options directly: is_plugin_active_for_network() lives
     * in wp-admin/includes/plugin.php, which is not loaded on every request.
     */
    public static function runs_on_main_site(): bool {
        if ( ! is_multisite() ) {
            return true;
        }
        $main = function_exists( 'get_main_site_id' ) ? (int) get_main_site_id() : 1;
        if ( (int) get_current_blog_id() === $main ) {
            return true;
        }
        $file = defined( 'ASWP_FILE' ) ? (string) ASWP_FILE : '';
        // Loaded as a must-use plugin: runs on every site.
        if ( '' !== $file && defined( 'WPMU_PLUGIN_DIR' ) && str_starts_with( wp_normalize_path( $file ), trailingslashit( wp_normalize_path( WPMU_PLUGIN_DIR ) ) ) ) {
            return true;
        }
        $me = '' !== $file ? plugin_basename( $file ) : 'atlant-security/atlant-security.php';
        if ( isset( ( (array) get_site_option( 'active_sitewide_plugins', [] ) )[ $me ] ) ) {
            return true;
        }
        return in_array( $me, (array) get_blog_option( $main, 'active_plugins', [] ), true );
    }

    /**
     * Empty WordPress's cache of user meta after rows were changed with SQL.
     * Only that group where the cache can do it (WordPress 6.1 and later, and
     * object-cache plugins that support it), the whole object cache otherwise.
     *
     * @return bool False when the cache was not emptied.
     */
    private static function flush_user_meta_cache(): bool {
        if ( function_exists( 'wp_cache_supports' ) && function_exists( 'wp_cache_flush_group' ) && wp_cache_supports( 'flush_group' ) ) {
            if ( false !== wp_cache_flush_group( 'user_meta' ) ) {
                return true;
            }
        }
        // False when the cache would not do it (some hosts switch flushing off).
        return function_exists( 'wp_cache_flush' ) && false !== wp_cache_flush();
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 3 - Rotate WordPress Secret Keys & Salts
    // ══════════════════════════════════════════════════════════════════════════
    //
    // Rewrites the eight auth constants directly in `wp-config.php`. A
    // timestamped backup of the file is written next to it before any change
    // is applied. If wp-config.php cannot be located or is not writable, the
    // action falls back to surfacing a snippet for the admin to paste in
    // manually and flags the operation as partial.
    private static function action_rotate_secret_keys(): array {
        $key_names = [
            'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY',
            'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT',
        ];

        // ── 1. Fetch fresh keys (WP.org API preferred, local fallback). ──
        $response = wp_remote_get( 'https://api.wordpress.org/secret-key/1.1/salt/', [ 'timeout' => 10 ] );
        $new_keys = [];
        $raw      = '';

        if ( ! is_wp_error( $response ) && 200 === wp_remote_retrieve_response_code( $response ) ) {
            $raw = (string) wp_remote_retrieve_body( $response );
            if ( preg_match_all( "/define\s*\(\s*'([^']+)'\s*,\s*'([^']+)'\s*\)/", $raw, $m ) ) {
                foreach ( $m[1] as $i => $name ) {
                    $name = strtoupper( $name );
                    if ( in_array( $name, $key_names, true ) ) {
                        $new_keys[ $name ] = $m[2][ $i ];
                    }
                }
            }
        }
        // Local fallback - also used to fill in any missing key if the API
        // response was partial.
        foreach ( $key_names as $name ) {
            if ( empty( $new_keys[ $name ] ) ) {
                $new_keys[ $name ] = wp_generate_password( 64, true, true );
            }
        }

        // ── 2. Locate wp-config.php and attempt the rewrite. ──
        $config_path = self::locate_wp_config();
        $rewrite     = [ 'success' => false, 'message' => '', 'backup' => '' ];
        if ( $config_path !== '' ) {
            $rewrite = self::rewrite_wp_config_keys( $config_path, $new_keys );
            // The backup is written before the rewrite is attempted, so there
            // is one whether or not the rewrite went through.
            if ( '' !== (string) ( $rewrite['backup'] ?? '' ) ) {
                self::prune_config_backups( dirname( (string) $rewrite['backup'] ), (string) $rewrite['backup'] );
            }
        } else {
            $rewrite['message'] = 'wp-config.php could not be located automatically.';
        }

        // ── 3. Destroy every session - all cookies are now invalid. ──
        foreach ( get_users( [ 'fields' => 'ID' ] ) as $uid ) {
            delete_user_meta( $uid, 'session_tokens' );
        }

        update_option( 'aswp_keys_rotated_at', current_time( 'mysql' ) );

        // Build the paste-in snippet for display (always provided as a safety
        // net, regardless of whether we managed the rewrite ourselves).
        $snippet = '';
        foreach ( $key_names as $name ) {
            $snippet .= sprintf( "define( '%s', '%s' );\n", $name, addslashes( $new_keys[ $name ] ) );
        }

        if ( $rewrite['success'] ) {
            // Nothing left to paste, so the keys are not kept anywhere.
            delete_transient( 'aswp_rotated_keys_snippet' );
            return [
                'success'         => true,
                'message'         => '8 secret keys and salts rotated directly in wp-config.php. A timestamped backup was saved (filename hidden for security). Every existing cookie and session is now invalid - log back in with your password.',
                'manual'          => false,
                // NOTE: backup full path intentionally NOT returned to the
                // browser - exposing the path leaks the on-disk filename.
                'backup_basename' => basename( $rewrite['backup'] ),
                'reload_required' => true,
                'redirect'        => wp_login_url(),
            ];
        }

        // The rotation is only half done until these are pasted, and this
        // action logged the admin out. Keep the snippet briefly, for the
        // admin who rotated only, so the Post-Breach page can show it again
        // after they log back in; "I've pasted them" deletes it at once.
        set_transient( 'aswp_rotated_keys_snippet', [ 'user' => get_current_user_id(), 'snippet' => $snippet ], 15 * MINUTE_IN_SECONDS );

        return [
            'success'         => true,
            'message'         => '8 new secret keys generated, but wp-config.php could not be updated automatically (' . $rewrite['message'] . '). Copy the snippet below into wp-config.php manually to complete the rotation. Existing sessions were still destroyed.',
            'snippet'         => $snippet,
            'manual'          => true,
            'reload_required' => true,
            'redirect'        => wp_login_url(),
        ];
    }

    /**
     * Keep the newest wp-config.php backups in the backup folder and delete
     * the older ones. Each backup is a full copy of wp-config.php (database
     * password included), and until 1.1.43 every rotation added one that was
     * never removed.
     *
     * @param string $dir       The backup folder.
     * @param string $keep_path A backup that must not be deleted (the one just written).
     * @param int    $keep      How many backups to keep.
     */
    private static function prune_config_backups( string $dir, string $keep_path = '', int $keep = 3 ): void {
        $names = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable folder just means nothing is pruned
        if ( ! is_array( $names ) ) {
            return;
        }
        $dir   = rtrim( $dir, '/\\' );
        $files = []; // file name => [ time, name ]
        foreach ( $names as $name ) {
            // Only what rewrite_wp_config_keys() writes: wp-config.aswp-backup-<stamp>.txt
            if ( 0 !== strpos( $name, 'wp-config.aswp-backup-' ) || '.txt' !== substr( $name, -4 ) ) {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $name;
            if ( is_file( $path ) && ! is_link( $path ) ) {
                $files[ $name ] = [ (int) @filemtime( $path ), $name ]; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            }
        }
        if ( count( $files ) <= $keep ) {
            return;
        }
        // Newest first: by file time, then by name (the name starts with the time).
        uasort( $files, static fn( array $a, array $b ): int => $b <=> $a );
        $keep_name = '' !== $keep_path ? basename( $keep_path ) : '';
        $kept      = isset( $files[ $keep_name ] ) ? 1 : 0;
        foreach ( array_keys( $files ) as $name ) {
            if ( $name === $keep_name ) {
                continue; // counted above
            }
            if ( $kept < $keep ) {
                $kept++;
                continue;
            }
            @unlink( $dir . DIRECTORY_SEPARATOR . $name ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- best effort
        }
    }

    /**
     * Locate the site's wp-config.php file.
     *
     * WordPress looks in ABSPATH and one level up (for installs where
     * wp-config is moved outside the web root); we mirror that search
     * and return an empty string if neither exists.
     */
    private static function locate_wp_config(): string {
        $candidates = [
            ABSPATH . 'wp-config.php',
            dirname( ABSPATH ) . DIRECTORY_SEPARATOR . 'wp-config.php',
        ];
        foreach ( $candidates as $path ) {
            if ( is_file( $path ) ) {
                return $path;
            }
        }
        return '';
    }

    /**
     * Rewrite the eight WP secret-key / salt defines in wp-config.php.
     *
     * Guarantees:
     *   - Makes a timestamped backup copy before editing.
     *   - Replaces an existing `define('KEY', ...)` line if one is found,
     *     otherwise inserts the new define immediately after `<?php`.
     *   - Returns a structured result instead of throwing.
     *
     * @param string                $path     Full path to wp-config.php.
     * @param array<string, string> $new_keys KEY_NAME => new_value map.
     * @return array{success: bool, message: string, backup: string}
     */
    private static function rewrite_wp_config_keys( string $path, array $new_keys ): array {
        // A wp-config.php that is a symbolic link: work on the file it points
        // to. rename() onto the link would replace the link itself.
        $real = realpath( $path );
        if ( is_string( $real ) && '' !== $real ) {
            $path = $real;
        }
        if ( ! is_readable( $path ) ) {
            return [ 'success' => false, 'message' => 'wp-config.php is not readable.', 'backup' => '' ];
        }
        if ( ! is_writable( $path ) ) {
            return [ 'success' => false, 'message' => 'wp-config.php is not writable by the web server.', 'backup' => '' ];
        }

        $contents = file_get_contents( $path );
        if ( $contents === false ) {
            return [ 'success' => false, 'message' => 'Could not read wp-config.php.', 'backup' => '' ];
        }

        // ── Backup location and naming ───────────────────────────────────
        // The PREVIOUS implementation wrote `wp-config.php.aswp-backup-…`
        // *next to* wp-config.php - which on Apache hosts where wp-config.php
        // sits in the web root meant the backup was directly HTTP-accessible
        // and contained the OLD plaintext secret keys. Two fixes:
        //   1. Prefer a backup directory OUTSIDE the web root.
        //   2. Add a randomized suffix so concurrent rotations within the
        //      same UTC second can't overwrite each other.
        $backup_dir = self::secure_backup_dir();
        if ( '' === $backup_dir ) {
            return [ 'success' => false, 'message' => 'Could not establish a non-web-accessible backup directory.', 'backup' => '' ];
        }
        $stamp       = wp_date( 'Ymd-His' ) . '-' . substr( md5( uniqid( '', true ) ), 0, 8 );
        $backup_path = trailingslashit( $backup_dir ) . 'wp-config.aswp-backup-' . $stamp . '.txt';

        if ( file_put_contents( $backup_path, $contents ) === false ) {
            return [ 'success' => false, 'message' => 'Could not write backup file.', 'backup' => '' ];
        }
        @chmod( $backup_path, 0600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- chmod may fail on some hosts

        // ── Rewrite on PHP's own token stream ────────────────────────────
        //
        // Until 1.1.42 each define() was found with a regex that could not
        // cross a `;` and the new key was handed to preg_replace() as a
        // replacement string. WordPress keys contain `;`, `)` and `$`, so most
        // rotations either failed to find the old define (and added a second
        // one) or cut it short and left a parse error: a dead site, with the
        // administrator just logged out. The tokenizer knows where a string
        // ends whatever is inside it, and plain string splicing has no
        // replacement syntax to trip over.
        $why     = '';
        $updated = self::replace_key_defines( $contents, $new_keys, $why );
        if ( null === $updated ) {
            return [ 'success' => false, 'message' => 'wp-config.php was left untouched: ' . ( '' !== $why ? $why : 'it could not be rewritten safely' ) . '.', 'backup' => $backup_path ];
        }

        if ( $updated === $contents ) {
            return [ 'success' => false, 'message' => 'No changes were applied to wp-config.php.', 'backup' => $backup_path ];
        }

        // Never replace wp-config.php with something that has not been proven
        // to parse and to define every key exactly once with the new value.
        $problem = self::verify_key_defines( $updated, $new_keys );
        if ( '' !== $problem ) {
            return [ 'success' => false, 'message' => 'The rewritten wp-config.php failed its safety check (' . $problem . '), so the original was left untouched.', 'backup' => $backup_path ];
        }

        // ── Atomic write ─────────────────────────────────────────────────
        // file_put_contents( ..., LOCK_EX ) writes in place, which on most
        // POSIX filesystems is atomic for files smaller than the page size
        // but NOT guaranteed across all hosts. To be safe we write to a
        // temp file alongside, then rename - `rename()` IS atomic on POSIX.
        $tmp_path = $path . '.aswp-tmp-' . substr( md5( uniqid( '', true ) ), 0, 8 );
        $written = file_put_contents( $tmp_path, $updated, LOCK_EX );
        if ( strlen( $updated ) !== $written ) {
            // A failed or short write must not leave a copy of the database
            // password behind under a name the web server may serve as text.
            @unlink( $tmp_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            return [ 'success' => false, 'message' => 'Could not write updated wp-config.php (filesystem permissions?).', 'backup' => $backup_path ];
        }
        // The temp file is created with the process default mode. Carry the
        // original's mode over, or a 0600 wp-config.php becomes world-readable.
        $mode = @fileperms( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        if ( false !== $mode ) {
            @chmod( $tmp_path, $mode & 0777 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- chmod may fail on some hosts
        }
        $renamed = @rename( $tmp_path, $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        if ( ! $renamed ) {
            // On Windows the target can be held open for a moment by a virus
            // scanner or the opcode cache. One short wait clears most of these.
            usleep( 250000 );
            $renamed = @rename( $tmp_path, $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        }
        if ( ! $renamed ) {
            @unlink( $tmp_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            return [ 'success' => false, 'message' => 'Could not atomically replace wp-config.php.', 'backup' => $backup_path ];
        }

        // Without this a server that does not re-check file times
        // (opcache.validate_timestamps=0) keeps running the old keys.
        if ( function_exists( 'opcache_invalidate' ) ) {
            @opcache_invalidate( $path, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- restricted on some hosts
        }

        return [ 'success' => true, 'message' => 'wp-config.php updated.', 'backup' => $backup_path ];
    }

    /**
     * Locate every `define( 'NAME', ... )` call for the given names.
     *
     * Works on the token stream, so a value may contain any character.
     *
     * @param string   $php   Source of wp-config.php.
     * @param string[] $names Constant names to look for.
     * @return array<int,array{name:string,start:int,end:int,value:?string,statement:bool,alone:bool,depth:int}>|null
     *         One entry per call in file order. `start`/`end` are byte offsets
     *         of the call (`end` just past the semicolon when there is one).
     *         `statement`: the call is directly followed by `;`.
     *         `alone`: it is also a statement of its own (the token before it
     *         ends the previous statement), not the tail of
     *         `defined() || define()` or of an `if` without braces.
     *         `depth`: how many `{` it sits inside.
     *         `value`: the decoded string when the second argument is one
     *         plain single-quoted string, else null.
     *         Null when the source cannot be tokenized or is unbalanced.
     */
    private static function find_key_defines( string $php, array $names ): ?array {
        try {
            $tokens = token_get_all( $php );
        } catch ( \Throwable $e ) {
            return null;
        }

        $skip   = [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ];
        $offset = 0;
        $pos    = [];
        foreach ( $tokens as $i => $t ) {
            $pos[ $i ] = $offset;
            $offset   += strlen( is_array( $t ) ? $t[1] : $t );
        }
        $count = count( $tokens );
        $next  = static function ( int $i ) use ( $tokens, $skip, $count ): int {
            for ( $j = $i + 1; $j < $count; $j++ ) {
                if ( ! is_array( $tokens[ $j ] ) || ! in_array( $tokens[ $j ][0], $skip, true ) ) {
                    return $j;
                }
            }
            return -1;
        };

        $found  = [];
        $prev   = null; // previous significant token
        $braces = 0;
        for ( $i = 0; $i < $count; $i++ ) {
            $t = $tokens[ $i ];
            if ( is_array( $t ) && in_array( $t[0], $skip, true ) ) {
                continue;
            }
            $before = $prev;
            $prev   = $t;

            if ( '{' === $t || ( is_array( $t ) && in_array( $t[0], [ T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ], true ) ) ) {
                $braces++;
                continue;
            }
            if ( '}' === $t ) {
                $braces--;
                continue;
            }

            if ( ! is_array( $t ) || ! in_array( $t[0], [ T_STRING, T_NAME_FULLY_QUALIFIED ], true ) ) {
                continue;
            }
            if ( 'define' !== strtolower( ltrim( $t[1], '\\' ) ) ) {
                continue;
            }
            // `$x->define(`, `Foo::define(`, `function define(` are not the builtin.
            if ( is_array( $before ) && in_array( $before[0], [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION ], true ) ) {
                continue;
            }

            $open = $next( $i );
            if ( $open < 0 || '(' !== $tokens[ $open ] ) {
                continue;
            }
            $name_tok = $next( $open );
            if ( $name_tok < 0 || ! is_array( $tokens[ $name_tok ] ) || T_CONSTANT_ENCAPSED_STRING !== $tokens[ $name_tok ][0] ) {
                continue;
            }
            $name = substr( $tokens[ $name_tok ][1], 1, -1 );
            if ( ! in_array( $name, $names, true ) ) {
                continue;
            }
            // The name must be the whole first argument. 'AUTH_KEY' . '_OLD'
            // starts with the same token and is a different constant.
            $after_name = $next( $name_tok );
            if ( $after_name < 0 || ',' !== $tokens[ $after_name ] ) {
                continue;
            }

            // Walk to the matching close parenthesis.
            $depth = 1;
            $close = -1;
            for ( $j = $open + 1; $j < $count; $j++ ) {
                if ( '(' === $tokens[ $j ] ) {
                    $depth++;
                } elseif ( ')' === $tokens[ $j ] ) {
                    $depth--;
                    if ( 0 === $depth ) {
                        $close = $j;
                        break;
                    }
                }
            }
            if ( $close < 0 ) {
                return null; // unbalanced: not a file to edit by machine
            }
            $semi      = $next( $close );
            $statement = $semi > 0 && ';' === $tokens[ $semi ];
            $alone     = $statement && (
                null === $before
                || in_array( $before, [ ';', '{', '}' ], true )
                || ( is_array( $before ) && in_array( $before[0], [ T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML ], true ) )
            );

            // Decode the value when it is `, 'plain string'` and nothing else.
            $value = null;
            $comma = $next( $name_tok );
            if ( $comma > 0 && ',' === $tokens[ $comma ] ) {
                $val_tok = $next( $comma );
                if ( $val_tok > 0 && $next( $val_tok ) === $close
                     && is_array( $tokens[ $val_tok ] ) && T_CONSTANT_ENCAPSED_STRING === $tokens[ $val_tok ][0] ) {
                    $inner = substr( $tokens[ $val_tok ][1], 1, -1 );
                    $value = "'" === $tokens[ $val_tok ][1][0]
                        // Single-quoted string: `\\` and `\'` are the only escapes.
                        ? (string) preg_replace( "/\\\\(['\\\\])/", '$1', $inner )
                        // Double-quoted, no variables in it (the tokenizer says so).
                        : stripcslashes( $inner );
                }
            }

            $last    = $statement ? $semi : $close;
            $found[] = [
                'name'      => $name,
                'start'     => $pos[ $i ],
                'end'       => $pos[ $last ] + 1,
                'value'     => $value,
                'statement' => $statement,
                'alone'     => $alone,
                'depth'     => $braces,
            ];
            $i    = $last;
            $prev = $tokens[ $last ];
        }

        return $found;
    }

    /**
     * Return the source with each key's define() replaced by one carrying the
     * new value, or null when that cannot be done with certainty (the reason
     * is put in $why, in words an administrator can act on).
     *
     * What it will do:
     *   - replace a `define( 'KEY', ... );` statement in place, wherever it
     *     stands (also inside `if ( ! defined() ) { ... }` or after
     *     `defined() ||`);
     *   - remove a second top-level `define()` of the same key. The pre-1.1.42
     *     rotation left those behind, and PHP then warns "Constant already
     *     defined" on every request;
     *   - add a key the site does not define at all, right after the opening tag.
     *
     * What it refuses, leaving the file alone:
     *   - a key set inside a larger expression (`define(...) or die(...)`);
     *   - the same key set in two branches, or twice where removing one would
     *     change what the code around it does;
     *   - a key that IS defined when WordPress runs but has no define() in
     *     this file: it comes from another file or from code, and adding a
     *     second definition here would at best warn and at worst stop the site.
     *
     * @param array<string,string> $new_keys
     */
    private static function replace_key_defines( string $php, array $new_keys, string &$why = '' ): ?string {
        $found = self::find_key_defines( $php, array_keys( $new_keys ) );
        if ( null === $found ) {
            $why = 'wp-config.php could not be read as PHP';
            return null;
        }

        $statement = static function ( string $name, string $value ): string {
            // In a single-quoted PHP string only the backslash and the quote are special.
            return "define( '" . $name . "', '" . str_replace( [ '\\', "'" ], [ '\\\\', "\\'" ], $value ) . "' );";
        };

        $by_name = [];
        foreach ( $found as $f ) {
            if ( ! $f['statement'] ) {
                $why = $f['name'] . ' is set inside a larger statement in wp-config.php, which cannot be rewritten safely. Change the keys in wp-config.php by hand';
                return null;
            }
            // Only a key written out as plain text is replaced. One that is
            // computed (getenv(), a function call, a variable) is configured
            // somewhere else on purpose; writing a fixed value over it would
            // quietly change how the site is set up.
            if ( null === $f['value'] ) {
                $why = $f['name'] . ' is not written out in wp-config.php but computed there (from the environment or by code), so it has to be changed where it comes from';
                return null;
            }
            $by_name[ $f['name'] ][] = $f;
        }

        // The value in the file must be the one WordPress is running with.
        // If it is not, the live key comes from somewhere else (an included
        // file, a define() that ran earlier), and rewriting this line would
        // report "keys rotated" while the real keys stayed as they were.
        foreach ( $by_name as $name => $list ) {
            if ( defined( $name ) && constant( $name ) !== $list[0]['value'] ) {
                $why = $name . ' in wp-config.php is not the value the site is using (the key in use is defined somewhere else), so changing it here would have no effect. Change the keys where they are defined';
                return null;
            }
        }

        // Shapes that change what "the first" or "the next line" means.
        $alt_syntax   = self::config_uses( $php, [ T_ENDIF, T_ENDSWITCH, T_ENDWHILE, T_ENDFOR, T_ENDFOREACH, T_GOTO ] );
        $has_preamble = self::config_uses( $php, [ T_DECLARE, T_NAMESPACE ] );

        // Splice from the end of the file backwards so earlier offsets stay valid.
        $edits = [];
        foreach ( $by_name as $name => $list ) {
            if ( count( $list ) > 1 ) {
                foreach ( $list as $f ) {
                    // `if (..): define(); else: define(); endif;` has no braces,
                    // so brace depth says nothing about it.
                    if ( ! $f['alone'] || 0 !== $f['depth'] || $alt_syntax ) {
                        $why = $name . ' is set more than once in wp-config.php, in a way that cannot be tidied up safely. Change the keys in wp-config.php by hand';
                        return null;
                    }
                }
            }
            foreach ( $list as $n => $f ) {
                $edits[] = [ $f['start'], $f['end'], 0 === $n ? $statement( $name, $new_keys[ $name ] ) : '' ];
            }
        }
        usort( $edits, static fn( array $a, array $b ): int => $b[0] <=> $a[0] );

        $out = $php;
        foreach ( $edits as [ $start, $end, $text ] ) {
            if ( '' === $text ) {
                // Removing a duplicate: take its line break with it.
                if ( "\r\n" === substr( $out, $end, 2 ) ) {
                    $end += 2;
                } elseif ( "\n" === substr( $out, $end, 1 ) ) {
                    $end += 1;
                }
            }
            $out = substr( $out, 0, $start ) . $text . substr( $out, $end );
        }

        // Keys this file does not define.
        $missing = '';
        foreach ( $new_keys as $name => $value ) {
            if ( isset( $by_name[ $name ] ) ) {
                continue;
            }
            if ( defined( $name ) ) {
                $why = $name . ' is not set in wp-config.php itself (it comes from another file or from code), so it cannot be changed from here. Change the keys where they are defined';
                return null;
            }
            $missing .= $statement( $name, $value ) . "\n";
        }
        if ( '' !== $missing && $has_preamble ) {
            // New lines would go above declare(strict_types=1) or a namespace
            // statement, which PHP only accepts as the first statement. The
            // result passes a syntax check and then fails to compile.
            $why = 'wp-config.php begins with a declare() or namespace statement and does not define every key, so the missing ones cannot be added automatically. Add them by hand below that statement';
            return null;
        }
        if ( '' !== $missing ) {
            if ( ! preg_match( '/^(?:\xEF\xBB\xBF)?<\?php[ \t]*(?:\r?\n)/', $out, $m ) ) {
                $why = 'wp-config.php does not start with an ordinary "<?php" line';
                return null; // do not guess where new lines may go
            }
            $out = $m[0] . $missing . substr( $out, strlen( $m[0] ) );
        }

        return $out;
    }


    /** True when the source contains any of the given token types. */
    private static function config_uses( string $php, array $token_ids ): bool {
        try {
            $tokens = token_get_all( $php );
        } catch ( \Throwable $e ) {
            return true; // cannot tell: assume the awkward case
        }
        foreach ( $tokens as $t ) {
            if ( is_array( $t ) && in_array( $t[0], $token_ids, true ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Prove a rewritten wp-config.php is safe to put in place: it parses, and
     * every key is defined exactly once with exactly the new value.
     *
     * @param array<string,string> $new_keys
     * @return string '' when safe, otherwise a short description of the problem.
     */
    private static function verify_key_defines( string $php, array $new_keys ): string {
        try {
            token_get_all( $php, TOKEN_PARSE );
        } catch ( \Throwable $e ) {
            return 'it would not parse';
        }
        $found = self::find_key_defines( $php, array_keys( $new_keys ) );
        if ( null === $found ) {
            return 'it could not be read back';
        }
        $got = [];
        foreach ( $found as $f ) {
            if ( isset( $got[ $f['name'] ] ) ) {
                return $f['name'] . ' would be defined twice';
            }
            $got[ $f['name'] ] = $f['value'];
        }
        foreach ( $new_keys as $name => $value ) {
            if ( ! array_key_exists( $name, $got ) || $got[ $name ] !== $value ) {
                return $name . ' would not carry the new value';
            }
        }
        return '';
    }

    /**
     * Establish a backup directory that is NOT served by the webserver.
     *
     * Strategy in order of preference:
     *   1. `dirname(ABSPATH) . '/aswp-config-backups/'`  - one level above
     *      the WP root. On the dominant `/var/www/html/` hosting layout
     *      this is `/var/www/aswp-config-backups/`, which is outside the
     *      DocumentRoot.
     *   2. `WP_CONTENT_DIR . '/aswp-config-backups/'` with `.htaccess`
     *      and `web.config` Deny rules. Fallback for shared hosts where
     *      we cannot write outside the web root.
     *
     * Returns absolute directory path on success, '' on failure.
     */
    private static function secure_backup_dir(): string {
        // Preferred: one level above ABSPATH (typically outside the web root).
        $preferred = rtrim( dirname( ABSPATH ), DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR . 'aswp-config-backups';
        if ( @is_dir( $preferred ) || @mkdir( $preferred, 0700, true ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- defensive try
            // Drop a deny-everything index/htaccess just in case the host
            // serves dirname(ABSPATH).
            @file_put_contents( $preferred . '/.htaccess',  "Order Deny,Allow\nDeny from all\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            @file_put_contents( $preferred . '/index.html', '' );                                  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            return $preferred;
        }

        // Fallback: inside wp-content with web-server denies in place.
        $fallback = trailingslashit( WP_CONTENT_DIR ) . 'aswp-config-backups';
        if ( @is_dir( $fallback ) || @mkdir( $fallback, 0700, true ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            @file_put_contents( $fallback . '/.htaccess',  "Order Deny,Allow\nDeny from all\n" ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            @file_put_contents( $fallback . '/index.html', '' );                                  // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            @file_put_contents( $fallback . '/index.php',  '<?php // Silence is golden.' );       // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            @file_put_contents(
                $fallback . '/web.config',
                '<?xml version="1.0" encoding="UTF-8"?><configuration><system.webServer><security><authorization><deny users="*"/></authorization></security></system.webServer></configuration>'
            ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
            return $fallback;
        }

        return '';
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 4 - Reinstall WordPress Core
    // ══════════════════════════════════════════════════════════════════════════
    //
    // Customer-reported bug (pre-1.1.15): this used to call
    //   $upgrader->upgrade( $wp_version, [...] );
    // where $wp_version is a STRING like "6.9.1". Core_Upgrader::upgrade()
    // expects an UPDATE OBJECT (from find_core_update()), not a string.
    // Internally it checks:
    //   if ( ! isset( $update->response ) || 'latest' === $update->response ) {
    //       return new WP_Error( 'up_to_date', ... );
    //   }
    // `isset()` on a string property is false, so the upgrader bailed
    // immediately with "WordPress is at the latest version." - which the
    // admin saw as the misleading "already installed" message and the
    // site core files were never re-downloaded.
    //
    // Fix: behave like wp-admin's own "Re-install Now" button. Force a
    // fresh check against WordPress.org first - if a NEWER version is
    // available we install that. Otherwise build a synthetic "reinstall"
    // update object pointing at the current version's package so the
    // upgrader re-downloads and overwrites the on-disk core files.
    private static function action_reinstall_core(): array {
        global $wp_version;

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/update.php';

        // Force a fresh update check so we always know the LATEST
        // version available. Without this, find_core_update() reads a
        // stale transient and may miss a release.
        if ( function_exists( 'wp_version_check' ) ) {
            wp_version_check( [], true );
        }

        $locale         = get_locale();
        $update         = function_exists( 'find_core_update' )
            ? find_core_update( $wp_version, $locale )
            : null;
        $target_version = $wp_version;
        $is_upgrade     = false;

        if ( $update && isset( $update->version ) ) {
            // A core update record exists. Whether it represents a true
            // upgrade or a same-version reinstall, force the upgrader
            // to treat it as a reinstall so it re-downloads and
            // overwrites the on-disk files (incident-response intent:
            // replace potentially-tampered core files with a clean
            // copy from WordPress.org).
            $update->response = 'reinstall';
            $target_version   = (string) $update->version;
            $is_upgrade       = version_compare( $target_version, $wp_version, '>' );
        } else {
            // No update record available - construct one for the
            // CURRENT version. Mirrors wp-admin/update-core.php's
            // do-core-reinstall handler.
            $package_locale = ( 'en_US' === $locale ) ? '' : '-' . $locale;
            $package_url    = 'https://downloads.wordpress.org/release/wordpress-'
                            . $wp_version . $package_locale . '.zip';
            $update = (object) [
                'response' => 'reinstall',
                'url'      => $package_url,
                'version'  => $wp_version,
                'current'  => $wp_version,
                'locale'   => $locale,
                'packages' => (object) [
                    'full'        => $package_url,
                    'no_content'  => false,
                    'new_bundled' => false,
                    'partial'     => false,
                ],
            ];
        }

        $upgrader = new \Core_Upgrader( new \Automatic_Upgrader_Skin() );
        $result   = $upgrader->upgrade( $update, [
            'attempt_rollback'             => false,
            'allow_relaxed_file_ownership' => true,
        ] );

        if ( is_wp_error( $result ) ) {
            return [
                'success' => false,
                'message' => 'Reinstall failed: ' . $result->get_error_message(),
            ];
        }

        return [
            'success' => true,
            'message' => $is_upgrade
                ? "WordPress core upgraded to $target_version. Core files were downloaded from WordPress.org and overwritten on disk. wp-content/ was not touched."
                : "WordPress core $target_version was re-downloaded from WordPress.org and overwritten on disk. wp-content/ was not touched.",
        ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 5 - Reinstall All Repository Plugins
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_reinstall_plugins(): array {
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        require_once ABSPATH . 'wp-admin/includes/plugin-install.php';

        $all_plugins = get_plugins();
        $reinstalled = $skipped = $failed = [];

        // Ask WordPress.org afresh which of the installed plugins are its own
        // ("Purge Transients" on this same page deletes the stored answer).
        if ( function_exists( 'wp_update_plugins' ) ) {
            wp_update_plugins();
        }
        $updates = get_site_transient( 'update_plugins' );

        foreach ( $all_plugins as $plugin_file => $data ) {
            $name = (string) ( $data['Name'] ?? $plugin_file );
            $why  = '';
            $link = self::wporg_reinstall_link( (string) $plugin_file, (array) $data, $updates, $why );
            if ( '' === $link ) {
                $skipped[] = $name . ' (' . $why . ')';
                continue;
            }

            $was_active = is_plugin_active( $plugin_file );
            $upgrader   = new \Plugin_Upgrader( new \Automatic_Upgrader_Skin() );
            $result     = $upgrader->install( $link, [ 'overwrite_package' => true ] );

            if ( is_wp_error( $result ) || false === $result ) {
                $failed[] = $name;
            } else {
                if ( $was_active ) activate_plugin( $plugin_file );
                $reinstalled[] = $name;
            }
        }

        $message = sprintf( '%d plugin(s) reinstalled from WordPress.org, each at the version that was installed. %d failed.',
            count( $reinstalled ), count( $failed ) );
        if ( $skipped ) {
            $message .= ' ' . count( $skipped ) . ' left as they are, because they could not be matched to a WordPress.org plugin with certainty: ' . implode( '; ', $skipped ) . '.';
        }

        return [
            'success' => true,
            'message' => $message,
            'details' => compact( 'reinstalled', 'skipped', 'failed' ),
        ];
    }

    /**
     * The WordPress.org download address for the installed version of a
     * plugin, or '' (with the reason in $why) when the installed plugin is
     * not known to be the WordPress.org plugin.
     *
     * Until 1.1.43 every plugin was looked up on WordPress.org by its folder
     * name and replaced with whatever was published there under that name,
     * at the latest version. A premium or private plugin whose folder happens
     * to be called like a WordPress.org plugin was overwritten with a
     * different plugin, and a plugin held back on an older version on purpose
     * was upgraded.
     *
     * A plugin is reinstalled only when all of these hold:
     *   1. WordPress's own update check lists it (the `update_plugins` site
     *      transient, `response` or `no_update`) with a package on
     *      downloads.wordpress.org;
     *   2. its header has no "Update URI" pointing somewhere else;
     *   3. the name in its header is the WordPress.org plugin's name, or the
     *      start of it (WordPress.org names often carry a tagline). The
     *      update check alone is not proof: WordPress.org answers it by
     *      folder name, so a look-alike folder is listed too;
     *   4. the INSTALLED version is published on WordPress.org. That exact
     *      version is what gets downloaded.
     *
     * @param array<string,mixed> $data    The plugin's header data from get_plugins().
     * @param mixed               $updates The `update_plugins` site transient.
     */
    private static function wporg_reinstall_link( string $plugin_file, array $data, $updates, string &$why ): string {
        $slug = str_contains( $plugin_file, '/' ) ? explode( '/', $plugin_file )[0] : basename( $plugin_file, '.php' );

        $on_wporg = static function ( $url ): bool {
            return is_string( $url ) && 'downloads.wordpress.org' === strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
        };

        // 1. WordPress's own update check.
        if ( ! is_object( $updates ) ) {
            $why = 'WordPress.org could not be asked about it';
            return '';
        }
        $entry = null;
        foreach ( [ 'response', 'no_update' ] as $list ) {
            if ( isset( $updates->$list ) && is_array( $updates->$list ) && isset( $updates->$list[ $plugin_file ] ) ) {
                $entry = (object) $updates->$list[ $plugin_file ];
                break;
            }
        }
        if ( null === $entry || ! $on_wporg( $entry->package ?? '' ) || (string) ( $entry->slug ?? '' ) !== $slug ) {
            $why = 'not a WordPress.org plugin';
            return '';
        }

        // 2. Updated from somewhere else.
        $update_uri = strtolower( (string) ( $data['UpdateURI'] ?? '' ) );
        if ( '' !== $update_uri && ! str_contains( $update_uri, 'wordpress.org/plugins/' ) && ! str_starts_with( $update_uri, 'w.org/plugin/' ) ) {
            $why = 'it is updated from another source';
            return '';
        }

        $api = plugins_api( 'plugin_information', [ 'slug' => $slug, 'fields' => [ 'versions' => true, 'sections' => false ] ] );
        if ( is_wp_error( $api ) || ! is_object( $api ) ) {
            $why = 'WordPress.org has no details for it';
            return '';
        }

        // 3. The same plugin, not another one in a folder of the same name.
        $plain = static function ( $text ): string {
            $text = html_entity_decode( wp_strip_all_tags( (string) $text ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
            return strtolower( trim( (string) preg_replace( '/\s+/', ' ', $text ) ) );
        };
        $mine   = $plain( $data['Name'] ?? '' );
        $theirs = $plain( $api->name ?? '' );
        if ( '' === $mine || 0 !== strpos( $theirs, $mine ) ) {
            // True for a different plugin in a folder of the same name, and for
            // the genuine one whose header name is not how its listing starts
            // ("WPForms Lite" under "WPForms - Easy Form Builder ...").
            $why = 'its name does not match the WordPress.org listing for this folder, so it cannot be confirmed to be the same plugin; if it is, reinstall it from the Plugins screen';
            return '';
        }

        // 4. The installed version, not the latest.
        $version  = (string) ( $data['Version'] ?? '' );
        $versions = isset( $api->versions ) ? (array) $api->versions : [];
        if ( '' !== $version && isset( $versions[ $version ] ) && $on_wporg( $versions[ $version ] ) ) {
            return (string) $versions[ $version ];
        }
        if ( '' !== $version && (string) ( $api->version ?? '' ) === $version && $on_wporg( $api->download_link ?? '' ) ) {
            return (string) $api->download_link;
        }
        $why = 'version ' . ( '' !== $version ? $version : '(unknown)' ) . ' is not available on WordPress.org';
        return '';
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 6 - Audit Administrator Accounts
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_audit_admins(): array {
        $admins  = get_users( [ 'role__in' => [ 'administrator' ] ] );
        $flags   = [];
        $cutoff  = strtotime( '-14 days' );

        $sus_patterns = [
            '/^[a-f0-9]{8,32}$/i'       => 'Hex-only username - common backdoor pattern',
            '/^wp_[a-z0-9]{6,}$/'       => 'wp_ prefixed auto-generated name',
            '/^admin\d+$/'              => '"admin" + numbers - spray-attack target',
            '/^[a-z]{2,4}\d{5,}$/'      => 'Short letters + many digits',
            '/^user_\d+$/'              => 'Generic "user_N" username',
        ];

        foreach ( $admins as $u ) {
            $user_flags = [];

            if ( strtotime( $u->user_registered ) > $cutoff ) {
                $user_flags[] = 'Account created ' . human_time_diff( strtotime( $u->user_registered ) ) . ' ago';
            }

            foreach ( $sus_patterns as $re => $label ) {
                if ( preg_match( $re, $u->user_login ) ) { $user_flags[] = $label; break; }
            }

            // No last-login recorded. Logins are recorded from 1.1.42 on, so
            // this only means something once recording has been running for
            // a while; before that it flagged every account on the site.
            $last = get_user_meta( $u->ID, 'aswp_last_login', true ) ?: get_user_meta( $u->ID, 'last_login', true );
            $since = (string) get_option( 'aswp_last_login_since', '' );
            // Text comparison in the site's timezone (see the timezone rule).
            if ( ! $last && '' !== $since && $since < wp_date( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS ) ) {
                $user_flags[] = 'No login recorded in the last 30 days or more';
            }

            if ( ! empty( $user_flags ) ) {
                $flags[] = [
                    'id'         => $u->ID,
                    'login'      => $u->user_login,
                    'email'      => $u->user_email,
                    'registered' => $u->user_registered,
                    'flags'      => $user_flags,
                    'edit_url'   => admin_url( 'user-edit.php?user_id=' . $u->ID ),
                ];
            }
        }

        update_option( 'aswp_admin_audit', [ 'results' => $flags, 'at' => current_time( 'mysql' ), 'total' => count( $admins ) ], false );

        $msg = count( $flags ) > 0
            ? count( $flags ) . ' suspicious admin account(s) flagged - review them in the details panel.'
            : 'All ' . count( $admins ) . ' admin account(s) checked - no suspicious patterns found.';

        return [ 'success' => true, 'message' => $msg, 'details' => [ 'flagged' => $flags, 'total' => count( $admins ) ] ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 7 - Revoke All Application Passwords
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_revoke_app_passwords(): array {
        if ( ! class_exists( 'WP_Application_Passwords' ) ) {
            return [ 'success' => true, 'message' => 'Application Passwords are not enabled on this install.' ];
        }
        $users = self::target_user_ids();
        $total = 0;
        foreach ( $users as $uid ) {
            $passwords = \WP_Application_Passwords::get_user_application_passwords( $uid );
            $total += count( $passwords );
            \WP_Application_Passwords::delete_all_application_passwords( $uid );
        }
        return [
            'success' => true,
            'message' => "$total application password(s) revoked across all users. REST API and XML-RPC access via app passwords is now blocked until new passwords are created." . self::super_admins_note(),
        ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 8 - Clear All Transients & Object Cache
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_clear_transients(): array {
        global $wpdb;
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $del_t  = $wpdb->query( $wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
            $wpdb->esc_like( '_transient_' ) . '%',
            $wpdb->esc_like( '_site_transient_' ) . '%'
        ) );
        $del_tm = $wpdb->query( $wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
            $wpdb->esc_like( '_transient_timeout_' ) . '%',
            $wpdb->esc_like( '_site_transient_timeout_' ) . '%'
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        self::flush_page_caches();

        return [
            'success' => true,
            'message' => ( $del_t + $del_tm ) . ' transient(s) deleted. Object cache and all compatible caching plugins flushed. Poisoned cached content is now cleared.',
        ];
    }

    /**
     * Purge the object cache and every page-cache plugin / host cache we know
     * about. Centralised so lockdown activation, lockdown lifting, and the
     * transient purge all behave identically.
     *
     * This is what makes Emergency Lockdown actually work on cached sites:
     * a page cache serves stored HTML WITHOUT running PHP, so the lockdown
     * gate (which runs on template_redirect) never fires and visitors keep
     * seeing the normal site. Flushing on activation forces the next request
     * to miss the cache and hit PHP, where the gate takes over; flushing again
     * on unlock evicts any cached maintenance page so normal content returns.
     */
    private static function flush_page_caches(): void {
        // Object cache (Redis / Memcached / etc.)
        if ( function_exists( 'wp_cache_flush' ) ) wp_cache_flush();

        // Page-cache plugins (function-based)
        if ( function_exists( 'wp_cache_clear_cache' ) )      wp_cache_clear_cache();      // WP Super Cache
        if ( function_exists( 'w3tc_flush_all' ) )            w3tc_flush_all();            // W3 Total Cache
        if ( function_exists( 'rocket_clean_domain' ) )       rocket_clean_domain();       // WP Rocket
        if ( function_exists( 'sg_cachepress_purge_cache' ) ) sg_cachepress_purge_cache(); // SiteGround Optimizer
        if ( function_exists( 'wpfc_clear_all_cache' ) )      wpfc_clear_all_cache( true ); // WP Fastest Cache
        if ( function_exists( 'ce_clear_cache' ) )            ce_clear_cache();            // Cache Enabler
        if ( function_exists( 'breeze_clear_all_cache' ) )    breeze_clear_all_cache();    // Breeze (Cloudways)

        // Page-cache plugins (action-based): LiteSpeed Cache, Nginx Helper,
        // Cloudflare plugin, Swift Performance, Pantheon, etc. all listen on
        // one of these. do_action on an unknown hook is a harmless no-op.
        if ( function_exists( 'do_action' ) ) {
            do_action( 'litespeed_purge_all' );           // LiteSpeed Cache
            do_action( 'rt_nginx_helper_purge_all' );     // Nginx Helper
            do_action( 'cloudflare_purge_everything' );   // some Cloudflare integrations
            do_action( 'swift_performance_clear_all_cache' );
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 9 - Emergency Site Lockdown
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_lockdown_site(): array {
        update_option( 'aswp_lockdown_active', 1 );
        update_option( 'aswp_lockdown_at', current_time( 'mysql' ) );
        update_option( 'aswp_lockdown_message', get_option( 'aswp_lockdown_custom_msg',
            'This site is temporarily offline for emergency maintenance. Please check back soon.' ) );

        // Purge page caches so the lockdown takes effect immediately. Without
        // this, a cache plugin/CDN keeps serving the stored "normal" pages and
        // lockdown appears to do nothing (the most-reported lockdown problem).
        self::flush_page_caches();

        return [
            'success' => true,
            'message' => 'Site locked down and caches flushed. Public traffic now sees a maintenance page; logged-in admins and whitelisted IPs still have access. NOTE: if an external CDN caches HTML (e.g. a Cloudflare "Cache Everything" page rule), purge it there too - the plugin cannot evict an edge cache it has no API access to.',
        ];
    }

    private static function action_unlock_site(): array {
        delete_option( 'aswp_lockdown_active' );
        // Evict any cached maintenance page so normal content returns at once.
        self::flush_page_caches();
        return [ 'success' => true, 'message' => 'Lockdown lifted and caches flushed. The site is publicly accessible again.' ];
    }

    /**
     * Cancel an active "Force Password Reset for All Users".
     *
     * Without this there was NO way to call off a force-reset from the UI:
     * the global flag (aswp_force_pw_reset_active) only cleared itself once
     * the LAST flagged user changed their password. A single abandoned /
     * never-logging-in account (dead-email admin, service account) kept its
     * aswp_require_password_reset meta forever, so the flag never cleared and
     * every admin was perpetually bounced to profile.php - surviving even an
     * uninstall+reinstall. This action clears the global flag AND removes the
     * lingering per-user meta so the site is immediately released.
     */
    private static function action_clear_force_reset(): array {
        global $wpdb;
        // Nothing to cancel on this site: nothing is touched. Until 1.1.43
        // the flags were deleted all the same, and on a multisite network
        // that released accounts ANOTHER site's reset had flagged (a user
        // who belongs to both sites).
        if ( ! get_option( 'aswp_force_pw_reset_active' ) ) {
            return [
                'success' => false,
                'message' => 'No forced password reset is running on this site, so nothing was changed.',
            ];
        }
        delete_option( 'aswp_force_pw_reset_active' );
        if ( is_multisite() ) {
            // The users table is one for the whole network. Only this site's
            // users are released: until 1.1.43 cancelling on one site also
            // wiped the flags another site's reset had set.
            $cleared = 0;
            foreach ( get_users( [ 'fields' => 'ID' ] ) as $uid ) {
                if ( get_user_meta( $uid, 'aswp_require_password_reset', true ) ) {
                    delete_user_meta( $uid, 'aswp_require_password_reset' );
                    $cleared++;
                }
            }
        } else {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one-shot cleanup of a flag meta on an admin action
            $cleared = $wpdb->query( $wpdb->prepare(
                "DELETE FROM {$wpdb->usermeta} WHERE meta_key = %s",
                'aswp_require_password_reset'
            ) );
            // The rows went behind WordPress's user-meta cache. With a
            // persistent object cache a flag still cached there would keep
            // refusing the account after the reset was called off.
            if ( ! self::flush_user_meta_cache() ) {
                $cache_note = ' The object cache refused to be emptied, so an account whose data is still cached may stay locked until the cache entry expires: flush the object cache from your hosting panel or cache plugin now.';
            }
        }
        return [
            'success'         => true,
            'message'         => 'Forced password reset cancelled. ' . (int) $cleared . ' account flag(s) cleared; users are no longer required to reset.' . ( $cache_note ?? '' ),
            'reload_required' => true,
        ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 10 - Deactivate All Non-Essential Plugins
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_disable_plugins(): array {
        $active = (array) get_option( 'active_plugins', [] );

        // Keep this plugin active, everything else off.
        $keep    = [];
        $current = plugin_basename( ASWP_FILE );
        foreach ( $active as $plugin ) {
            if ( $plugin === $current ) $keep[] = $plugin;
        }

        // Store the list so they can be re-enabled. A list that is already
        // there is kept: until 1.1.43 a second click saved the list as it was
        // by then (Atlant Security alone) over the first, and the record of
        // which plugins had been active was gone.
        $earlier = get_option( 'aswp_disabled_plugins_backup' );
        $kept_earlier = is_array( $earlier ) && ! empty( $earlier );
        if ( ! $kept_earlier ) {
            update_option( 'aswp_disabled_plugins_backup', $active, false );
        }
        update_option( 'active_plugins', $keep );

        $disabled_count = count( $active ) - count( $keep );

        return [
            'success' => true,
            'message' => "$disabled_count plugin(s) deactivated. Only Atlant Security remains active. "
                . ( $kept_earlier
                    ? 'The list of active plugins saved the first time was kept, so Restore brings back the plugins that were active before the first deactivation.'
                    : 'A backup of the active plugin list has been saved - restore it from the button below.' ),
            'details' => [ 'backup' => $kept_earlier ? $earlier : $active, 'kept' => $keep ],
        ];
    }

    /**
     * Restore the previously-active plugin list saved by `action_disable_plugins`.
     *
     * Validates EVERY entry against on-disk plugin files before writing to
     * `active_plugins` - without this an attacker who has DB access (the
     * exact scenario PostBreach is designed for) could overwrite the backup
     * option with paths pointing at malware they planted, then trick the
     * admin into clicking "Restore" to silently activate it.
     */
    private static function action_restore_plugins(): array {
        $backup = (array) get_option( 'aswp_disabled_plugins_backup', [] );
        if ( empty( $backup ) ) {
            return [ 'success' => false, 'message' => 'No backup found. Plugins were not disabled by Atlant Security.' ];
        }

        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $known       = array_keys( get_plugins() );
        $plugin_root = wp_normalize_path( WP_PLUGIN_DIR );

        $valid    = [];
        $rejected = [];
        foreach ( $backup as $plugin_path ) {
            if ( ! is_string( $plugin_path ) || '' === $plugin_path ) {
                $rejected[] = '(non-string entry)';
                continue;
            }
            // Reject anything that looks like a traversal attempt or that
            // isn't a legitimate `slug/file.php` shape.
            if ( str_contains( $plugin_path, '..' ) || ! preg_match( '#^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+\.php)?$#', $plugin_path ) ) {
                $rejected[] = $plugin_path;
                continue;
            }
            // Confirm get_plugins() actually knows about it AND the file
            // exists on disk under WP_PLUGIN_DIR (no symlink escape).
            $abs = $plugin_root . '/' . $plugin_path;
            if ( ! in_array( $plugin_path, $known, true ) || ! is_file( $abs ) ) {
                $rejected[] = $plugin_path;
                continue;
            }
            $valid[] = $plugin_path;
        }

        update_option( 'active_plugins', $valid );
        delete_option( 'aswp_disabled_plugins_backup' );

        $msg = count( $valid ) . ' plugin(s) re-enabled from backup.';
        if ( ! empty( $rejected ) ) {
            $msg .= ' ' . count( $rejected ) . ' entr' . ( 1 === count( $rejected ) ? 'y was' : 'ies were' )
                  . ' rejected as invalid (see audit log).';
        }
        return [
            'success'  => true,
            'message'  => $msg,
            'restored' => $valid,
            'rejected' => $rejected,
        ];
    }

    // ══════════════════════════════════════════════════════════════════════════
    // ACTION 11 - Generate Breach Incident Report
    // ══════════════════════════════════════════════════════════════════════════
    private static function action_generate_report(): array {
        global $wpdb;

        $site         = get_bloginfo( 'name' );
        $url          = home_url();
        $generated    = current_time( 'mysql' );
        $wp_version   = get_bloginfo( 'version' );
        $php_version  = PHP_VERSION;
        $admin_email  = get_option( 'admin_email' );

        // Collect data points
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $recent_events = $wpdb->get_results( $wpdb->prepare(
            "SELECT event_type, severity, ip, url, description, created_at FROM {$wpdb->prefix}aswp_events ORDER BY created_at DESC LIMIT %d", 50
        ) );
        $blocked_ips   = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_blocked_ips" );
        $cutoff_7d     = wp_date( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );
        $waf_blocks    = $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s AND created_at >= %s", 'waf_block', $cutoff_7d
        ) );
        $login_fails   = $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s AND created_at >= %s", 'login_failed', $cutoff_7d
        ) );
        $quarantined   = class_exists( \FortressWP\Quarantine::class ) ? \FortressWP\Quarantine::entries() : [];
        $admin_audit   = get_option( 'aswp_admin_audit', [] );
        $keys_rotated  = get_option( 'aswp_keys_rotated_at', 'Never' );
        $lockdown      = get_option( 'aswp_lockdown_active' ) ? 'ACTIVE' : 'Inactive';
        $audit_log     = $wpdb->get_results( $wpdb->prepare(
            "SELECT user_id, username, action, description, ip, created_at FROM {$wpdb->prefix}aswp_audit_log ORDER BY created_at DESC LIMIT %d", 30
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        $report = [
            'meta' => [
                'report_type'  => 'Atlant Security Incident Report',
                'site_name'    => $site,
                'site_url'     => $url,
                'generated_at' => $generated,
                'generated_by' => wp_get_current_user()->user_login,
                'wp_version'   => $wp_version,
                'php_version'  => $php_version,
                'admin_email'  => $admin_email,
            ],
            'status_snapshot' => [
                'lockdown_status'       => $lockdown,
                'blocked_ips_total'     => (int) $blocked_ips,
                'waf_blocks_7d'         => (int) $waf_blocks,
                'login_failures_7d'     => (int) $login_fails,
                'quarantined_files'     => count( $quarantined ),
                'suspicious_admins'     => count( $admin_audit['results'] ?? [] ),
                'secret_keys_rotated'   => $keys_rotated,
            ],
            'recent_security_events' => $recent_events,
            'quarantined_files'      => $quarantined,
            'admin_audit'            => $admin_audit,
            'admin_audit_log'        => $audit_log,
        ];

        $filename = 'aswp-security-incident-report-' . wp_date( 'Y-m-d-Hi' ) . '.json';
        update_option( 'aswp_last_report', [
            'data'      => $report,
            'filename'  => $filename,
            'generated' => $generated,
        ], false );

        return [
            'success'   => true,
            'message'   => 'Incident report compiled. Download it below - include this file when reporting to your host or security team.',
            'filename'  => $filename,
            'report'    => $report,
        ];
    }

    /** New keys that still had to be pasted by hand, for the admin who rotated them. */
    public static function pending_keys_snippet(): string {
        $pending = get_transient( 'aswp_rotated_keys_snippet' );
        if ( ! is_array( $pending ) || (int) ( $pending['user'] ?? 0 ) !== get_current_user_id() ) {
            return '';
        }
        return (string) ( $pending['snippet'] ?? '' );
    }

    private static function action_forget_rotated_keys(): array {
        delete_transient( 'aswp_rotated_keys_snippet' );
        return [ 'success' => true, 'message' => 'The new keys are no longer stored by the plugin. Keep wp-config.php as you saved it.' ];
    }

    /**
     * The last incident report as a JSON download. It used to exist only in
     * the browser tab that generated it, and three of the actions a breach
     * response runs first log the admin out, so the report was gone by the
     * time anyone wanted to send it.
     */
    public static function ajax_download_report(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Unauthorized.', 'atlant-security' ), '', [ 'response' => 403 ] );
        }
        $last = get_option( 'aswp_last_report', [] );
        if ( ! is_array( $last ) || empty( $last['data'] ) ) {
            wp_die( esc_html__( 'No incident report has been generated yet.', 'atlant-security' ), '', [ 'response' => 404 ] );
        }
        self::audit( 'download_report', 'Downloaded the incident report generated ' . ( $last['generated'] ?? '' ) . '.' );

        nocache_headers();
        $name = sanitize_file_name( (string) ( $last['filename'] ?? 'atlant-incident-report.json' ) );
        header( 'Content-Type: application/json; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="' . $name . '"' );
        header( 'X-Content-Type-Options: nosniff' );
        echo wp_json_encode( $last['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        exit;
    }

    // ── Enforce password reset on login ───────────────────────────────────────
    //
    // Two kinds of forced reset exist.
    //
    // Started by 1.1.43 or later (the option holds RESET_BY_EMAIL): a flagged
    // account cannot be used at all. A login with the old password is ended
    // again at once and the user is sent to the "Lost your password?" page;
    // the emailed reset link, which proves control of the mailbox, is the
    // only way to a new password. The administrator who started the reset is
    // not flagged, so somebody can always cancel it. Safe Mode
    // (ASWP_SAFE_MODE in wp-config.php) switches this off.
    //
    // Started by an older version (any other true value): works exactly as
    // it did in that version, nothing added. Those versions flagged EVERY
    // account and cleared a flag only in two places, so on a shop most
    // customers who have long since changed their password are still
    // flagged; refusing the REST API or admin-ajax for flagged accounts
    // would stop their carts and checkouts the moment the site updates.
    // Running "Force Reset" again replaces such a reset with the new kind.
    //
    // What ends the requirement for a user is the same for both kinds, and
    // is registered on every site whether or not a reset is running there
    // (register_reset_listeners()).
    public static function enforce_password_reset(): void {
        self::register_reset_listeners();

        $state = get_option( 'aswp_force_pw_reset_active' );
        if ( ! $state ) return;

        if ( self::RESET_BY_EMAIL === (int) $state ) {
            if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

            // A flagged account is refused everywhere a password or a session
            // is not what is being fixed: the REST API, XML-RPC, application
            // passwords and admin-ajax.
            add_action( 'init', [ __CLASS__, 'reset_gate_request' ], 0 );
            add_filter( 'rest_authentication_errors', [ __CLASS__, 'reset_gate_rest' ], PHP_INT_MAX );
            add_filter( 'authenticate', [ __CLASS__, 'reset_gate_xmlrpc' ], PHP_INT_MAX );
            add_filter( 'wp_is_application_passwords_available_for_user', [ __CLASS__, 'reset_gate_app_passwords' ], PHP_INT_MAX, 2 );

            // Priority 30: after TwoFA::on_login (10). A user with a second
            // factor is challenged first; when the challenge is passed TwoFA
            // fires wp_login again and this runs.
            add_action( 'wp_login', [ __CLASS__, 'reset_gate_login' ], 30, 2 );
            add_filter( 'login_message', [ __CLASS__, 'reset_login_message' ] );
            return;
        }

        // ── A reset started before 1.1.43: as it was ─────────────────────

        // Redirect on initial login.
        //
        // Priority 30 is deliberate: it MUST run AFTER TwoFA::on_login (which
        // is hooked to wp_login at priority 10). 2FA enforcement works by
        // destroying the just-created session and bouncing the user through a
        // challenge. If this redirect ran first (the old priority 10, which
        // won on registration order), it exited WITHOUT destroying the
        // session - so a 2FA-required user logging in with only a password
        // during a force-reset window kept a fully authenticated session and
        // never saw the 2FA challenge (usable via REST/XML-RPC/app passwords -
        // exactly the hole TwoFA::on_login was written to close). Running last
        // means 2FA challenges first; once 2FA completes it re-fires wp_login
        // and this redirect then sends the user to the password-change screen.
        add_action( 'wp_login', function ( $user_login, $user ) {
            if ( get_user_meta( $user->ID, 'aswp_require_password_reset', true ) ) {
                wp_safe_redirect( admin_url( 'profile.php?aswp_reset=1' ) );
                exit;
            }
        }, 30, 2 );

        // Block ALL admin pages except profile.php until password is changed
        add_action( 'admin_init', function () {
            if ( wp_doing_ajax() || ! is_user_logged_in() ) return;
            $user = wp_get_current_user();
            if ( ! get_user_meta( $user->ID, 'aswp_require_password_reset', true ) ) return;

            // Allow profile.php (where they change password)
            global $pagenow;
            if ( $pagenow === 'profile.php' ) return;

            wp_safe_redirect( admin_url( 'profile.php?aswp_reset=1' ) );
            exit;
        }, 0 );

        // Show banner on profile page
        add_action( 'admin_notices', function () {
            if ( ! isset( $_GET['aswp_reset'] ) ) return; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only admin notice
            echo '<div class="notice notice-error"><p><strong>Security Notice:</strong> You must change your password before continuing. Update your password below.</p></div>';
        } );
    }

    /** Stored password hashes seen in `password_reset`, by user ID, for reset_check_watched(). */
    private static array $reset_watch = [];

    /**
     * What ends the requirement for a user: the password having really
     * changed, wherever and however that happens.
     *
     * Registered on every request and on every site, also where no reset is
     * running. Until 1.1.43 it was registered only where the option was set:
     * on a multisite network WordPress handles the emailed reset link on the
     * MAIN site, where it is not, so a user of another site set a new
     * password, stayed flagged, and was sent back to "Lost your password?"
     * on every login.
     *
     * Until 1.1.43 the flag was also cleared on `password_reset`, which
     * WordPress fires BEFORE it writes the new password, and the listener
     * then loaded every remaining flagged user with all their meta. On a
     * large site that ran out of memory: the flag was gone, the password was
     * never written, and the old password opened the account again. Now:
     *   - after_password_reset, woocommerce_customer_reset_password: fired
     *     after the new password is stored;
     *   - profile_update: the profile form, WooCommerce's account page, an
     *     administrator editing the user, WP-CLI. The stored hash is compared;
     *   - password_reset alone (another plugin's own reset form): the stored
     *     hash is noted, and compared again when the request ends.
     */
    private static function register_reset_listeners(): void {
        add_action( 'after_password_reset', [ __CLASS__, 'reset_password_changed' ] );
        add_action( 'woocommerce_customer_reset_password', [ __CLASS__, 'reset_password_changed' ] );
        add_action( 'password_reset', [ __CLASS__, 'reset_password_changing' ] );
        add_action( 'shutdown', [ __CLASS__, 'reset_check_watched' ] );
        add_action( 'profile_update', [ __CLASS__, 'reset_profile_updated' ], 10, 2 );
    }

    /** `after_password_reset`, `woocommerce_customer_reset_password`: the new password is stored. */
    public static function reset_password_changed( $user = null ): void {
        $user_id = $user instanceof \WP_User ? (int) $user->ID : 0;
        if ( self::reset_pending( $user_id ) ) {
            self::clear_reset_flag( $user_id );
        }
    }

    /** `password_reset`: a new password is about to be stored. Nothing is cleared yet. */
    public static function reset_password_changing( $user = null ): void {
        $user_id = $user instanceof \WP_User ? (int) $user->ID : 0;
        if ( ! self::reset_pending( $user_id ) || isset( self::$reset_watch[ $user_id ] ) ) {
            return;
        }
        // Compared again by reset_check_watched() when the request ends.
        self::$reset_watch[ $user_id ] = self::stored_password_hash( $user_id );
    }

    /** `shutdown`: clear the flag of every watched user whose stored password is no longer the one seen. */
    public static function reset_check_watched(): void {
        foreach ( self::$reset_watch as $user_id => $before ) {
            if ( ! self::reset_pending( (int) $user_id ) ) {
                continue;
            }
            $now = self::stored_password_hash( (int) $user_id );
            if ( '' !== $before && '' !== $now && $now !== $before ) {
                self::clear_reset_flag( (int) $user_id );
            }
        }
        self::$reset_watch = [];
    }

    /** `profile_update`: a user was saved. Clears the flag when the stored password changed with it. */
    public static function reset_profile_updated( $user_id = 0, $old_user_data = null ): void {
        $user_id = (int) $user_id;
        if ( ! self::reset_pending( $user_id ) ) {
            return;
        }
        if ( is_object( $old_user_data ) && isset( $old_user_data->user_pass ) ) {
            $now     = self::stored_password_hash( $user_id );
            $changed = '' !== $now && $now !== (string) $old_user_data->user_pass;
        } else {
            // Fired by other code without the earlier user data: go by the
            // profile form's password field, as before 1.1.43.
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only tested for being filled in; nonce verified by WP core
            $changed = isset( $_POST['pass1'] ) && ! empty( $_POST['pass1'] );
        }
        if ( $changed ) {
            self::clear_reset_flag( $user_id );
        }
    }

    /** The password hash as it is in the database right now (not from the user cache). */
    private static function stored_password_hash( int $user_id ): string {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- the cached user object may be older than the row
        return (string) $wpdb->get_var( $wpdb->prepare( "SELECT user_pass FROM {$wpdb->users} WHERE ID = %d", $user_id ) );
    }

    /** Take the flag off one account and, when it was the last one, end the reset. */
    private static function clear_reset_flag( int $user_id ): void {
        delete_user_meta( $user_id, 'aswp_require_password_reset' );
        self::settle_reset();
    }

    /**
     * End the reset on this site when no flagged account is left on it.
     *
     * One row is asked for (LIMIT 1); users are never loaded. Also called by
     * the Post-Breach page, because on a multisite network the last user may
     * have set the new password on another site, where this site's option
     * cannot be seen.
     */
    public static function settle_reset(): void {
        global $wpdb;
        if ( ! get_option( 'aswp_force_pw_reset_active' ) ) {
            return;
        }
        // "Force Reset" has set the option and is still writing the flags.
        if ( get_transient( 'aswp_force_pw_reset_starting' ) ) {
            return;
        }
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- one indexed row, on a password change or on the Post-Breach page
        if ( is_multisite() ) {
            $left = $wpdb->get_var( $wpdb->prepare(
                "SELECT f.user_id FROM {$wpdb->usermeta} f INNER JOIN {$wpdb->usermeta} c ON c.user_id = f.user_id AND c.meta_key = %s
                 WHERE f.meta_key = %s AND f.meta_value NOT IN ('', '0') LIMIT 1",
                $wpdb->get_blog_prefix() . 'capabilities',
                'aswp_require_password_reset'
            ) );
        } else {
            $left = $wpdb->get_var( $wpdb->prepare(
                "SELECT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value NOT IN ('', '0') LIMIT 1",
                'aswp_require_password_reset'
            ) );
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        if ( null === $left && '' === (string) $wpdb->last_error ) {
            delete_option( 'aswp_force_pw_reset_active' );
        }
    }

    /** True while this account still has to set a new password. */
    private static function reset_pending( int $user_id ): bool {
        return $user_id > 0 && (bool) get_user_meta( $user_id, 'aswp_require_password_reset', true );
    }

    /** Where a flagged user is sent: WordPress's own "Lost your password?" page. */
    private static function reset_url(): string {
        return add_query_arg( 'aswp_reset', 'required', wp_lostpassword_url() );
    }

    /** End every session of an account and forget it for the rest of this request. */
    private static function reset_end_sessions( int $user_id ): void {
        // Not wp_logout(): that ends the session named in the request's
        // cookie, and a session created earlier in this same request (a login
        // that has just succeeded) is not in the cookie yet.
        if ( class_exists( '\\WP_Session_Tokens' ) ) {
            \WP_Session_Tokens::get_instance( $user_id )->destroy_all();
        }
        wp_clear_auth_cookie();
        wp_set_current_user( 0 );
    }

    /**
     * `wp_login` (reset by emailed link): a flagged user who has just logged
     * in with the old password is logged out again and sent to the "Lost your
     * password?" page.
     */
    public static function reset_gate_login( $user_login = '', $user = null ): void {
        if ( ! $user instanceof \WP_User ) {
            $user = is_scalar( $user_login ) ? get_user_by( 'login', (string) $user_login ) : false;
            if ( ! $user ) return;
        }
        if ( ! self::reset_pending( (int) $user->ID ) ) return;

        self::reset_end_sessions( (int) $user->ID );

        if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
            // The second step of this plugin's own two-factor login answers
            // with an address to go to. Any other AJAX login gets no session
            // and whatever answer its own code gives.
            $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? (string) wp_unslash( $_REQUEST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with one fixed name
            if ( 'aswp_2fa_validate' === $action ) {
                wp_send_json_success( [ 'redirect' => self::reset_url() ] );
            }
            return;
        }
        if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || self::looks_like_rest_request() || headers_sent() ) {
            return;
        }
        wp_safe_redirect( self::reset_url() );
        exit;
    }

    /** `login_message`: say why the user landed on the "Lost your password?" page. */
    public static function reset_login_message( $message = '' ) {
        if ( ! isset( $_GET['aswp_reset'] ) ) return $message; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only
        return '<p class="message">' . esc_html( self::RESET_NOTICE ) . '</p>' . ( is_string( $message ) ? $message : '' );
    }

    /**
     * `init`, priority 0 (reset by emailed link): a request that arrives with
     * the session cookie of a flagged account. Such a session should not
     * exist (they were all ended, and a login is ended again at once), but a
     * plugin that signs users in on its own could create one, and so could a
     * cache that kept an ended session alive. It is ended here.
     */
    public static function reset_gate_request(): void {
        if ( defined( 'WP_CLI' ) && WP_CLI ) return;
        if ( ! is_user_logged_in() ) return;
        $user_id = (int) get_current_user_id();
        if ( ! self::reset_pending( $user_id ) ) return;

        $ajax = function_exists( 'wp_doing_ajax' ) && wp_doing_ajax();

        self::reset_end_sessions( $user_id );

        if ( $ajax ) {
            wp_send_json_error( [ 'message' => self::RESET_API_NOTICE ], 403 );
        }
        // The REST API and XML-RPC go on without a user and answer for
        // themselves; the login page is where the user is being sent anyway.
        if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || self::looks_like_rest_request() || self::is_login_request() || headers_sent() ) {
            return;
        }
        wp_safe_redirect( self::reset_url() );
        exit;
    }

    /** `rest_authentication_errors`, last: no REST API for a flagged account, however it authenticated. */
    public static function reset_gate_rest( $result = null ) {
        if ( self::reset_pending( (int) get_current_user_id() ) ) {
            return new \WP_Error( 'aswp_password_reset_required', self::RESET_API_NOTICE, [ 'status' => 403 ] );
        }
        return $result;
    }

    /** `authenticate`, last: no XML-RPC login for a flagged account. */
    public static function reset_gate_xmlrpc( $user = null ) {
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && $user instanceof \WP_User && self::reset_pending( (int) $user->ID ) ) {
            return new \WP_Error( 'aswp_password_reset_required', self::RESET_API_NOTICE );
        }
        return $user;
    }

    /** `wp_is_application_passwords_available_for_user`: application passwords do not work for a flagged account. */
    public static function reset_gate_app_passwords( $available = true, $user = null ) {
        if ( $user instanceof \WP_User && self::reset_pending( (int) $user->ID ) ) {
            return false;
        }
        return $available;
    }

    // ── Lockdown middleware ────────────────────────────────────────────────────
    public static function enforce_lockdown(): void {
        if ( ! get_option( 'aswp_lockdown_active' ) ) return;
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

        // Tell page-cache plugins NOT to cache this request, so the lockdown
        // response (or a slipped-through normal render) is never stored and
        // served to others - and so lifting lockdown isn't defeated by a
        // freshly-cached maintenance page. These constants are honoured by
        // WP Rocket, W3TC, WP Super Cache, LiteSpeed, Batcache, and others.
        if ( ! defined( 'DONOTCACHEPAGE' ) )   define( 'DONOTCACHEPAGE', true );
        if ( ! defined( 'DONOTCACHEOBJECT' ) ) define( 'DONOTCACHEOBJECT', true );
        if ( ! defined( 'DONOTCACHEDB' ) )     define( 'DONOTCACHEDB', true );

        // Front end. The gate runs on `init`, before anything handles a form.
        // Until 1.1.42 it ran only on `template_redirect`, which is after
        // WooCommerce's checkout and login handlers (wc-ajax, wp_loaded) and
        // is never reached by wp-comments-post.php, so a site "in lockdown"
        // still took orders, registrations and comments. The later hook is
        // kept as a second line.
        add_action( 'init',              [ __CLASS__, 'early_lockdown_gate' ], 2 );
        add_action( 'template_redirect', [ __CLASS__, 'lockdown_gate' ], 0 );

        // REST API
        add_filter( 'rest_authentication_errors', function ( $result ) {
            if ( self::is_lockdown_exempt() ) return $result;
            return new \WP_Error( 'aswp_lockdown', 'Site is in emergency lockdown.', [ 'status' => 503 ] );
        }, 0 );

        // XML-RPC
        add_filter( 'xmlrpc_enabled', function ( $enabled ) {
            if ( self::is_lockdown_exempt() ) return $enabled;
            return false;
        }, 0 );

        // wp-admin and admin-ajax for everyone who is not exempt. Previously
        // only AJAX was gated here, so an already-logged-in Editor, Shop
        // Manager - or the compromised low-privilege account the lockdown
        // exists to contain - kept full wp-admin access during "lockdown".
        // wp-login.php itself stays reachable on purpose: administrators must
        // still be able to sign in to lift the lockdown, and brute-force
        // protection covers that page independently.
        add_action( 'admin_init', function () {
            if ( self::is_lockdown_exempt() ) return;
            if ( wp_doing_ajax() ) {
                // The second step of an administrator's own login (entering
                // or re-sending the 2FA code) goes through admin-ajax.php
                // before they are logged in. Blocking it kept them out.
                $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? (string) wp_unslash( $_REQUEST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with two fixed names
                if ( in_array( $action, [ 'aswp_2fa_validate', 'aswp_2fa_resend' ], true ) ) {
                    return;
                }
                wp_send_json_error( [ 'message' => 'Site is in emergency lockdown.' ], 503 );
            }
            self::lockdown_gate();
        }, 0 );
    }

    private static function is_lockdown_exempt(): bool {
        if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) return true;
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( \FortressWP\RequestLogger::get_real_ip() ) ) return true;
        return false;
    }

    /**
     * The login page: the real wp-login.php, or the custom login address.
     *
     * It must stay reachable during lockdown, or the administrator who
     * switched lockdown on cannot sign back in to lift it. Until 1.1.42 the
     * custom login address was served on template_redirect at priority 1 and
     * this gate ran at priority 0, so with both features on a logged-out
     * administrator saw "Site Temporarily Offline" at their own login address.
     */
    private static function is_login_request(): bool {
        if ( 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) {
            // $pagenow comes from PHP_SELF, and on servers that leave PHP_SELF
            // empty WordPress falls back to the address. Where the script's
            // real name is known it has to agree.
            $script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? basename( (string) wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with a fixed name
            if ( '' === $script || 'wp-login.php' === $script ) {
                return true;
            }
        }
        return class_exists( __NAMESPACE__ . '\\CustomLoginURL' ) && CustomLoginURL::is_login_request();
    }

    /** Form data taken out of the request by hold_post(), until release_post() puts it back. */
    private static ?array $held_post = null;

    /**
     * Take the submitted form data out of the request until $hook fires.
     *
     * Letting a request THROUGH the gate (the login page, the 2FA step) lets
     * all of it through: every plugin's own form handlers on `init` and
     * `wp_loaded` run before the login code does. A visitor who is not
     * exempt could post a shop's registration or checkout form to
     * /wp-login.php and have it handled during lockdown. With the form data
     * out of the way those handlers find nothing to act on; it is put back
     * the moment the login code itself starts ($hook), which is after them.
     * Only `action` stays visible: wp-login.php and admin-ajax.php route on
     * it before that point.
     */
    private static function hold_post( string ...$hooks ): void {
        if ( empty( $_POST ) || null !== self::$held_post ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- moved aside untouched, not read
            return;
        }
        self::$held_post = $_POST; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $keep            = array_intersect_key( $_POST, [ 'action' => 1 ] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $_POST           = $keep;
        $_REQUEST        = array_merge( $_GET, $keep ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the same merge WordPress does
        foreach ( $hooks as $hook ) {
            add_action( $hook, [ __CLASS__, 'release_post' ], PHP_INT_MIN );
        }
    }

    /** Put back what hold_post() took out. */
    public static function release_post(): void {
        if ( null === self::$held_post ) {
            return;
        }
        $_POST           = self::$held_post;
        $_REQUEST        = array_merge( $_GET, $_POST ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.NonceVerification.Missing
        self::$held_post = null;
    }

    /**
     * Lockdown gate on `init`, for EVERY request: front end, wp-admin,
     * admin-ajax, the REST API, XML-RPC. Nothing is waved through to a later
     * gate because of how the address looks: form handlers on `wp_loaded`
     * run for all of them, and "?rest_route=x" can be put on any address
     * (wp-comments-post.php?rest_route=x never reaches the REST API, so a
     * REST-only gate never sees it). Only the format of the answer differs.
     *
     * Let through: scheduled tasks and WP-CLI, administrators and whitelisted
     * addresses, the login page, and the two-factor step of a login.
     *
     * During lockdown the REST API therefore answers 503 to anyone who is not
     * an administrator signed in through the browser (or on a whitelisted
     * address), including clients that use an application password.
     */
    public static function early_lockdown_gate(): void {
        if ( defined( 'WP_CLI' ) && WP_CLI ) return;
        if ( self::is_lockdown_exempt() )    return;

        if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
            // Scheduled tasks run; a form posted to wp-cron.php does not.
            $_POST    = [];
            $_REQUEST = $_GET; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- wp-cron.php reads only its own query argument
            return;
        }

        if ( self::is_login_request() ) {
            self::hold_post( 'login_init' );
            return;
        }

        if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
            // The second step of an administrator's own login (entering or
            // re-sending the 2FA code) goes through admin-ajax.php before
            // they are logged in. The name is compared as sent: admin-ajax.php
            // dispatches on it as sent, too.
            $action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? (string) wp_unslash( $_REQUEST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with two fixed names
            if ( in_array( $action, [ 'aswp_2fa_validate', 'aswp_2fa_resend' ], true ) ) {
                self::hold_post( 'wp_ajax_nopriv_' . $action, 'wp_ajax_' . $action );
                return;
            }
            wp_send_json_error( [ 'message' => 'Site is in emergency lockdown.' ], 503 );
        }

        if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || self::looks_like_rest_request() ) {
            nocache_headers();
            wp_send_json( [
                'code'    => 'aswp_lockdown',
                'message' => 'Site is in emergency lockdown.',
                'data'    => [ 'status' => 503 ],
            ], 503 );
        }

        self::lockdown_gate();
    }

    private static function looks_like_rest_request(): bool {
        if ( isset( $_GET['rest_route'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing only
            return true;
        }
        $uri    = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared only
        $prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
        return str_contains( (string) strtok( $uri, '?' ), '/' . trim( $prefix, '/' ) . '/' );
    }

    public static function lockdown_gate(): void {
        if ( self::is_lockdown_exempt() ) return;
        if ( self::is_login_request() )   return;

        $msg = get_option( 'aswp_lockdown_message', 'This site is temporarily offline for emergency maintenance.' );
        status_header( 503 );
        // Never let the maintenance page be cached by browsers, proxies, or a
        // CDN - otherwise it could outlive the lockdown and keep showing after
        // it is lifted.
        nocache_headers();
        header( 'Retry-After: 3600' );
        wp_register_style( 'aswp-lockdown', ASWP_URL . 'includes/assets/css/lockdown-page.css', [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-lockdown' );
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Site Offline</title>';
        wp_print_styles( 'aswp-lockdown' );
        echo '</head><body><div class="card"><div class="icon">🔒</div><h1>Site Temporarily Offline</h1><p>' . esc_html( $msg ) . '</p></div></body></html>';
        exit;
    }

    // ── Helpers ────────────────────────────────────────────────────────────────
    private static function audit( string $action, string $message ): void {
        global $wpdb;
        $user = wp_get_current_user();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => $user->ID,
                'username'    => $user->user_login,
                'action'      => 'breach_action:' . $action,
                'object_type' => 'breach',
                'description' => $message,
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    public static function get_action_definitions(): array {
        // Where the emailed-link reset cannot work (see runs_on_main_site())
        // the card says what the button will do there.
        $reset_desc    = 'Every other user account is flagged and logged out. To get back in, each user has to set a new password through the "Lost your password?" email link; the old password no longer opens the account. Your own account stays signed in so that you can cancel this: change your own password yourself.';
        $reset_confirm = 'All other users will be logged out and can only get back in through the emailed password reset link. Make sure this site can send email first. Continue?';
        if ( ! self::runs_on_main_site() ) {
            $reset_desc    = 'Every other user account is flagged and logged out. After logging in again each user is sent to their profile page to set a new password. The stricter reset (through the emailed link only) needs the plugin to be active for the whole network or on the main site, where WordPress handles those links. Your own account stays signed in so that you can cancel this: change your own password yourself.';
            $reset_confirm = 'All other users will be logged out and must set a new password on their profile page after logging in. Continue?';
        }
        return [
            [
                'id'       => 'terminate_sessions',
                'icon'     => '⚡',
                'title'    => 'Terminate All Active Sessions',
                'desc'     => 'Immediately destroys every login session across all user accounts. Everyone is logged out right now - including you after this action completes.',
                'severity' => 'high',
                'confirm'  => 'This will log out EVERY user on the site, including you. You\'ll need to log back in. Continue?',
                'btn'      => 'Terminate All Sessions',
            ],
            [
                'id'       => 'force_password_reset',
                'icon'     => '🔑',
                'title'    => 'Require Password Reset for All Users',
                'desc'     => $reset_desc,
                'severity' => 'high',
                'confirm'  => $reset_confirm,
                'btn'      => 'Force Reset for All Users',
            ],
            [
                'id'       => 'rotate_secret_keys',
                'icon'     => '🔐',
                'title'    => 'Rotate WordPress Secret Keys & Salts',
                'desc'     => 'Generates fresh authentication keys from WordPress.org and stores them. Every existing login cookie and session token becomes invalid instantly - the cryptographic equivalent of changing all your locks.',
                'severity' => 'high',
                'confirm'  => 'All cookies and sessions will be invalidated site-wide. You\'ll need to log in again. Continue?',
                'btn'      => 'Rotate All Keys',
            ],
            [
                'id'       => 'reinstall_core',
                'icon'     => '⬇️',
                'title'    => 'Reinstall WordPress Core',
                'desc'     => 'Downloads a clean copy of WordPress from WordPress.org and overwrites all core files (wp-admin/, wp-includes/, root PHP files). Your content, plugins, and themes in wp-content/ are untouched.',
                'severity' => 'medium',
                'confirm'  => 'WordPress core files will be overwritten with a fresh download. This may take a minute. Continue?',
                'btn'      => 'Reinstall Core Files',
            ],
            [
                'id'       => 'reinstall_plugins',
                'icon'     => '🔄',
                'title'    => 'Reinstall All Repository Plugins',
                'desc'     => 'Re-downloads and reinstalls every plugin hosted on WordPress.org, replacing their files entirely. Premium plugins not in the repository are skipped. Active plugins remain active.',
                'severity' => 'medium',
                'confirm'  => 'All free WordPress.org plugins will be reinstalled from scratch. This may take several minutes. Continue?',
                'btn'      => 'Reinstall Free Plugins',
            ],
            [
                'id'       => 'audit_admins',
                'icon'     => '👤',
                'title'    => 'Audit Administrator Accounts',
                'desc'     => 'Scans all administrator accounts for suspicious patterns: recently created accounts, hex-string usernames (a classic backdoor pattern), accounts that have never logged in, and other indicators of attacker-created accounts.',
                'severity' => 'low',
                'confirm'  => null,
                'btn'      => 'Run Admin Audit',
            ],
            [
                'id'       => 'revoke_app_passwords',
                'icon'     => '🚫',
                'title'    => 'Revoke All Application Passwords',
                'desc'     => 'Deletes every application password for all users. Application passwords allow external tools to authenticate via REST API or XML-RPC - revoking them cuts off any attacker using stolen app passwords.',
                'severity' => 'medium',
                'confirm'  => 'All application passwords for all users will be permanently deleted. Apps using them will lose access. Continue?',
                'btn'      => 'Revoke App Passwords',
            ],
            [
                'id'       => 'clear_transients',
                'icon'     => '🗑️',
                'title'    => 'Purge Transients & All Caches',
                'desc'     => 'Deletes all transients from the database, flushes the object cache, and clears compatible caching plugins (WP Rocket, W3 Total Cache, WP Super Cache, SiteGround Optimizer). Removes potentially poisoned cached responses.',
                'severity' => 'low',
                'confirm'  => null,
                'btn'      => 'Purge All Caches',
            ],
            [
                'id'       => 'lockdown_site',
                'icon'     => '🔒',
                'title'    => 'Emergency Site Lockdown',
                'desc'     => 'Immediately takes the site offline for all public visitors - they see a maintenance message instead of any content. Admins on the IP Whitelist can still access wp-admin normally. Use this while you clean up.',
                'severity' => 'critical',
                'confirm'  => 'The entire site will go offline for all public visitors. Whitelisted IPs can still access wp-admin. Continue?',
                'btn'      => 'Activate Lockdown',
            ],
            [
                'id'       => 'disable_plugins',
                'icon'     => '🛑',
                'title'    => 'Deactivate All Non-Essential Plugins',
                'desc'     => 'Deactivates every plugin except Atlant Security. A backup of your active plugin list is saved so you can restore them with one click once the site is clean. Useful for isolating which plugin was exploited.',
                'severity' => 'high',
                'confirm'  => 'All plugins except Atlant Security will be deactivated. Your active plugin list is backed up for easy restoration. Continue?',
                'btn'      => 'Deactivate All Plugins',
            ],
            [
                'id'       => 'generate_report',
                'icon'     => '📄',
                'title'    => 'Generate Incident Report',
                'desc'     => 'Compiles a full security incident report including recent events, WAF activity, quarantined files, admin audit results, and actions taken - ready to share with your hosting provider or security team.',
                'severity' => 'low',
                'confirm'  => null,
                'btn'      => 'Generate Report',
            ],
        ];
    }
}

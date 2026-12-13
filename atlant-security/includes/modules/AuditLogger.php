<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Audit Logger - tracks security-relevant WordPress admin actions.
 *
 * All writes are buffered in memory and flushed once at shutdown,
 * so hooking into save_post / plugin activation / etc. adds zero
 * latency to the actual operation.
 */
class AuditLogger {

    /** Buffered audit entries to write at shutdown. */
    private static array $buffer = [];

    /** Whether the shutdown hook is registered. */
    private static bool $shutdown_registered = false;

    public static function init(): void {
        if ( ! get_option( 'aswp_audit_log_enabled', true ) ) {
            return;
        }

        // ── Plugin lifecycle ───────────────────────────────────────────────
        add_action( 'activated_plugin',   [ __CLASS__, 'on_plugin_activated' ], 10, 2 );
        add_action( 'deactivated_plugin', [ __CLASS__, 'on_plugin_deactivated' ] );
        add_action( 'deleted_plugin',     [ __CLASS__, 'on_plugin_deleted' ], 10, 2 );
        add_action( 'upgrader_process_complete', [ __CLASS__, 'on_upgrade_complete' ], 10, 2 );

        // ── Theme changes ──────────────────────────────────────────────────
        add_action( 'switch_theme', [ __CLASS__, 'on_theme_switch' ], 10, 3 );

        // ── User management ────────────────────────────────────────────────
        add_action( 'user_register',  [ __CLASS__, 'on_user_created' ] );
        add_action( 'delete_user',    [ __CLASS__, 'on_user_deleted' ], 10, 2 );
        add_action( 'set_user_role',  [ __CLASS__, 'on_role_changed' ], 10, 3 );

        // ── Content deletion (security-relevant, not edits) ────────────────
        add_action( 'before_delete_post', [ __CLASS__, 'on_post_deleted' ], 10, 2 );

        // ── Core option changes that affect security ───────────────────────
        add_action( 'update_option_users_can_register', [ __CLASS__, 'on_registration_toggle' ], 10, 2 );
        add_action( 'update_option_default_role',       [ __CLASS__, 'on_default_role_change' ], 10, 2 );
    }

    // ═══════════════════════════════════════════════════════════════════════
    // HOOK CALLBACKS
    // ═══════════════════════════════════════════════════════════════════════

    // Hook callbacks below are deliberately untyped: WordPress core and other
    // plugins fire these actions with whatever they have, and a typed
    // parameter turns a null or a missing argument into a fatal in this file.
    public static function on_plugin_activated( $plugin = '', $network_wide = false ): void {
        $plugin = is_scalar( $plugin ) ? (string) $plugin : '';
        $name = self::plugin_name( $plugin );
        self::queue( 'plugin_activated', 'plugin', $plugin, sprintf( 'Plugin activated: %s', $name ) );
    }

    public static function on_plugin_deactivated( $plugin = '' ): void {
        $plugin = is_scalar( $plugin ) ? (string) $plugin : '';
        $name = self::plugin_name( $plugin );
        self::queue( 'plugin_deactivated', 'plugin', $plugin, sprintf( 'Plugin deactivated: %s', $name ) );
    }

    public static function on_plugin_deleted( $plugin = '', $deleted = false ): void {
        $plugin = is_scalar( $plugin ) ? (string) $plugin : '';
        if ( $deleted ) {
            self::queue( 'plugin_deleted', 'plugin', $plugin, sprintf( 'Plugin deleted: %s', $plugin ) );
        }
    }

    /**
     * @param \WP_Upgrader                                    $upgrader
     * @param array{action: string, type: string, plugins?: string[], themes?: string[]} $data
     */
    public static function on_upgrade_complete( $upgrader, $data = [] ): void {
        if ( ! is_array( $data ) ) return;
        $action = $data['action'] ?? '';
        $type   = $data['type']   ?? '';

        if ( 'update' === $action && 'plugin' === $type && ! empty( $data['plugins'] ) ) {
            foreach ( $data['plugins'] as $plugin ) {
                $name = self::plugin_name( $plugin );
                self::queue( 'plugin_updated', 'plugin', $plugin, sprintf( 'Plugin updated: %s', $name ) );
            }
        }

        if ( 'update' === $action && 'theme' === $type && ! empty( $data['themes'] ) ) {
            foreach ( $data['themes'] as $theme ) {
                self::queue( 'theme_updated', 'theme', $theme, sprintf( 'Theme updated: %s', $theme ) );
            }
        }

        if ( 'install' === $action && 'plugin' === $type ) {
            self::queue( 'plugin_installed', 'plugin', '', 'New plugin installed' );
        }

        if ( 'install' === $action && 'theme' === $type ) {
            self::queue( 'theme_installed', 'theme', '', 'New theme installed' );
        }
    }

    public static function on_theme_switch( $new_name = '', $new_theme = null, $old_theme = null ): void {
        if ( ! $new_theme instanceof \WP_Theme ) return;
        $new_name = is_scalar( $new_name ) ? (string) $new_name : $new_theme->get( 'Name' );
        $old_name = $old_theme instanceof \WP_Theme ? $old_theme->get( 'Name' ) : 'unknown';
        self::queue(
            'theme_switched',
            'theme',
            $new_theme->get_stylesheet(),
            sprintf( 'Theme switched from "%s" to "%s"', $old_name, $new_name )
        );
    }

    public static function on_user_created( int $user_id ): void {
        // WordPress gives a new account its role just before user_register
        // fires; that role change is part of "User created", so the entry
        // already queued for it is dropped. Later role grants are kept.
        self::$buffer = array_values( array_filter(
            self::$buffer,
            static fn( array $e ): bool => ! ( 'user_role_changed' === $e['action'] && (string) $user_id === $e['object_id'] )
        ) );
        $user = get_userdata( $user_id );
        $name = $user ? $user->user_login : "ID:{$user_id}";
        $role = $user ? implode( ', ', $user->roles ) : '';
        self::queue( 'user_created', 'user', (string) $user_id, sprintf( 'User created: %s (role: %s)', $name, $role ) );
    }

    public static function on_user_deleted( int $user_id, ?int $reassign ): void {
        $user = get_userdata( $user_id );
        $name = $user ? $user->user_login : "ID:{$user_id}";
        self::queue( 'user_deleted', 'user', (string) $user_id, sprintf( 'User deleted: %s', $name ) );
    }

    public static function on_role_changed( $user_id, $new_role = '', $old_roles = [] ): void {
        $user_id   = (int) $user_id;
        $new_role  = is_scalar( $new_role ) ? (string) $new_role : '';
        $old_roles = is_array( $old_roles ) ? $old_roles : [];
        $user     = get_userdata( $user_id );
        $name     = $user ? $user->user_login : "ID:{$user_id}";
        $old_role = $old_roles ? implode( ', ', $old_roles ) : 'none';
        self::queue( 'user_role_changed', 'user', (string) $user_id, sprintf( 'User role changed: %s (%s → %s)', $name, $old_role, $new_role ) );
    }

    public static function on_post_deleted( $post_id, $post = null ): void {
        // Pre-5.5-style callers fire deleted_post with only the ID.
        if ( ! $post instanceof \WP_Post ) {
            $post = get_post( (int) $post_id );
            if ( ! $post ) return;
        }
        $post_id = (int) $post_id;
        // Only log meaningful content types, not revisions/nav_menu_items/etc.
        if ( in_array( $post->post_type, [ 'revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'wp_global_styles' ], true ) ) {
            return;
        }
        self::queue( 'post_deleted', $post->post_type, (string) $post_id, sprintf( '%s deleted: "%s"', ucfirst( $post->post_type ), $post->post_title ) );
    }

    /**
     * @param string $old_value
     * @param string $new_value
     */
    public static function on_registration_toggle( $old_value, $new_value ): void {
        $state = $new_value ? 'enabled' : 'disabled';
        self::queue( 'registration_toggled', 'option', 'users_can_register', sprintf( 'User registration %s', $state ) );
    }

    /**
     * @param string $old_value
     * @param string $new_value
     */
    public static function on_default_role_change( $old_value, $new_value ): void {
        self::queue( 'default_role_changed', 'option', 'default_role', sprintf( 'Default user role changed from "%s" to "%s"', $old_value, $new_value ) );
    }

    // ═══════════════════════════════════════════════════════════════════════
    // BUFFERED WRITE
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Add an entry to the in-memory buffer.
     */
    private static function queue( string $action, string $object_type, string $object_id, string $description ): void {
        $user = wp_get_current_user();

        self::$buffer[] = [
            'user_id'     => (int) $user->ID,
            'username'    => $user->user_login ?? '',
            'action'      => $action,
            'object_type' => $object_type,
            'object_id'   => $object_id,
            'description' => $description,
            'ip'          => \FortressWP\RequestLogger::get_real_ip(),
            'created_at'  => current_time( 'mysql' ),
        ];

        if ( ! self::$shutdown_registered ) {
            self::$shutdown_registered = true;
            add_action( 'shutdown', [ __CLASS__, 'flush' ] );
        }
    }

    /**
     * Write all buffered entries to the database in one go.
     */
    public static function flush(): void {
        if ( empty( self::$buffer ) ) {
            return;
        }

        global $wpdb;
        $table = $wpdb->prefix . 'aswp_audit_log';

        // $wpdb->insert() refuses the whole row, without an error anyone
        // sees, when a value is longer than its column. A plugin whose folder
        // and file names add up to more than 80 characters was therefore never
        // recorded: not when it was activated, deactivated or updated. The
        // full name is in the description; the short columns are cut to fit.
        $widths = [ 'username' => 60, 'action' => 80, 'object_type' => 40, 'object_id' => 80, 'ip' => 45 ];

        foreach ( self::$buffer as $entry ) {
            foreach ( $widths as $column => $max ) {
                if ( isset( $entry[ $column ] ) && is_string( $entry[ $column ] ) && mb_strlen( $entry[ $column ] ) > $max ) {
                    $entry[ $column ] = mb_substr( $entry[ $column ], 0, $max );
                }
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit log, not cacheable
            $wpdb->insert( $table, $entry, [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ] );
        }

        self::$buffer             = [];
        self::$shutdown_registered = false;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // HELPERS
    // ═══════════════════════════════════════════════════════════════════════

    /**
     * Get a human-readable plugin name from its file path.
     */
    private static function plugin_name( string $plugin_file ): string {
        if ( ! function_exists( 'get_plugin_data' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $full_path = WP_PLUGIN_DIR . '/' . $plugin_file;
        if ( file_exists( $full_path ) ) {
            $data = get_plugin_data( $full_path, false, false );
            if ( ! empty( $data['Name'] ) ) {
                return $data['Name'];
            }
        }

        // Fallback: use the directory/file name.
        return $plugin_file;
    }
}

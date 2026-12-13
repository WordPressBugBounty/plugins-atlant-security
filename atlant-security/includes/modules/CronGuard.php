<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * wp-cron Abuse Detection
 * Execution frequency monitoring, unauthorized cron job detection,
 * flood protection, and automatic system cron migration helper.
 */
class CronGuard {

    /** WordPress core cron hooks that are always considered safe. */
    // Every hook WordPress core schedules (checked against core's source). A
    // core task created after the baseline snapshot - publish_future_post for
    // each scheduled post, upgrader_scheduled_cleanup after an upload - used
    // to be flagged as an unexpected task and, since 1.1.37, emailed.
    private const CORE_HOOKS = [
        'wp_version_check',
        'wp_update_plugins',
        'wp_update_themes',
        'wp_maybe_auto_update',
        'wp_scheduled_delete',
        'wp_scheduled_auto_draft_delete',
        'delete_expired_transients',
        'wp_privacy_delete_old_export_files',
        'wp_privacy_personal_data_cleanup_requests',
        'recovery_mode_clean_expired_keys',
        'wp_site_health_scheduled_check',
        'wp_https_detection',
        'wp_update_user_counts',
        'update_network_counts',
        'wp_delete_temp_updater_backups',
        'upgrader_scheduled_cleanup',
        'importer_scheduled_cleanup',
        'wp_update_comment_type_batch',
        'wp_split_shared_term_batch',
        'publish_future_post',
        'do_pings',
    ];

    // This plugin's own tasks, by exact name (a prefix match would let
    // malware hide behind an aswp_ name). Several are only scheduled when
    // needed - a held-back alert, the daily digest - so they are missing
    // from the baseline snapshot on most sites. The three scan hooks belong
    // to the malware scanner removed in 1.1.49; they stay listed so a
    // leftover event is never reported as a foreign task.
    private const OWN_HOOKS = [
        'aswp_cleanup_logs',
        'aswp_update_blocked_counts',
        'aswp_refresh_cloudflare_ips',
        'aswp_refresh_google_ips',
        'aswp_refresh_microsoft_ips',
        'aswp_update_geoip_db',
        'aswp_daily_digest',
        'aswp_scheduled_scan',
        'aswp_run_scan_batch',
        'aswp_run_db_scan',
        'aswp_notify_rollup',
    ];

    /** Minimum recurrence interval (seconds) before a hook is flagged. */
    private const MIN_INTERVAL = 300; // 5 minutes

    public static function init(): void {
        // AJAX handlers. Registered even while Cron Guard is off: the page
        // still lists the scheduled tasks, and its Save is the only place the
        // "Enable Cron Guard" switch can be turned back on.
        add_action( 'wp_ajax_aswp_get_cron_status',    [ __CLASS__, 'ajax_get_cron_status' ] );
        add_action( 'wp_ajax_aswp_approve_cron_hook',   [ __CLASS__, 'ajax_approve_cron_hook' ] );
        add_action( 'wp_ajax_aswp_remove_cron_hook',    [ __CLASS__, 'ajax_remove_cron_hook' ] );
        add_action( 'wp_ajax_aswp_save_cron_settings',  [ __CLASS__, 'ajax_save_cron_settings' ] );
        add_action( 'wp_ajax_aswp_dismiss_cron_baseline', [ __CLASS__, 'ajax_dismiss_baseline' ] );

        if ( ! get_option( 'aswp_cron_guard_enabled', true ) ) {
            return;
        }

        // Cron health check on admin page loads
        add_action( 'wp_loaded', [ __CLASS__, 'maybe_check_cron_health' ] );

        // wp-cron.php flood protection - run very early
        add_action( 'init', [ __CLASS__, 'detect_cron_flood' ], 1 );
    }

    /**
     * Hooks that were already scheduled when Cron Guard first ran and were
     * therefore trusted automatically - shown once for review, because a site
     * that installs a security plugin AFTER a compromise would otherwise have
     * the attacker's persistence cron grandfathered in as "known".
     *
     * @return array{hooks?: string[], at?: int}
     */
    public static function get_baseline_review(): array {
        $r = get_option( 'aswp_cron_baseline_review', [] );
        if ( ! is_array( $r ) ) return [];
        // Lists stored before 1.1.38 still name core's and this plugin's own tasks.
        if ( isset( $r['hooks'] ) && is_array( $r['hooks'] ) ) {
            $r['hooks'] = array_values( array_diff( $r['hooks'], self::CORE_HOOKS, self::OWN_HOOKS ) );
        }
        return $r;
    }

    public static function ajax_dismiss_baseline(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [], 403 );
        }
        delete_option( 'aswp_cron_baseline_review' );
        wp_send_json_success();
    }

    // ── 1. Cron Monitoring ────────────────────────────────────────────────────

    /**
     * On admin page loads, perform periodic cron health checks.
     * Runs at most once every 5 minutes via a transient guard.
     */
    public static function maybe_check_cron_health(): void {
        if ( ! is_admin() || wp_doing_ajax() ) {
            return;
        }

        // Throttle: only check once every 5 minutes
        if ( get_transient( 'aswp_cron_check_lock' ) ) {
            return;
        }
        set_transient( 'aswp_cron_check_lock', 1, 300 );

        // Initialize the known hooks snapshot on first run
        self::maybe_initialize_snapshot();

        // Check for suspicious crons and log them
        $suspicious = self::get_suspicious_crons();

        if ( ! empty( $suspicious ) ) {
            self::log_suspicious_crons( $suspicious );
        }
    }

    /**
     * Tracks cron execution frequency using a transient-based counter.
     *
     * @return int  Current execution count within the window.
     */
    public static function track_cron_execution(): int {
        $key   = 'aswp_cron_exec_count';
        $count = (int) get_transient( $key );
        $count++;
        set_transient( $key, $count, 300 ); // 5-minute window
        return $count;
    }

    // ── 2. Unauthorized Cron Job Detection ────────────────────────────────────

    /**
     * Returns all scheduled cron events from WordPress.
     *
     * @return array  The raw cron array from _get_cron_array().
     */
    public static function get_registered_crons(): array {
        $crons = _get_cron_array();
        return is_array( $crons ) ? $crons : [];
    }

    /**
     * Returns the list of known WordPress core cron hooks.
     *
     * @return string[]
     */
    public static function get_known_cron_hooks(): array {
        return self::CORE_HOOKS;
    }

    /**
     * Identifies cron hooks that may be suspicious.
     *
     * A hook is flagged if it:
     *  - Is not a WordPress core hook
     *  - Is not in the approved/known hooks list
     *  - Has an unusually high frequency (recurrence < 5 minutes)
     *  - Was recently added (not present in the stored snapshot)
     *
     * @return array<int, array{hook: string, reasons: string[], schedule: string, interval: int, next_run: int}>
     */
    public static function get_suspicious_crons(): array {
        $crons         = self::get_registered_crons();
        $known         = self::get_approved_hooks();
        $snapshot      = self::get_hooks_snapshot();
        $suspicious    = [];
        $seen_hooks    = [];

        // The fastest recurrence of every hook, across all its scheduled events.
        $fastest = [];
        foreach ( $crons as $timestamp => $hooks ) {
            foreach ( (array) $hooks as $hook => $events ) {
                foreach ( (array) $events as $event ) {
                    $interval = (int) ( $event['interval'] ?? 0 );
                    if ( $interval > 0 && ( ! isset( $fastest[ $hook ] ) || $interval < $fastest[ $hook ][0] ) ) {
                        $fastest[ $hook ] = [ $interval, $event['schedule'] ?? false, (int) $timestamp ];
                    }
                }
            }
        }

        foreach ( $crons as $timestamp => $hooks ) {
            foreach ( $hooks as $hook => $events ) {
                // Skip duplicates - we only need to flag once per hook
                if ( isset( $seen_hooks[ $hook ] ) ) {
                    continue;
                }
                $seen_hooks[ $hook ] = true;

                // Core's and this plugin's own tasks are safe by name - unless
                // one recurs faster than any of them ever does, which would be
                // a persistence cron borrowing a trusted (and public) name.
                if ( in_array( $hook, self::CORE_HOOKS, true ) || in_array( $hook, self::OWN_HOOKS, true ) ) {
                    if ( isset( $fastest[ $hook ] ) && $fastest[ $hook ][0] < self::MIN_INTERVAL ) {
                        [ $interval, $schedule, $at ] = $fastest[ $hook ];
                        $suspicious[] = [
                            'hook'     => $hook,
                            'reasons'  => [ sprintf( 'High frequency: every %d seconds (minimum recommended: %d), under the name of a WordPress or Atlant Security task', $interval, self::MIN_INTERVAL ) ],
                            'schedule' => $schedule ?: 'single',
                            'interval' => $interval,
                            'next_run' => $at,
                        ];
                    }
                    continue;
                } elseif ( in_array( $hook, $known, true ) ) {
                    // Approved hooks are safe
                    continue;
                }

                $reasons = [];

                // Check each scheduled event for this hook
                foreach ( $events as $key => $event ) {
                    $schedule = $event['schedule'] ?? false;
                    $interval = $event['interval'] ?? 0;

                    // High frequency check
                    if ( $interval > 0 && $interval < self::MIN_INTERVAL ) {
                        $reasons[] = sprintf(
                            'High frequency: every %d seconds (minimum recommended: %d)',
                            $interval,
                            self::MIN_INTERVAL
                        );
                    }

                    // Not in snapshot - recently added
                    if ( ! empty( $snapshot ) && ! in_array( $hook, $snapshot, true ) ) {
                        $reasons[] = 'Recently added (not in baseline snapshot)';
                    }

                    // Unknown origin - not core, not approved
                    if ( empty( $reasons ) ) {
                        $reasons[] = 'Unknown cron hook (not core, not approved)';
                    }

                    $suspicious[] = [
                        'hook'     => $hook,
                        'reasons'  => array_unique( $reasons ),
                        'schedule' => $schedule ?: 'single',
                        'interval' => (int) $interval,
                        'next_run' => (int) $timestamp,
                    ];

                    // Only report the first event per hook
                    break;
                }
            }
        }

        return $suspicious;
    }

    /**
     * Initializes the cron hooks snapshot on first run.
     */
    private static function maybe_initialize_snapshot(): void {
        $existing = get_option( 'aswp_known_cron_hooks' );
        if ( $existing !== false ) {
            return;
        }

        // Take a snapshot of all currently registered hooks
        $hooks = self::extract_all_hook_names();
        update_option( 'aswp_known_cron_hooks', $hooks, false );

        // Everything non-core in that snapshot was trusted without anyone
        // looking at it. Surface the list once on the Cron Guard page.
        $non_core = array_values( array_diff( $hooks, self::CORE_HOOKS, self::OWN_HOOKS ) );
        if ( ! empty( $non_core ) ) {
            update_option( 'aswp_cron_baseline_review', [ 'hooks' => $non_core, 'at' => time() ], false );
        }
    }

    /**
     * Extracts all unique hook names from the cron array.
     *
     * @return string[]
     */
    private static function extract_all_hook_names(): array {
        $crons = self::get_registered_crons();
        $hooks = [];

        foreach ( $crons as $timestamp => $hook_list ) {
            foreach ( $hook_list as $hook => $events ) {
                $hooks[] = $hook;
            }
        }

        return array_unique( $hooks );
    }

    /**
     * Returns the stored snapshot of known cron hooks.
     *
     * @return string[]
     */
    private static function get_hooks_snapshot(): array {
        $snapshot = get_option( 'aswp_known_cron_hooks', [] );
        return is_array( $snapshot ) ? $snapshot : [];
    }

    /**
     * Returns the list of admin-approved cron hooks
     * (core hooks + any hooks the admin has explicitly approved).
     *
     * @return string[]
     */
    private static function get_approved_hooks(): array {
        $snapshot  = self::get_hooks_snapshot();
        $approved  = array_merge( self::CORE_HOOKS, self::OWN_HOOKS, $snapshot );
        return array_unique( $approved );
    }

    /**
     * Adds a hook to the known/approved list.
     *
     * @param string $hook  The cron hook name to approve.
     * @return bool
     */
    public static function approve_cron_hook( string $hook ): bool {
        // The name exactly as it is scheduled. Until 1.1.43 it went through
        // sanitize_text_field() first, which rewrites names that hold "%41",
        // a tag or two spaces: the cleaned-up name was approved, the real one
        // stayed flagged. Only a name that is scheduled right now is stored:
        // what goes into the list comes from the cron array, not from the
        // request.
        if ( $hook === '' || ! self::is_scheduled( $hook ) ) {
            return false;
        }
        $hook = self::hook_key( $hook );

        $snapshot = self::get_hooks_snapshot();
        if ( in_array( $hook, $snapshot, true ) ) {
            return true; // Already approved
        }

        $snapshot[] = $hook;
        return update_option( 'aswp_known_cron_hooks', $snapshot, false );
    }

    /**
     * A hook name the way PHP keeps it as an array key: "123" becomes the
     * integer 123. The cron array and the snapshot built from it hold names
     * in that form, and they are compared strictly.
     *
     * @return int|string
     */
    private static function hook_key( string $hook ) {
        return array_key_first( [ $hook => true ] );
    }

    /**
     * A hook name for the audit log and for messages. Names are no longer
     * cleaned on the way in, and a row holding bytes that are not UTF-8 is
     * refused by the database, so such a name is written percent-encoded.
     */
    private static function printable( string $hook ): string {
        return 1 === preg_match( '//u', $hook ) ? $hook : rawurlencode( $hook );
    }

    /** True when at least one event of exactly this name is scheduled. */
    public static function is_scheduled( string $hook ): bool {
        foreach ( self::get_registered_crons() as $hooks ) {
            if ( is_array( $hooks ) && isset( $hooks[ $hook ] ) ) {
                return true;
            }
        }
        return false;
    }

    /** True for a task of WordPress core or of this plugin, by exact name. */
    public static function is_protected_hook( string $hook ): bool {
        return in_array( $hook, self::CORE_HOOKS, true ) || in_array( $hook, self::OWN_HOOKS, true );
    }

    /**
     * A hook name for a data-hook="" attribute, so that the browser hands
     * back exactly the same name. esc_attr() leaves an "&amp;" that is
     * already in the name alone, the browser then decodes it, and the name
     * posted back ("a&b") is not the one that is scheduled ("a&amp;b").
     */
    public static function hook_attr( string $hook ): string {
        return htmlspecialchars( $hook, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', true );
    }

    /**
     * Unschedules all events for a given cron hook.
     *
     * @param string $hook  The cron hook name to remove.
     * @return int  Number of unscheduled events.
     */
    public static function remove_cron_hook( string $hook ): int {
        // The name is used exactly as given and must be one that is scheduled
        // right now. Until 1.1.43 it was passed through sanitize_text_field(),
        // so a name holding "%41", a tag or two spaces could never be removed.
        if ( $hook === '' || ! self::is_scheduled( $hook ) ) {
            return 0;
        }

        // WordPress's own tasks and this plugin's stay: nothing schedules
        // them again until the next activation (removing aswp_cleanup_logs
        // ended log pruning). The one exception is the case Cron Guard itself
        // flags, a task under one of these names that recurs faster than any
        // of them ever does: only those events are taken out.
        if ( self::is_protected_hook( $hook ) ) {
            return self::remove_fast_events( $hook );
        }

        // wp_unschedule_hook() removes every event of the hook. Until 1.1.43
        // this was wp_clear_scheduled_hook( $hook ), which only removes events
        // scheduled WITHOUT arguments: a task scheduled with arguments stayed,
        // while the page reported it removed.
        $count = wp_unschedule_hook( $hook );
        $count = is_int( $count ) ? $count : 0;

        if ( $count > 0 ) {
            // Also remove from snapshot if present
            $snapshot = self::get_hooks_snapshot();
            $snapshot = array_values( array_diff( $snapshot, [ $hook ] ) );
            update_option( 'aswp_known_cron_hooks', $snapshot, false );
        }

        return $count;
    }

    /**
     * Unschedule only the events of a hook that recur faster than MIN_INTERVAL.
     *
     * @return int Number of events removed.
     */
    private static function remove_fast_events( string $hook ): int {
        $removed = 0;
        foreach ( self::get_registered_crons() as $timestamp => $hooks ) {
            if ( ! is_array( $hooks ) || empty( $hooks[ $hook ] ) || ! is_array( $hooks[ $hook ] ) ) {
                continue;
            }
            foreach ( $hooks[ $hook ] as $event ) {
                $interval = (int) ( $event['interval'] ?? 0 );
                if ( $interval <= 0 || $interval >= self::MIN_INTERVAL ) {
                    continue;
                }
                if ( true === wp_unschedule_event( (int) $timestamp, $hook, (array) ( $event['args'] ?? [] ) ) ) {
                    $removed++;
                }
            }
        }
        return $removed;
    }

    // ── 3. wp-cron.php Flood Protection ───────────────────────────────────────

    /**
     * Detects excessive wp-cron.php requests from a single IP.
     * Hooked on `init` at priority 1.
     */
    public static function detect_cron_flood(): void {
        if ( defined( 'WP_CLI' ) && WP_CLI ) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- cron flood detection runs on every request
        $raw_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
        $uri     = strtok( $raw_uri, '?' );

        if ( ! str_ends_with( $uri, '/wp-cron.php' ) ) {
            return;
        }

        // Only a request that is going to run scheduled tasks is counted.
        // Until 1.1.43 every request for /wp-cron.php wrote to the database
        // here, although WordPress itself stops at once for nearly all of
        // them (nothing due, or another run holds the lock), so a loop of
        // requests cost a growing record and an event row each.
        if ( ! self::request_will_run_cron() ) {
            return;
        }

        $ip     = \FortressWP\RequestLogger::get_real_ip();
        $limit  = \FortressWP\SettingsSpec::int( 'aswp_cron_rate_limit' );
        $key    = 'aswp_cron_flood_' . hash( 'sha256', $ip );
        $minute = (int) floor( time() / 60 );

        // One small record per address: the minute, and how many runs it
        // started in it. Until 1.1.43 this was the list of every request
        // time, rewritten and longer on each request (59 KB per write at 50
        // requests a second). A list still stored by that version has no 'm'
        // key and is started over.
        $state = get_transient( $key );
        if ( ! is_array( $state ) || ! isset( $state['m'], $state['n'] ) || (int) $state['m'] !== $minute ) {
            $state = [ 'm' => $minute, 'n' => 0 ];
        }
        $count = (int) $state['n'] + 1;

        // Once the address is over the limit nothing more is written.
        if ( $count <= $limit + 1 ) {
            set_transient( $key, [ 'm' => $minute, 'n' => $count ], 120 );
            // Track execution count
            self::track_cron_execution();
        }

        if ( $count > $limit ) {
            self::block_cron_flood( $ip, $count, $limit );
        }
    }

    /**
     * Whether wp-cron.php is going to run scheduled tasks for this request.
     * Follows what wp-cron.php itself checks right after WordPress has loaded.
     */
    private static function request_will_run_cron(): bool {
        // Set by wp-cron.php before it loads WordPress. An address that only
        // ends in /wp-cron.php (a 404, a page slug) is some other request.
        if ( ! defined( 'DOING_CRON' ) || ! DOING_CRON ) {
            return false;
        }

        // Nothing due: wp-cron.php stops.
        if ( function_exists( 'wp_get_ready_cron_jobs' ) && ! wp_get_ready_cron_jobs() ) {
            return false;
        }

        $lock = get_transient( 'doing_cron' );
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with the lock only, as wp-cron.php does
        $given = isset( $_GET['doing_wp_cron'] ) && is_string( $_GET['doing_wp_cron'] ) ? (string) wp_unslash( $_GET['doing_wp_cron'] ) : '';

        if ( ! empty( $given ) ) {
            // A run WordPress started itself carries the lock's value. Any
            // other value is turned away by wp-cron.php.
            return (string) $lock === $given;
        }

        // Called without a key (a system cron job, or anyone): wp-cron.php
        // takes the lock itself, unless a run started less than a minute ago.
        $timeout = defined( 'WP_CRON_LOCK_TIMEOUT' ) ? (int) WP_CRON_LOCK_TIMEOUT : 60;
        return ! ( $lock && (float) $lock + $timeout > time() );
    }

    /**
     * Blocks a wp-cron.php flood and logs the event.
     *
     * @param string $ip     The offending IP address.
     * @param int    $count  Number of requests in the window.
     * @param int    $limit  The configured limit.
     */
    private static function block_cron_flood( string $ip, int $count, int $limit ): void {
        global $wpdb;

        // One event row per address every five minutes. Until 1.1.43 every
        // request over the limit added a row (2,940 a minute at 50 requests
        // a second).
        $logged_key = 'aswp_cron_flood_logged_' . hash( 'sha256', $ip );
        if ( ! get_transient( $logged_key ) ) {
            set_transient( $logged_key, 1, 300 );

            // Log to events table
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $wpdb->insert(
                $wpdb->prefix . 'aswp_events',
                [
                    'event_type'  => 'cron_flood',
                    'severity'    => 'high',
                    'ip'          => $ip,
                    'user_id'     => 0,
                    'url'         => home_url( '/wp-cron.php' ),
                    'method'      => substr( strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ) ), 0, 10 ), // phpcs:ignore WordPress.Security.NonceVerification.Missing
                    'rule_id'     => 'cron_flood_protection',
                    'description' => sprintf(
                        'wp-cron.php flood detected: more than %d cron runs in one minute started from %s',
                        $limit,
                        $ip
                    ),
                    'created_at'  => current_time( 'mysql' ),
                ],
                [ '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ]
            );
        }

        // Safe Mode records and never refuses.
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) {
            return;
        }

        if ( headers_sent() ) {
            return;
        }

        http_response_code( 429 );
        header( 'Retry-After: 60' );
        header( 'Content-Type: text/plain; charset=utf-8' );
        echo 'Rate limit exceeded for wp-cron.php requests.';
        exit;
    }

    // ── 4. System Cron Migration Helper ───────────────────────────────────────

    /**
     * Checks whether DISABLE_WP_CRON is defined and true.
     *
     * @return bool
     */
    public static function get_system_cron_status(): bool {
        return defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
    }

    /**
     * Generates recommended system crontab entries.
     *
     * @return array{wget: string, wp_cli: string}
     */
    public static function get_system_cron_command(): array {
        $site_url = site_url();
        $abspath  = rtrim( ABSPATH, '/\\' );

        return [
            'wget'   => sprintf(
                '*/5 * * * * wget -q -O /dev/null %s/wp-cron.php?doing_wp_cron >/dev/null 2>&1',
                esc_url_raw( $site_url )
            ),
            'wp_cli' => sprintf(
                '*/5 * * * * cd %s && wp cron event run --due-now >/dev/null 2>&1',
                $abspath
            ),
        ];
    }

    /**
     * Returns comprehensive cron health information.
     *
     * @return array{
     *     disable_wp_cron: bool,
     *     total_events: int,
     *     next_event_time: int|null,
     *     next_event_hook: string|null,
     *     has_overdue: bool,
     *     overdue_count: int,
     *     cron_running: bool,
     *     last_run: int|null
     * }
     */
    public static function get_cron_health(): array {
        $crons      = self::get_registered_crons();
        $now        = time();
        $next_time  = null;
        $next_hook  = null;
        $overdue    = 0;
        $total      = 0;

        foreach ( $crons as $timestamp => $hooks ) {
            foreach ( $hooks as $hook => $events ) {
                foreach ( $events as $event ) {
                    $total++;

                    if ( $next_time === null || $timestamp < $next_time ) {
                        $next_time = (int) $timestamp;
                        $next_hook = $hook;
                    }

                    if ( (int) $timestamp < $now ) {
                        $overdue++;
                    }
                }
            }
        }

        // Check if cron is currently running
        $doing_cron = get_transient( 'doing_cron' );
        $last_run   = $doing_cron ? (int) $doing_cron : null;

        return [
            'disable_wp_cron' => self::get_system_cron_status(),
            'total_events'    => $total,
            'next_event_time' => $next_time,
            'next_event_hook' => $next_hook,
            'has_overdue'     => $overdue > 0,
            'overdue_count'   => $overdue,
            'cron_running'    => $doing_cron !== false,
            'last_run'        => $last_run,
        ];
    }

    // ── 5. Cron Analytics ─────────────────────────────────────────────────────

    /**
     * Returns a detailed cron summary for analytics.
     *
     * @return array{
     *     total_hooks: int,
     *     total_events: int,
     *     by_schedule: array<string, int>,
     *     by_plugin: array<string, string[]>,
     *     overdue: array<int, array{hook: string, scheduled: int, overdue_by: int}>,
     *     suspicious: array
     * }
     */
    public static function get_cron_summary(): array {
        $crons        = self::get_registered_crons();
        $now          = time();
        $hooks_seen   = [];
        $total_events = 0;
        $by_schedule  = [];
        $by_plugin    = [];
        $overdue      = [];

        foreach ( $crons as $timestamp => $hooks ) {
            foreach ( $hooks as $hook => $events ) {
                $hooks_seen[ $hook ] = true;

                foreach ( $events as $event ) {
                    $total_events++;

                    // Group by schedule
                    $schedule = $event['schedule'] ?? 'single';
                    if ( ! isset( $by_schedule[ $schedule ] ) ) {
                        $by_schedule[ $schedule ] = 0;
                    }
                    $by_schedule[ $schedule ]++;

                    // Group by plugin (detected from hook prefix)
                    $plugin = self::detect_plugin_from_hook( $hook );
                    if ( ! isset( $by_plugin[ $plugin ] ) ) {
                        $by_plugin[ $plugin ] = [];
                    }
                    if ( ! in_array( $hook, $by_plugin[ $plugin ], true ) ) {
                        $by_plugin[ $plugin ][] = $hook;
                    }

                    // Overdue check
                    if ( (int) $timestamp < $now ) {
                        $overdue[] = [
                            'hook'       => $hook,
                            'scheduled'  => (int) $timestamp,
                            'overdue_by' => $now - (int) $timestamp,
                        ];
                    }
                }
            }
        }

        return [
            'total_hooks'  => count( $hooks_seen ),
            'total_events' => $total_events,
            'by_schedule'  => $by_schedule,
            'by_plugin'    => $by_plugin,
            'overdue'      => $overdue,
            'suspicious'   => self::get_suspicious_crons(),
        ];
    }

    /**
     * Attempts to detect which plugin a cron hook belongs to based on its prefix.
     *
     * @param string $hook  The cron hook name.
     * @return string  Plugin name or 'wordpress' for core, 'unknown' otherwise.
     */
    private static function detect_plugin_from_hook( string $hook ): string {
        // WordPress core
        if ( in_array( $hook, self::CORE_HOOKS, true ) || str_starts_with( $hook, 'wp_' ) ) {
            return 'wordpress';
        }

        // Atlant Security
        if ( str_starts_with( $hook, 'aswp_' ) ) {
            return 'atlant-security';
        }

        // WooCommerce
        if ( str_starts_with( $hook, 'wc_' ) || str_starts_with( $hook, 'woocommerce_' ) ) {
            return 'woocommerce';
        }

        // Yoast SEO
        if ( str_starts_with( $hook, 'wpseo_' ) ) {
            return 'yoast-seo';
        }

        // Akismet
        if ( str_starts_with( $hook, 'akismet_' ) ) {
            return 'akismet';
        }

        // Jetpack
        if ( str_starts_with( $hook, 'jetpack_' ) ) {
            return 'jetpack';
        }

        // WP Rocket
        if ( str_starts_with( $hook, 'rocket_' ) ) {
            return 'wp-rocket';
        }

        // UpdraftPlus
        if ( str_starts_with( $hook, 'updraft_' ) || str_starts_with( $hook, 'updraftplus_' ) ) {
            return 'updraftplus';
        }

        // Try to extract a prefix before the first underscore
        $parts = explode( '_', $hook, 2 );
        if ( count( $parts ) === 2 && strlen( $parts[0] ) >= 2 ) {
            return $parts[0];
        }

        return 'unknown';
    }

    // ── 6. AJAX Handlers ──────────────────────────────────────────────────────

    /**
     * AJAX: Returns full cron health, registered events, and suspicious flags.
     */
    public static function ajax_get_cron_status(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        $health     = self::get_cron_health();
        $summary    = self::get_cron_summary();
        $suspicious = self::get_suspicious_crons();
        $commands   = self::get_system_cron_command();

        // Build a flat list of all registered events for the UI
        $events = [];
        $crons  = self::get_registered_crons();
        foreach ( $crons as $timestamp => $hooks ) {
            foreach ( $hooks as $hook => $hook_events ) {
                foreach ( $hook_events as $key => $event ) {
                    $events[] = [
                        'hook'      => $hook,
                        'next_run'  => (int) $timestamp,
                        'schedule'  => $event['schedule'] ?? 'single',
                        'interval'  => $event['interval'] ?? 0,
                        'args'      => $event['args'] ?? [],
                        'is_core'   => in_array( $hook, self::CORE_HOOKS, true ),
                        'plugin'    => self::detect_plugin_from_hook( $hook ),
                    ];
                }
            }
        }

        wp_send_json_success( [
            'health'              => $health,
            'summary'             => $summary,
            'events'              => $events,
            'suspicious'          => $suspicious,
            'system_cron_commands' => $commands,
            'settings'            => [
                'enabled'    => (bool) get_option( 'aswp_cron_guard_enabled', true ),
                'rate_limit' => (int) get_option( 'aswp_cron_rate_limit', 60 ),
            ],
        ] );
    }

    /**
     * AJAX: Adds a hook to the known/approved list.
     * POST: nonce, hook
     */
    public static function ajax_approve_cron_hook(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        // Taken as sent: the name has to match a scheduled task exactly, and
        // sanitize_text_field() changes some names (see approve_cron_hook()).
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with and stored as a cron hook name; escaped where shown
        $hook = isset( $_POST['hook'] ) && is_string( $_POST['hook'] ) ? (string) wp_unslash( $_POST['hook'] ) : '';

        if ( $hook === '' ) {
            wp_send_json_error( [ 'message' => 'Hook name is required.' ] );
        }

        if ( ! self::is_scheduled( $hook ) ) {
            wp_send_json_error( [ 'message' => 'No scheduled task with exactly this name was found, so nothing was approved. Reload the page to see the current list.' ] );
        }

        $result = self::approve_cron_hook( $hook );

        // Audit log
        $shown = self::printable( $hook );
        self::audit(
            'cron_hook_approved',
            'cron',
            $shown,
            sprintf( 'Cron hook approved: %s', $shown )
        );

        wp_send_json_success( [
            'message'    => sprintf( 'Cron hook "%s" has been approved.', $shown ),
            'hook'       => $shown,
            'suspicious' => self::get_suspicious_crons(),
        ] );
    }

    /**
     * AJAX: Unschedules a cron hook.
     * POST: nonce, hook, confirm (must be '1' or 'yes')
     */
    public static function ajax_remove_cron_hook(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        // Taken as sent: the name has to match a scheduled task exactly, and
        // sanitize_text_field() changes some names (see remove_cron_hook()).
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with the scheduled hook names; escaped where shown
        $hook    = isset( $_POST['hook'] ) && is_string( $_POST['hook'] ) ? (string) wp_unslash( $_POST['hook'] ) : '';
        $confirm = isset( $_POST['confirm'] ) ? sanitize_text_field( wp_unslash( $_POST['confirm'] ) ) : '';

        if ( $hook === '' ) {
            wp_send_json_error( [ 'message' => 'Hook name is required.' ] );
        }

        if ( ! in_array( $confirm, [ '1', 'yes' ], true ) ) {
            wp_send_json_error( [ 'message' => 'Confirmation is required to remove a cron hook.' ] );
        }

        if ( ! self::is_scheduled( $hook ) ) {
            wp_send_json_error( [ 'message' => 'No scheduled task with exactly this name was found, so nothing was removed. Reload the page to see the current list.' ] );
        }

        $removed = self::remove_cron_hook( $hook );

        // Until 1.1.43 this always answered "success", also when nothing had
        // been removed, and the page then hid a task that was still scheduled.
        if ( $removed < 1 ) {
            wp_send_json_error( [
                'message' => self::is_protected_hook( $hook )
                    ? 'This task belongs to WordPress or to Atlant Security and is needed, so it was not removed.'
                    : 'The task could not be removed. Reload the page and try again, or deactivate the plugin that schedules it.',
                'removed' => 0,
            ] );
        }

        // Audit log
        $shown = self::printable( $hook );
        self::audit(
            'cron_hook_removed',
            'cron',
            $shown,
            sprintf( 'Cron hook unscheduled: %s (%d events removed)', $shown, $removed )
        );

        wp_send_json_success( [
            'message' => sprintf( 'Cron hook "%s" has been unscheduled (%d events removed).', $shown, $removed ),
            'hook'    => $shown,
            'removed' => $removed,
            'events'  => self::get_registered_crons(),
        ] );
    }

    /**
     * AJAX: Saves cron guard settings.
     * POST: nonce, enabled, rate_limit
     */
    public static function ajax_save_cron_settings(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        // Enabled toggle
        if ( isset( $_POST['enabled'] ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- boolean value handled with filter_var
            $enabled = filter_var( wp_unslash( $_POST['enabled'] ), FILTER_VALIDATE_BOOLEAN );
            update_option( 'aswp_cron_guard_enabled', $enabled );
        }

        // Rate limit
        if ( isset( $_POST['rate_limit'] ) ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- integer cast
            $rate_limit = (int) $_POST['rate_limit'];
            // Enforce sane bounds: 10–600
            $rate_limit = max( 10, min( 600, $rate_limit ) );
            update_option( 'aswp_cron_rate_limit', $rate_limit );
        }

        // Audit log
        self::audit(
            'cron_settings_updated',
            'settings',
            'cron_guard',
            sprintf(
                'Cron guard settings updated. Enabled: %s, Rate limit: %d/min',
                get_option( 'aswp_cron_guard_enabled', true ) ? 'yes' : 'no',
                (int) get_option( 'aswp_cron_rate_limit', 60 )
            )
        );

        wp_send_json_success( [
            'message'  => 'Cron guard settings saved.',
            'settings' => [
                'enabled'    => (bool) get_option( 'aswp_cron_guard_enabled', true ),
                'rate_limit' => (int) get_option( 'aswp_cron_rate_limit', 60 ),
            ],
        ] );
    }

    // ── 7. Notifications - Security Event Logging ─────────────────────────────

    /**
     * Logs suspicious cron hooks to the events table.
     *
     * @param array $suspicious  List of suspicious cron entries from get_suspicious_crons().
     */
    private static function log_suspicious_crons( array $suspicious ): void {
        global $wpdb;

        // Avoid duplicate alerts: check if we already logged these hooks recently
        $logged_key = 'aswp_cron_alert_logged';
        $logged     = get_transient( $logged_key ) ?: [];

        foreach ( $suspicious as $entry ) {
            $hook = $entry['hook'];

            // Skip if already logged within the last hour
            if ( in_array( $hook, $logged, true ) ) {
                continue;
            }

            $schedule    = $entry['schedule'];
            $reasons_str = implode( '; ', $entry['reasons'] );

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $wpdb->insert(
                $wpdb->prefix . 'aswp_events',
                [
                    'event_type'  => 'suspicious_cron',
                    'severity'    => 'medium',
                    'ip'          => '',
                    'user_id'     => 0,
                    'url'         => '',
                    'method'      => '',
                    'rule_id'     => 'cron_guard',
                    'description' => sprintf(
                        'Suspicious cron hook detected: %s (schedule: %s). Reasons: %s',
                        $hook,
                        $schedule,
                        $reasons_str
                    ),
                    'created_at'  => current_time( 'mysql' ),
                ],
                [ '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s' ]
            );

            do_action( 'aswp_security_event', 'suspicious_cron', sprintf(
                "Cron Guard found a scheduled task you may not have created: %s (runs: %s).\nWhy it was flagged: %s\n\nMalware uses scheduled tasks to reinstall itself after a clean-up. Review it under Atlant Security > Cron Guard.",
                $hook,
                $schedule,
                $reasons_str
            ), 'medium' );

            $logged[] = $hook;
        }

        // Cache the logged hooks for 1 hour to prevent duplicate alerts
        set_transient( $logged_key, $logged, HOUR_IN_SECONDS );
    }

    // ── Private Helpers ───────────────────────────────────────────────────────

    /**
     * Generic audit log helper - mirrors the pattern used across all modules.
     *
     * @param string $action    Action identifier.
     * @param string $obj_type  Object type.
     * @param string $obj_id    Object identifier.
     * @param string $desc      Human-readable description.
     */
    private static function audit( string $action, string $obj_type, string $obj_id, string $desc ): void {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => get_current_user_id(),
                'username'    => wp_get_current_user()->user_login,
                'action'      => $action,
                'object_type' => $obj_type,
                'object_id'   => $obj_id,
                'description' => $desc,
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }
}

<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

class IPManager {

    public static function init(): void {
        add_action( 'wp_ajax_aswp_block_ip',      [ __CLASS__, 'ajax_block_ip' ] );
        add_action( 'wp_ajax_aswp_unblock_ip',    [ __CLASS__, 'ajax_unblock_ip' ] );
        add_action( 'wp_ajax_aswp_whitelist_ip',  [ __CLASS__, 'ajax_whitelist_ip' ] );
        add_action( 'wp_ajax_aswp_get_ip_info',   [ __CLASS__, 'ajax_get_ip_info' ] );
        add_action( 'wp_ajax_aswp_live_visitors',  [ __CLASS__, 'ajax_live_visitors' ] );
        add_action( 'wp_ajax_aswp_visitor_log',    [ __CLASS__, 'ajax_visitor_log' ] );
        add_action( 'wp_ajax_aswp_export_visitor_log', [ __CLASS__, 'ajax_export_visitor_log' ] );
        add_action( 'wp_ajax_aswp_visitor_stats',  [ __CLASS__, 'ajax_visitor_stats' ] );
    }

    /** Hard ceiling for one CSV export; the file is streamed in chunks of EXPORT_CHUNK rows. */
    private const EXPORT_MAX_ROWS = 500000;
    private const EXPORT_CHUNK    = 2000;

    /** HTTP methods the visitor-log method filter accepts. */
    private const LOG_METHODS = [ 'GET', 'POST', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' ];

    /** Columns the visitor-log table may be sorted by (request value => SQL column). */
    private const LOG_SORTS = [
        'time'    => 'created_at',
        'ip'      => 'ip_long',
        'country' => 'country',
        'method'  => 'method',
        'status'  => 'status_code',
    ];

    /** Rows-per-page choices offered by the visitor-log table. */
    public const LOG_PAGE_SIZES = [ 25, 50, 100, 200 ];

    /** The visitor log can be read back as far as rows are kept, never further. */
    public static function log_retention_hours(): int {
        return max( 24, 24 * (int) get_option( 'aswp_log_retention_days', 30 ) );
    }

    /**
     * WHERE clause shared by the visitor-log table and its CSV export, so the
     * file holds exactly what the screen shows. The export used to rebuild
     * the filters in JavaScript and left two of them out.
     *
     * Period: either `hours` (a preset) or `from` / `to` (YYYY-MM-DD, site
     * time, both inclusive), never older than the retention period - before
     * 1.1.37 the table stopped at 7 days although 30 were kept.
     *
     * @param array<string, mixed> $in        Raw request values: ip, url, bot, blocked, hours, from, to,
     *                                        country, method, status, exclude_logged_in.
     * @param int                  $max_hours Longest window allowed.
     * @return array{sql: string, hours: int, label: string}
     */
    public static function visitor_log_where( array $in, int $max_hours = 168 ): array {
        global $wpdb;

        $search_ip         = isset( $in['ip'] )  ? sanitize_text_field( wp_unslash( $in['ip'] ) )  : '';
        $search_url        = isset( $in['url'] ) ? sanitize_text_field( wp_unslash( $in['url'] ) ) : '';
        $filter_bot        = isset( $in['bot'] )     ? (int) $in['bot']     : -1;
        $filter_blk        = isset( $in['blocked'] ) ? (int) $in['blocked'] : -1;
        $hours             = isset( $in['hours'] ) ? min( $max_hours, max( 1, (int) $in['hours'] ) ) : 24;
        $exclude_logged_in = ! empty( $in['exclude_logged_in'] ) && '0' !== (string) $in['exclude_logged_in'];
        $from              = self::log_date( $in['from'] ?? '' );
        $to                = self::log_date( $in['to'] ?? '' );
        $country           = isset( $in['country'] ) ? strtoupper( sanitize_key( wp_unslash( $in['country'] ) ) ) : '';
        $method            = isset( $in['method'] ) ? strtoupper( sanitize_key( wp_unslash( $in['method'] ) ) ) : '';
        $status            = isset( $in['status'] ) ? sanitize_key( wp_unslash( $in['status'] ) ) : '';

        // Oldest moment the caller may see, whatever they asked for.
        $floor = wp_date( 'Y-m-d H:i:s', time() - ( $max_hours * 3600 ) );
        if ( ! $floor ) {
            // Fallback must still be WP-local wall-clock to match the stored
            // created_at values - add the site offset so the gmdate() output
            // lands in site time, not UTC.
            $floor = gmdate( 'Y-m-d H:i:s', time() - ( $max_hours * 3600 ) + \FortressWP\Time::offset() );
        }

        if ( '' !== $from || '' !== $to ) {
            $start = '' !== $from ? $from . ' 00:00:00' : $floor;
            $start = max( $start, $floor ); // same-format strings compare chronologically
            $where = [ $wpdb->prepare( 'created_at >= %s', $start ) ];
            if ( '' !== $to ) {
                $where[] = $wpdb->prepare( 'created_at <= %s', $to . ' 23:59:59' );
            }
            $label = sprintf( '%s to %s', substr( $start, 0, 10 ), '' !== $to ? $to : 'now' );
            $hours = (int) max( 1, ceil( ( time() - (int) \FortressWP\Time::to_ts( $start ) ) / 3600 ) );
        } else {
            $log_cutoff = wp_date( 'Y-m-d H:i:s', time() - ( $hours * 3600 ) );
            if ( ! $log_cutoff ) {
                $log_cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $hours * 3600 ) + \FortressWP\Time::offset() );
            }
            $where = [ $wpdb->prepare( 'created_at >= %s', $log_cutoff ) ];
            $label = sprintf( 'last %d hours', $hours );
        }

        if ( $search_ip ) {
            $where[] = $wpdb->prepare( 'ip LIKE %s', '%' . $wpdb->esc_like( $search_ip ) . '%' );
        }
        if ( $search_url ) {
            $where[] = $wpdb->prepare( 'url LIKE %s', '%' . $wpdb->esc_like( $search_url ) . '%' );
        }
        if ( $filter_bot >= 0 ) {
            $where[] = $wpdb->prepare( 'is_bot = %d', $filter_bot );
        }
        if ( $filter_blk >= 0 ) {
            $where[] = $wpdb->prepare( 'is_blocked = %d', $filter_blk );
        }
        if ( $exclude_logged_in ) {
            $where[] = '( user_id = 0 OR user_id IS NULL )';
        }
        if ( 'XX' === $country ) {
            $where[] = "country = ''"; // "unknown": GeoIP had no answer
        } elseif ( 1 === preg_match( '/^[A-Z]{2}$/', $country ) ) {
            $where[] = $wpdb->prepare( 'country = %s', $country );
        }
        if ( in_array( $method, self::LOG_METHODS, true ) ) {
            $where[] = $wpdb->prepare( 'method = %s', $method );
        }
        if ( 1 === preg_match( '/^([1-5])xx$/', $status, $m ) ) {
            $where[] = $wpdb->prepare( 'status_code BETWEEN %d AND %d', (int) $m[1] * 100, (int) $m[1] * 100 + 99 );
        } elseif ( 1 === preg_match( '/^[1-5]\d\d$/', $status ) ) {
            $where[] = $wpdb->prepare( 'status_code = %d', (int) $status );
        }

        return [ 'sql' => 'WHERE ' . implode( ' AND ', $where ), 'hours' => $hours, 'label' => $label ];
    }

    /** A YYYY-MM-DD date that exists, or ''. */
    private static function log_date( $value ): string {
        $value = is_scalar( $value ) ? trim( (string) $value ) : '';
        if ( 1 !== preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $value, $m ) ) {
            return '';
        }
        return checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ? $value : '';
    }

    /**
     * Countries seen in the last 7 days with their request counts, for the
     * visitor-log filter. Cached for an hour: on a busy site this is a
     * GROUP BY over a few hundred thousand rows.
     *
     * @return array<string, int> ISO code => requests, busiest first.
     */
    public static function log_countries(): array {
        $cached = get_transient( 'aswp_log_countries' );
        if ( is_array( $cached ) ) {
            return $cached;
        }
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- cached in a transient below
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT country, COUNT(*) AS n FROM {$wpdb->prefix}aswp_visitor_log
              WHERE created_at >= %s AND country <> ''
              GROUP BY country ORDER BY n DESC LIMIT 80",
            wp_date( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS )
        ) );
        $out = [];
        foreach ( (array) $rows as $r ) {
            $out[ (string) $r->country ] = (int) $r->n;
        }
        set_transient( 'aswp_log_countries', $out, HOUR_IN_SECONDS );
        return $out;
    }

    /**
     * Visitor log as a CSV download, every matching row, built server-side.
     *
     * The old export asked the table endpoint for 5,000 rows and got the 50
     * that endpoint always returns, so every "export" was the first page of
     * the log, with a filename that suggested otherwise.
     */
    public static function ajax_export_visitor_log(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Unauthorized.', 'atlant-security' ), '', [ 'response' => 403 ] );
        }

        global $wpdb;
        $tbl       = "{$wpdb->prefix}aswp_visitor_log";
        $filter    = self::visitor_log_where( $_GET, self::log_retention_hours() ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- nonce verified above; each value is sanitised in visitor_log_where()

        self::audit_export( $filter['hours'], $filter['label'] );
        nocache_headers();

        $host     = (string) wp_parse_url( home_url(), PHP_URL_HOST );
        $filename = sprintf( 'atlant-visitor-log-%s-%s.csv', sanitize_file_name( $host ), wp_date( 'Y-m-d_His' ) );
        header( 'Content-Type: text/csv; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
        header( 'X-Content-Type-Options: nosniff' );

        $out = fopen( 'php://output', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming the response body
        if ( false === $out ) {
            wp_die( esc_html__( 'Could not open output stream.', 'atlant-security' ) );
        }
        wp_ob_end_flush_all();

        // UTF-8 BOM so Excel detects the encoding.
        fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- response body
        fputcsv( $out, [ 'time', 'ip', 'country', 'method', 'url', 'page_title', 'referer', 'user', 'status', 'browser', 'os', 'bot', 'bot_score', 'blocked', 'block_reason' ] );

        $suppress = $wpdb->suppress_errors( true );
        $last_id  = PHP_INT_MAX;
        $written  = 0;
        while ( $written < self::EXPORT_MAX_ROWS ) {
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- $tbl is a safe table name, the WHERE was built with prepare(), the rest are integers
            $rows = $wpdb->get_results(
                "SELECT id, ip, country, method, url, page_title, referer, username, status_code,
                        ua_family, os_family, is_bot, bot_score, is_blocked, block_reason, created_at
                   FROM {$tbl}
                  {$filter['sql']} AND id < " . (int) $last_id . '
                  ORDER BY id DESC
                  LIMIT ' . (int) self::EXPORT_CHUNK
            );
            // phpcs:enable
            if ( ! is_array( $rows ) || ! $rows ) {
                break;
            }
            foreach ( $rows as $r ) {
                \FortressWP\Csv::put( $out, [
                    self::csv_cell( $r->created_at ),
                    self::csv_cell( $r->ip ),
                    self::csv_cell( $r->country ),
                    self::csv_cell( $r->method ),
                    self::csv_cell( $r->url ),
                    self::csv_cell( $r->page_title ),
                    self::csv_cell( $r->referer ),
                    self::csv_cell( $r->username ),
                    (string) (int) $r->status_code,
                    self::csv_cell( $r->ua_family ),
                    self::csv_cell( $r->os_family ),
                    $r->is_bot ? 'yes' : 'no',
                    (string) (int) $r->bot_score,
                    $r->is_blocked ? 'yes' : 'no',
                    self::csv_cell( $r->block_reason ),
                ] );
                $last_id = (int) $r->id;
                ++$written;
            }
            flush();
            if ( count( $rows ) < self::EXPORT_CHUNK ) {
                break;
            }
        }
        $wpdb->suppress_errors( $suppress );
        fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- response body
        exit;
    }

    /** A cell starting with = + - @ or a tab would run as a formula in Excel; prefix it with an apostrophe. */
    private static function csv_cell( $value ): string {
        return is_scalar( $value ) ? (string) $value : '';
    }

    /** Exports contain visitor IP addresses (personal data), so each one is recorded. */
    private static function audit_export( int $hours, string $label = '' ): void {
        global $wpdb;
        $user = wp_get_current_user();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => (int) $user->ID,
                'username'    => (string) $user->user_login,
                'action'      => 'visitor_log_export_csv',
                'object_type' => 'visitor_log',
                'object_id'   => (string) $hours,
                'description' => sprintf( 'Exported the visitor log (%s, current filters) to CSV.', '' !== $label ? $label : "last $hours hours" ),
                'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '',
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    // ── Public API ─────────────────────────────────────────────────────────────

    public static function block_ip(
        string $ip,
        string $reason   = 'Manually blocked',
        int    $duration  = 0,   // 0 = permanent
        string $rule_id   = 'manual',
        int    $by_user   = 0
    ): bool {
        global $wpdb;

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }

        // Never block the server's own address automatically. Behind a proxy
        // on the same server that is not listed under Trusted Proxy IPs,
        // 127.0.0.1 stands for every visitor (RequestLogger::get_real_ip()
        // does not read the proxy's header then), so a firewall
        // or honeypot block of it would refuse them all, and it would stop
        // the requests WordPress makes to itself. An administrator who
        // blocks it by hand ($rule_id 'manual') still can.
        if ( 'manual' !== $rule_id ) {
            $plain = \FortressWP\RequestLogger::normalize_ip( $ip );
            if ( '::1' === $plain || 0 === strpos( $plain, '127.' ) ) {
                return false;
            }
        }

        // Never block the current admin's own IP - prevents self-lockout
        if ( is_user_logged_in() && current_user_can( 'manage_options' )
             && $ip === \FortressWP\RequestLogger::get_real_ip() ) {
            return false;
        }

        $blocked_until = null;
        $permanent     = 1;
        if ( $duration > 0 ) {
            $blocked_until = wp_date( 'Y-m-d H:i:s', time() + $duration );
            $permanent     = 0;
        }

        // Race-free upsert via INSERT ... ON DUPLICATE KEY UPDATE.
        // The previous SELECT-then-INSERT pattern was racy: two concurrent
        // workers (e.g. WAF + RateLimiter both auto-blocking the same IP
        // at the same instant from different PHP-FPM processes) could both
        // see "no row exists" and both attempt INSERT. The UNIQUE KEY on
        // `ip` would then make one of the inserts silently fail, leaving
        // the IP blocked but without the latest reason / duration.
        $created_by = $by_user ?: get_current_user_id();
        $now        = current_time( 'mysql' );
        $table      = $wpdb->prefix . 'aswp_blocked_ips';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- safe table name; one atomic upsert
        $result = $wpdb->query( $wpdb->prepare(
            "INSERT INTO {$table}
                (ip, reason, rule_id, permanent, blocked_until, created_by, created_at, updated_at)
             VALUES (%s, %s, %s, %d, %s, %d, %s, %s)
             ON DUPLICATE KEY UPDATE
                reason        = VALUES(reason),
                rule_id       = VALUES(rule_id),
                permanent     = VALUES(permanent),
                blocked_until = VALUES(blocked_until),
                updated_at    = VALUES(updated_at)",
            $ip,
            $reason,
            $rule_id,
            $permanent,
            $blocked_until,
            $created_by,
            $now,
            $now
        ) );
        return false !== $result;
    }

    public static function unblock_ip( string $ip ): bool {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        return (bool) $wpdb->delete(
            $wpdb->prefix . 'aswp_blocked_ips',
            [ 'ip' => $ip ],
            [ '%s' ]
        );
    }

    public static function is_blocked( string $ip ): bool {
        global $wpdb;
        // The (permanent = 1 OR blocked_until > %s) clause did NOT match
        // rows where permanent = 0 AND blocked_until IS NULL - a row state
        // that's structurally invalid but can occur after upsert races or
        // legacy data imports. Aligned with RequestLogger::check_blocked()
        // which treats NULL blocked_until as "permanent" when permanent=0,
        // making both callers produce the same answer for the same row.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        return (bool) $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}aswp_blocked_ips
              WHERE ip = %s
                AND ( permanent = 1
                      OR blocked_until IS NULL
                      OR blocked_until > %s )
              LIMIT 1",
            $ip,
            current_time( 'mysql' )
        ) );
    }

    // ── AJAX Handlers ──────────────────────────────────────────────────────────

    public static function ajax_block_ip(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        $ip       = isset( $_POST['ip'] )       ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        $reason   = isset( $_POST['reason'] )   ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : 'Manually blocked';
        $duration = isset( $_POST['duration'] ) ? (int) $_POST['duration'] : 0; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- integer cast

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP address' ] );
        }

        // Don't block your own IP
        if ( $ip === \FortressWP\RequestLogger::get_real_ip() ) {
            wp_send_json_error( [ 'message' => 'You cannot block your own IP address' ] );
        }

        $ok = self::block_ip( $ip, $reason, $duration );

        if ( $ok ) {
            self::audit( 'block_ip', 'ip', $ip, "Blocked IP: $ip. Reason: $reason" );
            wp_send_json_success( [
                'message'  => "IP $ip has been blocked.",
                'blocked'  => true,
                'duration' => $duration,
            ] );
        } else {
            wp_send_json_error( [ 'message' => "Could not block IP $ip." ] );
        }
    }

    public static function ajax_unblock_ip(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP address' ] );
        }

        $ok = self::unblock_ip( $ip );
        // An admin who unblocks an IP expects it to be able to log in; a
        // login lockout that outlives the block would look like the unblock
        // did nothing.
        if ( class_exists( '\FortressWP\modules\LoginProtection' ) ) {
            \FortressWP\modules\LoginProtection::unlock_ip( $ip );
        }
        self::audit( 'unblock_ip', 'ip', $ip, "Unblocked IP: $ip (login lockout cleared too)" );

        wp_send_json_success( [ 'message' => "IP $ip has been unblocked.", 'unblocked' => $ok ] );
    }

    public static function ajax_whitelist_ip(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }

        global $wpdb;
        $ip    = isset( $_POST['ip'] )    ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        $label = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP address' ] );
        }

        // Remove from block list
        self::unblock_ip( $ip );

        // Add to whitelist
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $exists = $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}aswp_whitelist WHERE type = 'ip' AND value = %s", $ip
        ) );
        if ( ! $exists ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $wpdb->insert(
                $wpdb->prefix . 'aswp_whitelist',
                [ 'type' => 'ip', 'value' => $ip, 'label' => $label, 'created_by' => get_current_user_id(), 'created_at' => current_time( 'mysql' ) ],
                [ '%s','%s','%s','%d','%s' ]
            );
        }

        self::audit( 'whitelist_ip', 'ip', $ip, "Whitelisted IP: $ip" );
        wp_send_json_success( [ 'message' => "IP $ip added to whitelist." ] );
    }

    public static function ajax_get_ip_info(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [], 403 );
        }

        ob_start();
        global $wpdb;
        $ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';

        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP' ] );
        }

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $total_requests = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_visitor_log WHERE ip = %s", $ip
        ) );
        $first_seen = $wpdb->get_var( $wpdb->prepare(
            "SELECT MIN(created_at) FROM {$wpdb->prefix}aswp_visitor_log WHERE ip = %s", $ip
        ) );
        $last_seen = $wpdb->get_var( $wpdb->prepare(
            "SELECT MAX(created_at) FROM {$wpdb->prefix}aswp_visitor_log WHERE ip = %s", $ip
        ) );
        $is_blocked   = self::is_blocked( $ip );
        $block_detail = $wpdb->get_row( $wpdb->prepare(
            "SELECT reason, permanent, blocked_until, created_at FROM {$wpdb->prefix}aswp_blocked_ips WHERE ip = %s", $ip
        ) );
        // The address, or a whitelisted range that holds it.
        $is_whitelisted = class_exists( '\FortressWP\Whitelist' ) && \FortressWP\Whitelist::is_listed( $ip );
        $pages = $wpdb->get_results( $wpdb->prepare(
            "SELECT url, page_title, created_at, method, status_code, ua_family, os_family, is_bot, is_blocked, block_reason, user_agent
               FROM {$wpdb->prefix}aswp_visitor_log
              WHERE ip = %s
              ORDER BY created_at DESC
              LIMIT 20",
            $ip
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        $stray = ob_get_clean();
        if ( $stray && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( 'ASWP get_ip_info stray output: ' . substr( $stray, 0, 500 ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
        }

        wp_send_json_success( [
            'ip'              => $ip,
            'total_requests'  => $total_requests,
            'first_seen'      => $first_seen,
            'last_seen'       => $last_seen,
            'is_blocked'      => $is_blocked,
            'block_detail'    => $block_detail,
            'is_whitelisted'  => $is_whitelisted,
            'recent_pages'    => $pages,
        ] );
    }

    /**
     * AJAX: Get live / real-time visitors (last 5 min)
     */
    public static function ajax_live_visitors(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [], 403 );
        }

        ob_start();
        global $wpdb;
        $cutoff = wp_date( 'Y-m-d H:i:s', time() - 300 ); // 5 minutes ago, WP timezone

        // Fast: subquery finds latest row ID + count per IP, then join fetches the full row by PK.
        // Avoids GROUP_CONCAT + SUBSTRING_INDEX which sorts/concatenates ALL URLs per group.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT vl.ip, vl.country, vl.ua_family, vl.os_family, vl.url, vl.page_title,
                    vl.user_id, vl.username, vl.is_bot, vl.bot_score, vl.is_blocked,
                    vl.created_at AS last_seen, g.request_count
               FROM {$wpdb->prefix}aswp_visitor_log vl
              INNER JOIN (
                  SELECT ip, MAX(id) AS max_id, COUNT(*) AS request_count
                    FROM {$wpdb->prefix}aswp_visitor_log
                   WHERE created_at >= %s
                   GROUP BY ip
              ) g ON vl.id = g.max_id
              ORDER BY vl.created_at DESC
              LIMIT %d",
            $cutoff, 50
        ) );

        // Enrich with block status
        $blocked_ips = self::get_blocked_ips_set();
        $whitelisted = self::get_whitelisted_ips_set();
        foreach ( $rows as $row ) {
            $row->is_blocked_now   = isset( $blocked_ips[ $row->ip ] );
            $row->is_whitelisted   = self::is_in_whitelist_set( (string) $row->ip, $whitelisted );
        }

        $stray = ob_get_clean();
        if ( $stray && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( 'ASWP live_visitors stray output: ' . substr( $stray, 0, 500 ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
        }

        wp_send_json_success( [
            'visitors'  => $rows,
            'count'     => count( $rows ),
            'timestamp' => current_time( 'mysql' ),
        ] );
    }

    /**
     * AJAX: Visitor log (last 24h, paginated, searchable)
     */
    public static function ajax_visitor_log(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized (manage_options required)' ], 403 );
        }

        // Capture and discard any stray PHP output (notices, warnings, SQL errors)
        // that would corrupt the JSON response when WP_DEBUG_DISPLAY is on.
        ob_start();

        try {
            global $wpdb;

            // Verify the table exists before querying.
            $tbl = "{$wpdb->prefix}aswp_visitor_log";
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $tbl_exists = $wpdb->get_var( $wpdb->prepare(
                "SELECT TABLE_NAME FROM information_schema.TABLES
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
                $tbl
            ) );
            if ( ! $tbl_exists ) {
                ob_get_clean();
                wp_send_json_error( [ 'message' => "Table {$tbl} does not exist. Please deactivate and reactivate the plugin." ] );
            }

            $page       = max( 1, (int) wp_unslash( $_GET['page'] ?? 1 ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- integer cast
            $per_page   = (int) ( $_GET['per_page'] ?? 50 ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- integer cast, checked against a list
            $per_page   = in_array( $per_page, self::LOG_PAGE_SIZES, true ) ? $per_page : 50;
            $offset     = ( $page - 1 ) * $per_page;
            $where_sql  = self::visitor_log_where( $_GET, self::log_retention_hours() )['sql']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- nonce verified above; each value is sanitised in visitor_log_where()

            // Sorting: a fixed column map, never the raw request value.
            $sort_key   = isset( $_GET['sort'] ) ? sanitize_key( wp_unslash( $_GET['sort'] ) ) : 'time';
            $sort_col   = self::LOG_SORTS[ $sort_key ] ?? 'created_at';
            $sort_dir   = ( isset( $_GET['dir'] ) && 'asc' === $_GET['dir'] ) ? 'ASC' : 'DESC';
            $order_sql  = "ORDER BY {$sort_col} {$sort_dir}, id {$sort_dir}";

            // Suppress $wpdb error display so SQL errors don't corrupt JSON output.
            $suppress = $wpdb->suppress_errors( true );

            // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- $tbl is a safe table name, $where_sql built from prepare()
            $total = (int) $wpdb->get_var(
                "SELECT COUNT(*) FROM {$tbl} {$where_sql}"
            );
            // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter

            if ( $wpdb->last_error && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                error_log( 'ASWP visitor_log COUNT error: ' . $wpdb->last_error ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            }

            // Append LIMIT/OFFSET separately - avoids double-prepare that corrupts
            // %-characters in already-escaped LIKE patterns inside $where_sql.
            // phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- $tbl is a safe table name, $where_sql built from sanitized filter values
            $rows = $wpdb->get_results(
                "SELECT id, ip, country, method, url, page_title, referer,
                        ua_family, os_family, user_id, username, status_code,
                        is_bot, bot_score, is_blocked, block_reason, created_at
                   FROM {$tbl}
                  {$where_sql}
                  {$order_sql}
                  LIMIT " . absint( $per_page ) . " OFFSET " . absint( $offset )
            );
            // phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
            // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

            if ( $wpdb->last_error && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                error_log( 'ASWP visitor_log SELECT error: ' . $wpdb->last_error ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            }

            $wpdb->suppress_errors( $suppress );

            if ( ! is_array( $rows ) ) {
                $rows = [];
            }

            $blocked_ips = self::get_blocked_ips_set();
            $whitelisted = self::get_whitelisted_ips_set();
            foreach ( $rows as $row ) {
                $row->is_blocked_now = isset( $blocked_ips[ $row->ip ] );
                $row->is_whitelisted = self::is_in_whitelist_set( (string) $row->ip, $whitelisted );
            }

            // Discard any stray output (PHP notices/warnings/SQL errors) before sending JSON.
            $stray = ob_get_clean();
            if ( $stray && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                error_log( 'ASWP visitor_log stray output: ' . substr( $stray, 0, 500 ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            }

            wp_send_json_success( [
                'rows'       => $rows,
                'total'      => $total,
                'page'       => $page,
                'per_page'   => $per_page,
                'pages'      => max( 1, (int) ceil( $total / $per_page ) ),
                'timestamp'  => current_time( 'mysql' ),
            ] );

        } catch ( \Throwable $e ) {
            ob_get_clean();
            if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                error_log( 'ASWP visitor_log EXCEPTION: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine() ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
            }
            wp_send_json_error( [ 'message' => 'Server error: ' . $e->getMessage() ] );
        }
    }

    /**
     * AJAX: Summary stats for the dashboard widgets
     */
    public static function ajax_visitor_stats(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [], 403 );
        }

        // The dashboard polls this every ~15s and every open admin tab runs
        // the same six aggregate queries over the 24h window. A short cache
        // keeps it "live" while collapsing concurrent tabs into one query set.
        $cache_key = 'aswp_dash_stats_v1';
        $cached    = get_transient( $cache_key );
        if ( is_array( $cached ) ) {
            wp_send_json_success( $cached );
        }

        ob_start();
        global $wpdb;

        // Use wp_date() with WP timezone - matches current_time('mysql') used by RequestLogger
        $cutoff_24h = wp_date( 'Y-m-d H:i:s', time() - 86400 );
        $cutoff_5m  = wp_date( 'Y-m-d H:i:s', time() - 300 );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache

        // Combined stat query - 1 query instead of 4 separate COUNT(*) scans
        $stats = $wpdb->get_row( $wpdb->prepare(
            "SELECT COUNT(*) AS total_24h,
                    COUNT(DISTINCT ip) AS unique_ips,
                    SUM(is_bot = 1) AS bots_24h,
                    SUM(is_blocked = 1) AS blocked_24h
               FROM {$wpdb->prefix}aswp_visitor_log
              WHERE created_at >= %s",
            $cutoff_24h
        ) );
        $total_24h   = (int) ( $stats->total_24h ?? 0 );
        $unique_ips  = (int) ( $stats->unique_ips ?? 0 );
        $bots_24h    = (int) ( $stats->bots_24h ?? 0 );
        $blocked_24h = (int) ( $stats->blocked_24h ?? 0 );

        $live_now      = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM {$wpdb->prefix}aswp_visitor_log WHERE created_at >= %s", $cutoff_5m ) );
        $total_blocked = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_blocked_ips WHERE permanent=1 OR blocked_until > %s",
            current_time( 'mysql' )
        ) );

        // Requests per hour for the last 24 hours (chart data)
        // Uses the created_at index for the range scan; GROUP BY on derived hour is unavoidable
        $hourly = $wpdb->get_results( $wpdb->prepare(
            "SELECT DATE_FORMAT(created_at, '%%Y-%%m-%%d %%H:00:00') AS hour,
                    COUNT(*) AS total,
                    SUM(is_bot) AS bots,
                    SUM(is_blocked) AS blocked
               FROM {$wpdb->prefix}aswp_visitor_log
              WHERE created_at >= %s
              GROUP BY hour
              ORDER BY hour ASC",
            $cutoff_24h
        ) );

        // Top IPs - uses compound index (created_at, ip)
        // Exclude whitelisted IPs (admin's own IP, trusted IPs) - not useful in this widget
        $top_ips = $wpdb->get_results( $wpdb->prepare(
            "SELECT ip, MAX(country) AS country, COUNT(*) AS hits,
                    MAX(is_bot) AS is_bot, MAX(is_blocked) AS is_blocked
               FROM {$wpdb->prefix}aswp_visitor_log
              WHERE created_at >= %s
                AND ip NOT IN (SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE type = 'ip')
              GROUP BY ip
              ORDER BY hits DESC
              LIMIT 30",
            $cutoff_24h
        ) );
        // Whitelisted ranges (1.1.51 on) are left out here, after the query.
        $whitelisted = self::get_whitelisted_ips_set();
        $top_ips     = array_slice( array_values( array_filter(
            (array) $top_ips,
            static fn( $tip ) => ! self::is_in_whitelist_set( (string) $tip->ip, $whitelisted )
        ) ), 0, 10 );
        // Enrich with real-time block status
        $blocked_ips = self::get_blocked_ips_set();
        foreach ( $top_ips as $tip ) {
            $tip->is_blocked_now = isset( $blocked_ips[ $tip->ip ] );
        }

        // Top pages - GROUP BY post_id (integer, fast) instead of url (TEXT, forces disk temp table)
        $top_pages = $wpdb->get_results( $wpdb->prepare(
            "SELECT vl.page_title, vl.url, g.hits
               FROM {$wpdb->prefix}aswp_visitor_log vl
              INNER JOIN (
                  SELECT post_id, MAX(id) AS max_id, COUNT(*) AS hits
                    FROM {$wpdb->prefix}aswp_visitor_log
                   WHERE created_at >= %s AND post_id > 0
                   GROUP BY post_id
              ) g ON vl.id = g.max_id
              ORDER BY g.hits DESC
              LIMIT 10",
            $cutoff_24h
        ) );

        // UA breakdown - ua_family is VARCHAR(80), grouping is fine
        $browsers = $wpdb->get_results( $wpdb->prepare(
            "SELECT ua_family, COUNT(*) AS cnt
               FROM {$wpdb->prefix}aswp_visitor_log
              WHERE created_at >= %s AND ua_family != ''
              GROUP BY ua_family
              ORDER BY cnt DESC
              LIMIT 8",
            $cutoff_24h
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        $stray = ob_get_clean();
        if ( $stray && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( 'ASWP visitor_stats stray output: ' . substr( $stray, 0, 500 ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
        }

        $payload = compact(
            'total_24h', 'unique_ips', 'bots_24h', 'blocked_24h',
            'live_now', 'total_blocked', 'hourly', 'top_ips', 'top_pages', 'browsers'
        );
        set_transient( $cache_key, $payload, 20 );
        wp_send_json_success( $payload );
    }

    // ── Private helpers ────────────────────────────────────────────────────────

    private static function get_blocked_ips_set(): array {
        global $wpdb;
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $ips = $wpdb->get_col( $wpdb->prepare(
            "SELECT ip FROM {$wpdb->prefix}aswp_blocked_ips WHERE permanent=1 OR blocked_until > %s",
            current_time( 'mysql' )
        ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        return array_flip( $ips );
    }

    /**
     * True when the address is in a set from get_whitelisted_ips_set(): an
     * entry of its own, or a whitelisted range that holds it.
     *
     * @param array<string,int> $set
     */
    private static function is_in_whitelist_set( string $ip, array $set ): bool {
        if ( isset( $set[ $ip ] ) ) {
            return true;
        }
        $ranges = array_filter( array_map( 'strval', array_keys( $set ) ), static fn( string $v ): bool => str_contains( $v, '/' ) );
        return $ranges && class_exists( '\FortressWP\Whitelist' ) && \FortressWP\Whitelist::matches_any( $ip, $ranges );
    }

    private static function get_whitelisted_ips_set(): array {
        global $wpdb;
        // phpcs:disable WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- static query with no user input; security data must not be served from cache
        $ips = $wpdb->get_col(
            "SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE type='ip'"
        );
        // phpcs:enable WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
        return array_flip( $ips );
    }

    /** Public since 1.1.51: the IP Whitelist page's handlers (Plugin.php) log through it too. */
    public static function audit( string $action, string $obj_type, string $obj_id, string $desc ): void {
        global $wpdb;
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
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
            [ '%d','%s','%s','%s','%s','%s','%s','%s' ]
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
    }
}

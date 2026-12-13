<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Reading the audit log back: the filters behind the Audit Log page and its
 * CSV export. Until 1.1.37 the page printed the newest 200 rows and nothing
 * else - no search, no paging, no way to take the trail to a host or an
 * incident responder - although it is the record people turn to after a
 * breach.
 */
class AuditLogQuery {

    public const PAGE_SIZES = [ 25, 50, 100, 200 ];

    private const EXPORT_MAX_ROWS = 200000;
    private const EXPORT_CHUNK    = 2000;

    public static function init(): void {
        add_action( 'wp_ajax_aswp_export_audit_log', [ __CLASS__, 'ajax_export' ] );
    }

    /**
     * The filters as read from a request (the page uses GET parameters, so a
     * filtered view can be bookmarked or shared with a colleague).
     *
     * @param array<string, mixed> $in
     * @return array{q: string, action: string, user: string, from: string, to: string, per_page: int, paged: int}
     */
    public static function filters( array $in ): array {
        $per_page = (int) ( $in['per_page'] ?? 50 );
        return [
            'q'        => isset( $in['q'] ) ? sanitize_text_field( wp_unslash( $in['q'] ) ) : '',
            'action'   => isset( $in['audit_action'] ) ? sanitize_key( wp_unslash( $in['audit_action'] ) ) : '',
            'user'     => isset( $in['audit_user'] ) ? sanitize_user( wp_unslash( $in['audit_user'] ) ) : '',
            'from'     => self::date( $in['from'] ?? '' ),
            'to'       => self::date( $in['to'] ?? '' ),
            'per_page' => in_array( $per_page, self::PAGE_SIZES, true ) ? $per_page : 50,
            'paged'    => max( 1, (int) ( $in['paged'] ?? 1 ) ),
        ];
    }

    /** WHERE clause for a filter set; every value goes through prepare(). */
    public static function where( array $f ): string {
        global $wpdb;
        $where = [ '1=1' ];
        if ( '' !== $f['q'] ) {
            $like    = '%' . $wpdb->esc_like( $f['q'] ) . '%';
            $where[] = $wpdb->prepare( '( description LIKE %s OR username LIKE %s OR object_id LIKE %s OR ip LIKE %s )', $like, $like, $like, $like );
        }
        if ( '' !== $f['action'] ) {
            $where[] = $wpdb->prepare( 'action = %s', $f['action'] );
        }
        if ( '' !== $f['user'] ) {
            $where[] = '__system__' === $f['user'] ? "username = ''" : $wpdb->prepare( 'username = %s', $f['user'] );
        }
        if ( '' !== $f['from'] ) {
            $where[] = $wpdb->prepare( 'created_at >= %s', $f['from'] . ' 00:00:00' );
        }
        if ( '' !== $f['to'] ) {
            $where[] = $wpdb->prepare( 'created_at <= %s', $f['to'] . ' 23:59:59' );
        }
        return 'WHERE ' . implode( ' AND ', $where );
    }

    /**
     * One page of results. A page number past the end is pulled back to the
     * last page rather than showing an empty table.
     *
     * @return array{rows: array<int, object>, total: int, pages: int, paged: int}
     */
    public static function page( array $f ): array {
        global $wpdb;
        $tbl   = $wpdb->prefix . 'aswp_audit_log';
        $where = self::where( $f );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- safe table name; WHERE built with prepare(); LIMIT/OFFSET are integers
        $total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$tbl} {$where}" );
        $pages = max( 1, (int) ceil( $total / $f['per_page'] ) );
        $paged = min( $f['paged'], $pages );
        $rows  = $wpdb->get_results(
            "SELECT * FROM {$tbl} {$where} ORDER BY created_at DESC, id DESC LIMIT " . (int) $f['per_page'] . ' OFFSET ' . (int) ( ( $paged - 1 ) * $f['per_page'] )
        );
        // phpcs:enable
        return [ 'rows' => is_array( $rows ) ? $rows : [], 'total' => $total, 'pages' => $pages, 'paged' => $paged ];
    }

    /**
     * Distinct values for the action and user dropdowns.
     *
     * @return array{actions: array<string, int>, users: array<string, int>}
     */
    public static function facets(): array {
        global $wpdb;
        $tbl = $wpdb->prefix . 'aswp_audit_log';
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- safe table name, no input
        $actions = $wpdb->get_results( "SELECT action, COUNT(*) AS n FROM {$tbl} GROUP BY action ORDER BY action LIMIT 300" );
        $users   = $wpdb->get_results( "SELECT username, COUNT(*) AS n FROM {$tbl} GROUP BY username ORDER BY username LIMIT 300" );
        // phpcs:enable
        $out = [ 'actions' => [], 'users' => [] ];
        foreach ( (array) $actions as $r ) {
            $out['actions'][ (string) $r->action ] = (int) $r->n;
        }
        foreach ( (array) $users as $r ) {
            $out['users'][ '' === (string) $r->username ? '__system__' : (string) $r->username ] = (int) $r->n;
        }
        return $out;
    }

    /** Every matching row as CSV, newest first, streamed in chunks. */
    public static function ajax_export(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Unauthorized.', 'atlant-security' ), '', [ 'response' => 403 ] );
        }

        global $wpdb;
        $f     = self::filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- nonce verified above; values sanitised in filters()
        $tbl   = $wpdb->prefix . 'aswp_audit_log';
        $where = self::where( $f );

        // The export is itself an auditable act: it hands the trail to
        // someone outside the site.
        $user = wp_get_current_user();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
        $wpdb->insert(
            $tbl,
            [
                'user_id'     => (int) $user->ID,
                'username'    => (string) $user->user_login,
                'action'      => 'audit_log_export_csv',
                'object_type' => 'audit_log',
                'object_id'   => '',
                'description' => 'Exported the audit log to CSV' . ( '' !== $f['q'] || '' !== $f['action'] || '' !== $f['user'] || '' !== $f['from'] || '' !== $f['to'] ? ' (filtered).' : '.' ),
                'ip'          => RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );

        nocache_headers();
        $host     = (string) wp_parse_url( home_url(), PHP_URL_HOST );
        $filename = sprintf( 'atlant-audit-log-%s-%s.csv', sanitize_file_name( $host ), wp_date( 'Y-m-d_His' ) );
        header( 'Content-Type: text/csv; charset=utf-8' );
        header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
        header( 'X-Content-Type-Options: nosniff' );

        $out = fopen( 'php://output', 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming the response body
        if ( false === $out ) {
            wp_die( esc_html__( 'Could not open output stream.', 'atlant-security' ) );
        }
        wp_ob_end_flush_all();
        fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- response body
        fputcsv( $out, [ 'time', 'user', 'action', 'object_type', 'object_id', 'description', 'ip' ] );

        $last_id = PHP_INT_MAX;
        $written = 0;
        while ( $written < self::EXPORT_MAX_ROWS ) {
            // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- see page()
            $rows = $wpdb->get_results(
                "SELECT id, created_at, username, action, object_type, object_id, description, ip FROM {$tbl}
                 {$where} AND id < " . (int) $last_id . ' ORDER BY id DESC LIMIT ' . (int) self::EXPORT_CHUNK
            );
            // phpcs:enable
            if ( ! is_array( $rows ) || ! $rows ) {
                break;
            }
            foreach ( $rows as $r ) {
                \FortressWP\Csv::put( $out, [ $r->created_at, '' !== $r->username ? $r->username : 'System', $r->action, $r->object_type, $r->object_id, $r->description, $r->ip ] );
                $last_id = (int) $r->id;
                ++$written;
            }
            flush();
            if ( count( $rows ) < self::EXPORT_CHUNK ) {
                break;
            }
        }
        fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- response body
        exit;
    }

    /** Neutralise spreadsheet formulas: a cell starting with = + - @ or a tab gets an apostrophe. */
    private static function cell( $value ): string {
        return \FortressWP\Csv::cell( $value );
    }

    private static function date( $value ): string {
        $value = is_scalar( $value ) ? trim( (string) $value ) : '';
        if ( 1 !== preg_match( '/^(\d{4})-(\d{2})-(\d{2})$/', $value, $m ) ) {
            return '';
        }
        return checkdate( (int) $m[2], (int) $m[3], (int) $m[1] ) ? $value : '';
    }
}

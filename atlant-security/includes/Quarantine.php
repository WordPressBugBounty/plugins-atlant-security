<?php
/**
 * Files quarantined by the malware scanner (removed in 1.1.49).
 *
 * Until 1.1.48 the scanner could move a flagged file to
 * wp-content/aswp-quarantine/ and put it back with a Restore button. The
 * scanner is gone, but a site may still hold quarantined files, some of
 * them false positives that a plugin or theme needs. This class keeps the
 * Restore button for those (on the Post-Breach page, shown only while the
 * list is not empty). It never quarantines anything and never deletes the
 * folder or the list; uninstall still removes both.
 *
 * @package FortressWP
 */

namespace FortressWP;

defined( 'ABSPATH' ) || exit;

class Quarantine {

    /** name in the folder => [ 'file' => path from ABSPATH, 'at' => time, 'file_raw' => base64 path on disk (optional) ] */
    public const MAP_OPTION = 'aswp_quarantine_map';

    public static function init(): void {
        // Same action name as the scanner used, so a cached admin.js works.
        add_action( 'wp_ajax_aswp_restore_quarantined', [ __CLASS__, 'ajax_restore' ] );
    }

    public static function folder(): string {
        return trailingslashit( WP_CONTENT_DIR ) . 'aswp-quarantine/';
    }

    /**
     * The quarantined files that can still be put back, newest first.
     *
     * @return array<int,array{name:string,file:string,at:int}>
     */
    public static function entries(): array {
        $out = [];
        foreach ( (array) get_option( self::MAP_OPTION, [] ) as $name => $entry ) {
            if ( ! is_string( $name ) || ! is_array( $entry ) || empty( $entry['file'] ) ) {
                continue;
            }
            if ( ! self::is_entry_name( $name ) || ! is_file( self::folder() . $name ) ) {
                continue;
            }
            $out[] = [
                'name' => $name,
                'file' => ltrim( (string) $entry['file'], '/' ),
                'at'   => (int) ( $entry['at'] ?? 0 ),
            ];
        }
        usort( $out, static fn( array $a, array $b ): int => $b['at'] <=> $a['at'] );
        return $out;
    }

    /** Files can be moved only by a site administrator; on a network, a network administrator. */
    public static function can_handle_files(): bool {
        if ( ! current_user_can( 'manage_options' ) ) {
            return false;
        }
        return ! is_multisite() || current_user_can( 'manage_network' );
    }

    /**
     * AJAX: move a quarantined file back to its original location.
     */
    public static function ajax_restore(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! self::can_handle_files() ) {
            $message = is_multisite() && current_user_can( 'manage_options' )
                ? 'On a multisite network only a network administrator can restore files.'
                : 'You are not allowed to do this.';
            wp_send_json_error( [ 'message' => $message ], 403 );
        }

        // Matched exactly against the list, never through sanitize_file_name():
        // that adds "_" after "php" in "helper.php.1700000000.quarantine.txt",
        // the very names the scanner gave quarantined PHP files (so Restore
        // failed for them until 1.1.49).
        $name = isset( $_POST['name'] ) && is_string( $_POST['name'] ) ? (string) wp_unslash( $_POST['name'] ) : '';
        $map  = (array) get_option( self::MAP_OPTION, [] );
        if ( ! self::is_entry_name( $name ) || ! array_key_exists( $name, $map ) || ! is_array( $map[ $name ] ) || empty( $map[ $name ]['file'] ) ) {
            wp_send_json_error( [ 'message' => 'Unknown quarantine entry.' ] );
        }

        $rel_file = ltrim( (string) $map[ $name ]['file'], '/' );
        if ( ! empty( $map[ $name ]['file_raw'] ) ) {
            $raw = base64_decode( (string) $map[ $name ]['file_raw'], true );
            if ( is_string( $raw ) && '' !== $raw ) {
                $rel_file = ltrim( $raw, '/' );
            }
        }
        $source = self::folder() . $name;
        $dest   = ABSPATH . $rel_file;

        // The destination folder must resolve inside ABSPATH.
        $dest_dir     = realpath( dirname( $dest ) );
        $real_abspath = rtrim( (string) realpath( ABSPATH ), DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR;
        if ( ! $dest_dir || ! str_starts_with( $dest_dir . DIRECTORY_SEPARATOR, $real_abspath ) ) {
            wp_send_json_error( [ 'message' => 'Original location is no longer valid.' ] );
        }
        if ( ! is_file( $source ) ) {
            wp_send_json_error( [ 'message' => 'The quarantined copy no longer exists.' ] );
        }
        if ( file_exists( $dest ) ) {
            wp_send_json_error( [ 'message' => 'A file already exists at the original location; not overwriting it.' ] );
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';
        global $wp_filesystem;
        if ( ! $wp_filesystem ) {
            WP_Filesystem();
        }
        if ( ! $wp_filesystem || ! $wp_filesystem->move( $source, $dest ) ) {
            wp_send_json_error( [ 'message' => 'Could not move the file back. Check permissions.' ] );
        }

        unset( $map[ $name ] );
        update_option( self::MAP_OPTION, $map, false );

        $shown = self::utf8_text( $rel_file );
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => get_current_user_id(),
                'username'    => wp_get_current_user()->user_login,
                'action'      => 'scanner_restore',
                'object_type' => 'file',
                'object_id'   => strlen( $shown ) <= 80 ? $shown : '...' . (string) preg_replace( '/^[\x80-\xBF]+/', '', substr( $shown, -77 ) ),
                'description' => sprintf( 'Restored quarantined file %s to %s.', $name, $shown ),
                'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? RequestLogger::get_real_ip() : '',
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );

        wp_send_json_success( [ 'message' => 'File restored to ' . $shown . '.' ] );
    }

    /**
     * A name the scanner could have given a file in the quarantine folder:
     * "<original name>.<time>.quarantine.txt", one path segment, nothing that
     * leads out of the folder.
     */
    private static function is_entry_name( $name ): bool {
        return is_string( $name )
            && '' !== $name
            && strlen( $name ) <= 255
            && str_ends_with( $name, '.quarantine.txt' )
            && false === strpbrk( $name, "/\:\0" )
            && basename( $name ) === $name;
    }

    /** Text the database will accept: bytes that are not UTF-8 are read as Latin-1. */
    private static function utf8_text( string $text ): string {
        if ( 1 === preg_match( '//u', $text ) ) {
            return $text;
        }
        return (string) preg_replace_callback(
            '/[\x80-\xFF]/',
            static fn( array $m ): string => chr( 0xC0 | ( ord( $m[0] ) >> 6 ) ) . chr( 0x80 | ( ord( $m[0] ) & 0x3F ) ),
            $text
        );
    }
}

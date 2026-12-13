<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * GeoIP country lookup using MaxMind GeoLite2-Country MMDB database.
 *
 * Handles lazy reader initialization, IP-to-country lookups,
 * database download/update, and AJAX endpoints for the admin UI.
 */
class GeoIP {

    private static ?self $instance = null;
    private ?MaxMindReader $reader = null;
    private bool  $init_attempted = false;
    private bool  $available      = false;

    /** Suppress repeated error logging - max once per hour. */
    private const ERROR_LOG_TRANSIENT = 'aswp_geoip_error_logged';

    public static function instance(): self {
        if ( null === self::$instance ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {}

    // ── Primary Lookup ───────────────────────────────────────────────────

    /**
     * Resolve IP address to 2-letter ISO 3166-1 country code.
     *
     * @param string $ip IPv4 or IPv6 address.
     * @return string 2-letter country code (e.g. 'US', 'DE') or '' if unknown.
     */
    public function country( string $ip ): string {
        if ( ! $this->ensure_reader() ) {
            return '';
        }

        try {
            $record = $this->reader->get( $ip );
            if ( is_array( $record ) && isset( $record['country']['iso_code'] ) ) {
                return strtoupper( (string) $record['country']['iso_code'] );
            }
            // Some IPs (like private ranges) have no country record
            return '';
        } catch ( \Throwable $e ) {
            $this->log_error_throttled( 'Lookup failed for ' . $ip . ': ' . $e->getMessage() );
            return '';
        }
    }

    // ── Reader Management ────────────────────────────────────────────────

    /**
     * Lazily initialize the MMDB reader. Returns true if available.
     */
    private function ensure_reader(): bool {
        if ( $this->init_attempted ) {
            return $this->available;
        }
        $this->init_attempted = true;

        $path = self::db_path();
        if ( ! is_file( $path ) ) {
            return false;
        }

        try {
            $this->reader    = new MaxMindReader( $path );
            $this->available = true;
            return true;
        } catch ( \Throwable $e ) {
            $this->log_error_throttled( 'Cannot open MMDB: ' . $e->getMessage() );
            return false;
        }
    }

    // ── Database Path & Info ─────────────────────────────────────────────

    /**
     * Full filesystem path to the MMDB file.
     */
    public static function db_path(): string {
        $upload_dir = wp_upload_dir();
        return $upload_dir['basedir'] . '/aswp-geoip/GeoLite2-Country.mmdb';
    }

    /**
     * Directory containing the MMDB file.
     */
    public static function db_dir(): string {
        $upload_dir = wp_upload_dir();
        return $upload_dir['basedir'] . '/aswp-geoip';
    }

    /**
     * Check if the MMDB database file exists.
     */
    public static function db_exists(): bool {
        return is_file( self::db_path() );
    }

    /**
     * Return info about the current database file.
     *
     * @return array{exists: bool, size: int, modified: string, build: string, type: string}
     */
    public static function db_info(): array {
        $path = self::db_path();
        $info = [
            'exists'   => false,
            'size'     => 0,
            'size_h'   => '',
            'modified' => '',
            'build'    => '',
            'type'     => '',
        ];

        if ( ! is_file( $path ) ) {
            return $info;
        }

        $info['exists']   = true;
        $info['size']     = (int) filesize( $path );
        $info['size_h']   = size_format( $info['size'], 1 );
        // filemtime() is a real Unix timestamp - wp_date() renders it in
        // the site timezone so it matches every other time in the admin.
        $info['modified'] = wp_date( 'Y-m-d H:i:s', filemtime( $path ) );

        try {
            $reader = new MaxMindReader( $path );
            $meta   = $reader->metadata();
            $reader->close();

            $info['type']  = $meta['db_type'] ?? '';
            $info['build'] = $meta['build_epoch']
                ? wp_date( 'Y-m-d', $meta['build_epoch'] )
                : '';
        } catch ( \Throwable $e ) {
            // DB file exists but is corrupt
            $info['type'] = 'error: ' . $e->getMessage();
        }

        return $info;
    }

    // ── Download & Update ────────────────────────────────────────────────

    /**
     * Download GeoLite2-Country database from MaxMind.
     *
     * @return array{success: bool, message: string}
     */
    public static function download_db(): array {
        $license_key = trim( (string) get_option( 'aswp_maxmind_license_key', '' ) );
        if ( empty( $license_key ) ) {
            return [ 'success' => false, 'message' => 'MaxMind license key not configured.' ];
        }

        // Ensure target directory exists before streaming download
        $dir = self::db_dir();
        if ( ! is_dir( $dir ) ) {
            wp_mkdir_p( $dir );
            file_put_contents( $dir . '/.htaccess', "Order Deny,Allow\nDeny from all\n" );
            file_put_contents( $dir . '/index.php', '<?php // silence' );
        }

        // Build download URL
        $url = add_query_arg( [
            'edition_id'  => 'GeoLite2-Country',
            'license_key' => $license_key,
            'suffix'      => 'tar.gz',
        ], 'https://download.maxmind.com/app/geoip_download' );

        // Download archive
        $response = wp_remote_get( $url, [
            'timeout'   => 120,
            'sslverify' => true,
            'stream'    => true,
            'filename'  => self::temp_archive_path(),
        ] );

        if ( is_wp_error( $response ) ) {
            self::cleanup_temp();
            return [ 'success' => false, 'message' => 'Download failed: ' . $response->get_error_message() ];
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code === 401 ) {
            self::cleanup_temp();
            return [ 'success' => false, 'message' => 'Invalid license key (HTTP 401). Check your MaxMind account.' ];
        }
        if ( $code !== 200 ) {
            self::cleanup_temp();
            return [ 'success' => false, 'message' => "Download failed with HTTP $code." ];
        }

        // Extract .mmdb from tar.gz archive
        $result = self::extract_mmdb();
        self::cleanup_temp();

        if ( $result['success'] ) {
            // Store in WP-local time to stay consistent with every other
            // stored timestamp in the plugin (current_time('mysql')).
            update_option( 'aswp_geoip_last_updated', current_time( 'mysql' ) );

            // Reset singleton reader so next lookup uses new file
            self::release_reader();
        }

        return $result;
    }

    /**
     * Close the reader this request holds on the database, so that the file
     * can be replaced (Windows refuses to replace an open file) and the next
     * lookup opens the new one.
     */
    private static function release_reader(): void {
        if ( self::$instance ) {
            if ( self::$instance->reader ) {
                self::$instance->reader->close();
                self::$instance->reader = null;
            }
            self::$instance->init_attempted = false;
            self::$instance->available      = false;
        }
    }

    /** Where a download is unpacked and checked before it replaces the database. */
    private static function new_db_path(): string {
        return self::db_path() . '.new';
    }

    /**
     * Check that a file is a working country database: it opens, and looking
     * up well-known addresses neither fails nor comes back empty for all of
     * them.
     *
     * @return array{ok: bool, message: string, meta: array}
     */
    private static function check_mmdb( string $path ): array {
        try {
            $reader = new MaxMindReader( $path );
            $meta   = $reader->metadata();
            $found  = false;
            // Google DNS, Cloudflare DNS, RIPE NCC: addresses every GeoLite2
            // release knows.
            foreach ( [ '8.8.8.8', '1.1.1.1', '193.0.6.139', '2001:4860:4860::8888' ] as $ip ) {
                $record = $reader->get( $ip );
                $code   = is_array( $record ) ? ( $record['country']['iso_code'] ?? $record['registered_country']['iso_code'] ?? '' ) : '';
                if ( is_string( $code ) && preg_match( '/^[A-Za-z]{2}$/', $code ) ) {
                    $found = true;
                }
            }
            $reader->close();
            if ( ! $found ) {
                return [ 'ok' => false, 'message' => 'it does not know the country of any well-known address', 'meta' => $meta ];
            }
            return [ 'ok' => true, 'message' => '', 'meta' => $meta ];
        } catch ( \Throwable $e ) {
            return [ 'ok' => false, 'message' => $e->getMessage(), 'meta' => [] ];
        }
    }

    /**
     * Extract the .mmdb file from the downloaded tar.gz archive.
     *
     * @return array{success: bool, message: string}
     */
    private static function extract_mmdb(): array {
        $archive = self::temp_archive_path();
        if ( ! is_file( $archive ) ) {
            return [ 'success' => false, 'message' => 'Archive file not found.' ];
        }

        // Ensure target directory exists
        $dir = self::db_dir();
        if ( ! is_dir( $dir ) ) {
            wp_mkdir_p( $dir );
            // Protect directory from web access
            file_put_contents( $dir . '/.htaccess', "Order Deny,Allow\nDeny from all\n" );
            file_put_contents( $dir . '/index.php', '<?php // silence' );
        }

        // The download is unpacked next to the database, checked, and only then
        // put in its place. Until 1.1.43 it was written straight over the
        // database in use and deleted if it turned out to be invalid: one bad
        // download (cut short, or an error page) left the site with no
        // database, or for a moment with a half-written one.
        $new  = self::new_db_path();
        $kept = self::db_exists() ? ' The database already installed was kept.' : '';

        try {
            $phar = new \PharData( $archive );
            $mmdb_found = false;

            foreach ( new \RecursiveIteratorIterator( $phar ) as $file ) {
                if ( substr( $file->getFilename(), -5 ) === '.mmdb' ) {
                    $contents = file_get_contents( $file->getPathname() );
                    if ( $contents === false ) {
                        return [ 'success' => false, 'message' => 'Cannot read .mmdb from archive.' . $kept ];
                    }
                    $written = file_put_contents( $new, $contents );
                    if ( $written === false || $written !== strlen( $contents ) ) {
                        self::delete_new_db();
                        return [ 'success' => false, 'message' => 'Cannot write .mmdb to disk. Check permissions on wp-content/uploads/.' . $kept ];
                    }
                    $mmdb_found = true;
                    break;
                }
            }

            if ( ! $mmdb_found ) {
                return [ 'success' => false, 'message' => 'No .mmdb file found inside the archive.' . $kept ];
            }

            // Validate the extracted file
            $check = self::check_mmdb( $new );
            if ( ! $check['ok'] ) {
                self::delete_new_db();
                return [ 'success' => false, 'message' => 'Downloaded file is not a valid MMDB: ' . $check['message'] . '.' . $kept ];
            }

            // Put it in place. rename() replaces the old file in one step.
            self::release_reader();
            if ( ! @rename( $new, self::db_path() ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.rename_rename -- fallback below; WP_Filesystem::move() deletes the target first
                // Windows refuses to rename over a file that is open ("Access
                // is denied"), and every request that logs a visitor has the
                // database open. Copying over it works there. It is not one
                // step, so the result is checked again: the copy came from a
                // file that passed, and a reader that catches it half-written
                // answers "unknown country" (MaxMindReader's limits).
                $copied = @copy( $new, self::db_path() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- failure is reported below
                clearstatcache( true, self::db_path() );
                $whole  = $copied && filesize( self::db_path() ) === filesize( $new ) && self::check_mmdb( self::db_path() )['ok'];
                self::delete_new_db();
                if ( ! $whole ) {
                    return [
                        'success' => false,
                        'message' => $copied
                            ? 'The database file was not replaced completely. Download it again.'
                            : 'Cannot replace the database file. Check permissions on wp-content/uploads/aswp-geoip/.' . $kept,
                    ];
                }
            }

            $meta = $check['meta'];
            return [
                'success' => true,
                'message' => sprintf(
                    'GeoLite2 %s database installed (%s, built %s).',
                    $meta['db_type'] ?? 'Country',
                    size_format( filesize( self::db_path() ), 1 ),
                    ! empty( $meta['build_epoch'] ) ? wp_date( 'Y-m-d', $meta['build_epoch'] ) : 'unknown'
                ),
            ];
        } catch ( \Throwable $e ) {
            self::delete_new_db();
            return [ 'success' => false, 'message' => 'Archive extraction failed: ' . $e->getMessage() . $kept ];
        }
    }

    private static function delete_new_db(): void {
        $new = self::new_db_path();
        if ( is_file( $new ) ) {
            wp_delete_file( $new );
        }
    }

    private static function temp_archive_path(): string {
        return self::db_dir() . '/geolite2-country.tar.gz';
    }

    private static function cleanup_temp(): void {
        $tmp = self::temp_archive_path();
        if ( is_file( $tmp ) ) {
            wp_delete_file( $tmp );
        }
        // PharData may create a decompressed .tar
        $tar = self::db_dir() . '/geolite2-country.tar';
        if ( is_file( $tar ) ) {
            wp_delete_file( $tar );
        }
        // A copy left behind by a download that was interrupted
        self::delete_new_db();
    }

    // ── Cron Auto-Update ─────────────────────────────────────────────────

    /**
     * Weekly cron callback to update the database.
     */
    public static function cron_update(): void {
        if ( ! get_option( 'aswp_geoip_auto_update', true ) ) {
            return;
        }
        // Not while country lookup is off: the readme says the database is
        // downloaded only when the feature is in use.
        if ( ! get_option( 'aswp_geoip_enabled', false ) ) {
            return;
        }
        if ( empty( get_option( 'aswp_maxmind_license_key', '' ) ) ) {
            return;
        }

        $result = self::download_db();

        if ( ! $result['success'] && defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( '[ASWP] GeoIP auto-update failed: ' . $result['message'] ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- guarded by WP_DEBUG
        }
    }

    // ── AJAX Endpoints ───────────────────────────────────────────────────

    /**
     * AJAX: Download/update GeoIP database.
     */
    public static function ajax_download(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        // Persist a license key supplied inline with the download request so the
        // user does not have to click "Save Settings" separately first. The key
        // field posts here on every download/update click.
        if ( isset( $_POST['license_key'] ) ) {
            $key = sanitize_text_field( wp_unslash( $_POST['license_key'] ) );
            $key = trim( $key );
            if ( '' !== $key && $key !== (string) get_option( 'aswp_maxmind_license_key', '' ) ) {
                update_option( 'aswp_maxmind_license_key', $key );
            }
        }

        $result = self::download_db();
        if ( $result['success'] ) {
            wp_send_json_success( [
                'message' => $result['message'],
                'db_info' => self::db_info(),
            ] );
        } else {
            wp_send_json_error( [ 'message' => $result['message'] ] );
        }
    }

    /**
     * AJAX: Test IP lookup.
     */
    public static function ajax_test_lookup(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized.' ], 403 );
        }

        $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        if ( empty( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP address.' ] );
        }

        if ( ! self::db_exists() ) {
            wp_send_json_error( [ 'message' => 'GeoIP database not installed. Download it first.' ] );
        }

        $geo     = self::instance();
        $country = $geo->country( $ip );

        wp_send_json_success( [
            'ip'      => $ip,
            'country' => $country ?: '(not found)',
        ] );
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * Log an error at most once per hour to avoid flooding.
     */
    private function log_error_throttled( string $message ): void {
        if ( get_transient( self::ERROR_LOG_TRANSIENT ) ) {
            return;
        }
        if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
            error_log( '[ASWP] GeoIP: ' . $message ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- throttled + guarded by WP_DEBUG
        }
        set_transient( self::ERROR_LOG_TRANSIENT, 1, HOUR_IN_SECONDS );
    }
}

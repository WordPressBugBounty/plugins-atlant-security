<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * "Block PHP in Uploads", and the uploads directory-listing check.
 *
 * Up to 1.1.35 the aswp_block_php_uploads option was a checkbox and nothing
 * more: no rule was ever written anywhere, while the Hardening page and the
 * Vulnerability Audit reported "PHP execution in uploads blocked" purely
 * because the checkbox was on. This module writes the rule (Apache and
 * LiteSpeed read .htaccess; nginx and IIS get a snippet to paste), then
 * verifies it the only way that proves anything: it drops a small PHP file
 * into uploads, asks the web server for it over HTTP, and looks at what
 * comes back. The same self-request is used to see whether the directory
 * can be listed. Both results are cached for a few hours.
 */
class UploadsGuard {

    private const MARKER     = 'Atlant Security';
    private const PROBE_KEY  = 'aswp_uploads_guard_probe';
    private const PROBE_TTL  = 6 * HOUR_IN_SECONDS;
    private const STATE_KEY  = 'aswp_uploads_guard_state';
    private const MIGRATED   = 'aswp_uploads_guard_v1';

    /** Extensions the rule refuses, as an Apache/nginx regex fragment. */
    private const EXT_REGEX  = '(?:php|phtml|phar|php[3-8]|pht|phps)';

    public static function init(): void {
        // The setting is saved from the Settings page, the Hardening page's
        // Enable button and the setup wizard; all go through update_option.
        add_action( 'update_option_aswp_block_php_uploads', [ __CLASS__, 'on_setting_updated' ], 10, 2 );
        add_action( 'add_option_aswp_block_php_uploads',    [ __CLASS__, 'on_setting_added' ], 10, 2 );

        add_action( 'wp_ajax_aswp_uploads_guard_recheck', [ __CLASS__, 'ajax_recheck' ] );
        add_action( 'wp_ajax_aswp_uploads_guard_index',   [ __CLASS__, 'ajax_add_index' ] );

        // A PHP file added to the media library is deleted at once, whatever
        // the setting (it was part of the malware scanner until 1.1.48).
        add_action( 'add_attachment', [ __CLASS__, 'delete_php_attachment' ] );

        // Sites that updated with the option already on (it defaults to on)
        // never had the rules written. Done once, the first time an
        // administrator opens wp-admin, so any surprise is seen by someone
        // who can act on it rather than by a visitor.
        if ( ! get_option( self::MIGRATED ) ) {
            add_action( 'admin_init', [ __CLASS__, 'migrate_once' ] );
        }
    }

    /**
     * A PHP file has no business in the media library: WordPress refuses one
     * unless the uploader may post unfiltered files, or another plugin
     * widens the allowed types. Deleted on arrival, with an alert.
     *
     * @param mixed $attachment_id
     */
    public static function delete_php_attachment( $attachment_id ): void {
        $attachment_id = (int) $attachment_id;
        $file          = $attachment_id > 0 ? get_attached_file( $attachment_id ) : false;
        if ( ! is_string( $file ) || '' === $file || 'php' !== strtolower( pathinfo( $file, PATHINFO_EXTENSION ) ) ) {
            return;
        }
        wp_delete_attachment( $attachment_id, true );
        if ( class_exists( Notifications::class ) ) {
            Notifications::send_alert(
                'PHP File Upload Blocked',
                "A PHP file was uploaded to the media library and has been removed.
File: $file",
                'critical',
                'php_upload'
            );
        }
    }

    // ── Setting hooks ─────────────────────────────────────────────────────────

    public static function on_setting_updated( $old_value, $value ): void {
        self::sync( (bool) $value );
    }

    public static function on_setting_added( $option, $value ): void {
        self::sync( (bool) $value );
    }

    public static function migrate_once(): void {
        if ( wp_doing_ajax() || ! current_user_can( 'manage_options' ) ) {
            return;
        }
        // Flag first: a failure below must not run again on every page load.
        update_option( self::MIGRATED, 1, false );
        if ( get_option( 'aswp_block_php_uploads', true ) ) {
            self::sync( true );
        }
    }

    /** Write or remove the rules to match the setting, then forget cached probes. */
    private static function sync( bool $enabled ): void {
        $result = $enabled ? self::apply_rules() : self::remove_rules();
        update_option( self::STATE_KEY, $result + [ 'at' => time() ], false );
        delete_transient( self::PROBE_KEY );
    }

    // ── Status (what the Hardening page and the audit show) ──────────────────

    /**
     * @return array{
     *   enabled: bool, server: string, rules: string, rules_message: string,
     *   exec: string, exec_detail: string, listing: string, index_file: bool,
     *   verdict: string, checked_at: int, path: string, url: string,
     *   nginx_snippet: string, iis_snippet: string
     * }
     */
    public static function status( bool $fresh = false ): array {
        $enabled = (bool) get_option( 'aswp_block_php_uploads', true );
        $dir     = self::uploads_dir();
        $url     = self::uploads_url();
        $server  = self::server_kind();
        $state   = (array) get_option( self::STATE_KEY, [] );

        $rules         = self::rules_state( $dir, $server, $enabled );
        $rules_message = (string) ( $state['message'] ?? '' );
        if ( 'rejected' === ( $state['rules'] ?? '' ) && 'missing' === $rules ) {
            $rules = 'rejected';
        }

        $probe = $fresh ? false : get_transient( self::PROBE_KEY );
        if ( ! is_array( $probe ) ) {
            $probe = self::run_probes( $dir, $url );
            set_transient( self::PROBE_KEY, $probe, self::PROBE_TTL );
        }

        $exec = (string) $probe['exec'];
        if ( in_array( $exec, [ 'blocked', 'exposed' ], true ) ) {
            $verdict = 'protected';
        } elseif ( 'executes' === $exec ) {
            $verdict = 'unprotected';
        } elseif ( $enabled && 'written' === $rules ) {
            $verdict = 'unverified';
        } else {
            $verdict = 'unprotected';
        }

        return [
            'enabled'       => $enabled,
            'server'        => $server,
            'rules'         => $rules,
            'rules_message' => $rules_message,
            'exec'          => $exec,
            'exec_detail'   => (string) $probe['exec_detail'],
            'listing'       => (string) $probe['listing'],
            'index_file'    => '' !== $dir && file_exists( trailingslashit( $dir ) . 'index.html' ),
            'verdict'       => $verdict,
            'checked_at'    => (int) $probe['checked_at'],
            'path'          => $dir,
            'url'           => $url,
            'nginx_snippet' => self::nginx_snippet( $url ),
            'iis_snippet'   => self::iis_snippet(),
        ];
    }

    /**
     * Status without ever making a self-request: null until the Hardening
     * page (or a re-check) has run the probes. For pages that must stay fast.
     */
    public static function cached_status(): ?array {
        return is_array( get_transient( self::PROBE_KEY ) ) ? self::status() : null;
    }

    /** Plain-language account of the execution check, for the Hardening row. */
    public static function describe( array $s ): string {
        $when = $s['checked_at'] ? ' (checked ' . human_time_diff( $s['checked_at'], time() ) . ' ago)' : '';
        switch ( $s['verdict'] ) {
            case 'protected':
                return ( 'exposed' === $s['exec']
                    ? 'Verified: the server does not run PHP placed in uploads; it returns the file as plain text instead.'
                    : 'Verified: a PHP file placed in uploads is refused by the server (' . $s['exec_detail'] . ').' ) . $when;
            case 'unverified':
                return 'Rules are in place, but the site could not request itself to confirm them' . ( $s['exec_detail'] ? ' (' . $s['exec_detail'] . ')' : '' ) . '. Click Re-check once loopback requests work, or test by hand: upload a file named test.php and open it in a browser; it must not run.';
        }
        // Unprotected.
        if ( ! $s['enabled'] ) {
            return 'Not enabled. Turning it on writes the rules and verifies them.';
        }
        switch ( $s['rules'] ) {
            case 'rejected':
                return 'The server refused the rules: ' . $s['rules_message'];
            case 'unwritable':
                return 'wp-content/uploads/.htaccess cannot be written by PHP. Make the uploads directory writable, or add the rules yourself: ' . self::nginx_or_htaccess_hint( $s );
            case 'n/a':
                return 'This server (' . $s['server'] . ') does not read .htaccess files, so the rule has to go into the server configuration. Paste the snippet below, reload the server, then Re-check.';
        }
        if ( 'executes' === $s['exec'] ) {
            return 'The rules are in wp-content/uploads/.htaccess, yet the server still ran a test PHP file. Apache is most likely configured to ignore .htaccess in that directory (AllowOverride None). Ask your host to allow .htaccess overrides for wp-content/uploads, or to add the same rule to the virtual host' . $when;
        }
        return 'Could not verify' . ( $s['exec_detail'] ? ': ' . $s['exec_detail'] : '' ) . '. Click Re-check.';
    }

    private static function nginx_or_htaccess_hint( array $s ): string {
        return 'nginx' === $s['server'] ? 'see the snippet below.' : 'the Apache rules are shown below.';
    }

    // ── Probes ────────────────────────────────────────────────────────────────

    /**
     * Two self-requests. The execution probe drops a PHP file whose SOURCE
     * never contains the string it PRINTS, so a 200 response tells us
     * unambiguously whether PHP ran. The listing probe fetches the current
     * month's upload folder (an existing directory with no index file) and
     * looks for a directory index page.
     */
    private static function run_probes( string $dir, string $url ): array {
        $out = [ 'exec' => 'unknown', 'exec_detail' => '', 'listing' => 'unknown', 'checked_at' => time() ];
        if ( '' === $dir || ! is_dir( $dir ) ) {
            $out['exec_detail'] = 'uploads directory not found';
            return $out;
        }
        if ( '' === $url ) {
            $out['exec_detail'] = 'uploads URL unknown';
            return $out;
        }

        if ( ! wp_is_writable( $dir ) ) {
            $out['exec_detail'] = 'uploads directory is not writable, so no test file could be placed';
        } else {
            $name = 'aswp-exec-probe-' . bin2hex( random_bytes( 6 ) ) . '.php';
            $file = trailingslashit( $dir ) . $name;
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- short-lived probe file in uploads
            if ( false === file_put_contents( $file, "<?php echo 'ASWP' . 'EXEC';\n" ) ) {
                $out['exec_detail'] = 'could not write a test file';
            } else {
                try {
                    [ $out['exec'], $out['exec_detail'] ] = self::classify_exec( self::fetch( trailingslashit( $url ) . $name ) );
                } finally {
                    wp_delete_file( $file );
                }
            }
        }

        $out['listing'] = self::classify_listing( self::fetch( self::listing_probe_url( $url ) ) );
        return $out;
    }

    private static function classify_exec( $res ): array {
        if ( is_wp_error( $res ) ) {
            return [ 'unknown', 'the site could not reach itself: ' . $res->get_error_message() ];
        }
        $code = (int) wp_remote_retrieve_response_code( $res );
        $body = (string) wp_remote_retrieve_body( $res );
        if ( 200 === $code && str_contains( $body, 'ASWPEXEC' ) ) {
            return [ 'executes', 'the server executed a PHP file placed in uploads' ];
        }
        if ( 200 === $code && str_contains( $body, '<?php' ) ) {
            return [ 'exposed', 'served as plain text, not executed' ];
        }
        if ( in_array( $code, [ 401, 403, 404, 406, 410 ], true ) ) {
            return [ 'blocked', 'HTTP ' . $code ];
        }
        return [ 'unknown', 'unexpected HTTP ' . $code ];
    }

    private static function classify_listing( $res ): string {
        if ( is_wp_error( $res ) ) {
            return 'unknown';
        }
        $code = (int) wp_remote_retrieve_response_code( $res );
        $body = (string) wp_remote_retrieve_body( $res );
        if ( 200 === $code && preg_match( '/<title>\s*Index of|<h1>\s*Index of|Directory listing for|\[To Parent Directory\]|<pre><a href="\.\.\/">/i', $body ) ) {
            return 'on';
        }
        return in_array( $code, [ 200, 401, 403, 404 ], true ) ? 'off' : 'unknown';
    }

    /**
     * The WAF's "Uploads Directory Probe" rule matches a request for the
     * uploads root (real visitors never ask for it), so the listing check
     * uses the current month's folder, which wp_upload_dir() creates.
     */
    private static function listing_probe_url( string $url ): string {
        $u      = wp_upload_dir();
        $subdir = is_array( $u ) && ! empty( $u['subdir'] ) && ! empty( $u['path'] ) && is_dir( $u['path'] ) ? (string) $u['subdir'] : '';
        return trailingslashit( $url ) . ( '' !== $subdir ? trailingslashit( ltrim( $subdir, '/' ) ) : '' );
    }

    private static function fetch( string $url ) {
        return wp_remote_get( $url, [
            'timeout'     => 5,
            'redirection' => 0,
            // Same as WordPress uses for its own loopback requests.
            'sslverify'   => apply_filters( 'https_local_ssl_verify', false ),
            'headers'     => [
                'Cache-Control' => 'no-cache',
                'User-Agent'    => 'AtlantSecurity/' . ASWP_VERSION . ' (self-check; +' . home_url( '/' ) . ')',
            ],
        ] );
    }

    // ── Rules ─────────────────────────────────────────────────────────────────

    /**
     * Write the .htaccess block and prove the server still serves the
     * directory afterwards. A directive the server is configured to refuse
     * ("Options not allowed here") turns EVERY request in uploads into a 500,
     * images included, which is far worse than the problem being fixed. So:
     * try the full block, check one static file, fall back to a block without
     * Options, check again, and if even that fails take everything out.
     *
     * @return array{rules: string, message: string}
     */
    private static function apply_rules(): array {
        $server = self::server_kind();
        if ( ! in_array( $server, [ 'apache', 'unknown' ], true ) ) {
            return [ 'rules' => 'n/a', 'message' => 'not an Apache-style server' ];
        }
        $dir = self::uploads_dir();
        if ( '' === $dir || ! is_dir( $dir ) ) {
            return [ 'rules' => 'unwritable', 'message' => 'uploads directory not found' ];
        }
        $file = trailingslashit( $dir ) . '.htaccess';

        foreach ( [ true, false ] as $with_indexes ) {
            if ( ! self::write_block( $file, self::htaccess_rules( $with_indexes ) ) ) {
                return [ 'rules' => 'unwritable', 'message' => '.htaccess is not writable' ];
            }
            $static = self::static_probe( $dir, self::uploads_url() );
            if ( 'error' !== $static ) {
                return [ 'rules' => 'written', 'message' => $with_indexes ? '' : 'written without "Options -Indexes" (the server refuses that directive here)' ];
            }
        }

        self::remove_block( $file );
        return [
            'rules'   => 'rejected',
            'message' => 'with the rules in place the server answered HTTP 500 for a plain text file in uploads, so they were removed again. Ask your host to allow .htaccess overrides (AllowOverride AuthConfig Limit) for wp-content/uploads, or to add the rules to the virtual host.',
        ];
    }

    private static function remove_rules(): array {
        $dir = self::uploads_dir();
        if ( '' !== $dir && file_exists( trailingslashit( $dir ) . '.htaccess' ) ) {
            self::remove_block( trailingslashit( $dir ) . '.htaccess' );
        }
        return [ 'rules' => 'missing', 'message' => '' ];
    }

    /** One static request. 'error' means the rules broke the directory. */
    private static function static_probe( string $dir, string $url ): string {
        if ( '' === $url || ! wp_is_writable( $dir ) ) {
            return 'unknown';
        }
        $name = 'aswp-static-probe-' . bin2hex( random_bytes( 6 ) ) . '.txt';
        $file = trailingslashit( $dir ) . $name;
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- short-lived probe file in uploads
        if ( false === file_put_contents( $file, 'ok' ) ) {
            return 'unknown';
        }
        try {
            $res = self::fetch( trailingslashit( $url ) . $name );
        } finally {
            wp_delete_file( $file );
        }
        if ( is_wp_error( $res ) ) {
            return 'unknown';
        }
        return 500 === (int) wp_remote_retrieve_response_code( $res ) ? 'error' : 'ok';
    }

    public static function htaccess_rules( bool $with_indexes = true ): string {
        $match = '<FilesMatch "(?i)\.' . self::EXT_REGEX . '(?:\.|$)">';
        $lines = [
            '# BEGIN ' . self::MARKER,
            '# Written by the Atlant Security plugin ("Block PHP in Uploads").',
            '# Removed again when that setting is switched off.',
            '<IfModule mod_authz_core.c>',
            "\t" . $match,
            "\t\tRequire all denied",
            "\t</FilesMatch>",
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            "\t" . $match,
            "\t\tOrder Deny,Allow",
            "\t\tDeny from all",
            "\t</FilesMatch>",
            '</IfModule>',
        ];
        if ( $with_indexes ) {
            $lines[] = 'Options -Indexes';
        }
        $lines[] = '# END ' . self::MARKER;
        return implode( "\n", $lines );
    }

    public static function nginx_snippet( string $url ): string {
        $path = (string) wp_parse_url( $url, PHP_URL_PATH );
        $path = '/' . trim( '' !== $path ? $path : '/wp-content/uploads', '/' );
        return "# Atlant Security: no PHP execution and no directory listing in uploads.\n"
            . "# Put this ABOVE the \"location ~ \\.php\$\" block in the server { } section,\n"
            . "# then: nginx -t && nginx -s reload\n"
            . 'location ~* ^' . str_replace( '.', '\.', $path ) . '/.*\.' . self::EXT_REGEX . "(?:\\.|\$) {\n"
            . "    return 403;\n"
            . "}\n"
            . '# Only needed if "autoindex on" is set somewhere in this server block.' . "\n"
            . 'location ' . $path . "/ {\n"
            . "    autoindex off;\n"
            . "}";
    }

    public static function iis_snippet(): string {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            . "<!-- Atlant Security: save as wp-content/uploads/web.config -->\n"
            . "<configuration>\n  <system.webServer>\n    <handlers accessPolicy=\"Read\" />\n"
            . "    <directoryBrowse enabled=\"false\" />\n  </system.webServer>\n</configuration>";
    }

    private static function write_block( string $file, string $rules ): bool {
        $existing = file_exists( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local .htaccess
        $kept     = rtrim( self::strip_block( $existing ) );
        $content  = ( '' === $kept ? '' : $kept . "\n\n" ) . $rules . "\n";
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- writing the uploads .htaccess
        return false !== file_put_contents( $file, $content, LOCK_EX );
    }

    private static function remove_block( string $file ): void {
        if ( ! file_exists( $file ) ) {
            return;
        }
        $kept = trim( self::strip_block( (string) file_get_contents( $file ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local .htaccess
        if ( '' === $kept ) {
            wp_delete_file( $file );
            return;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- writing the uploads .htaccess
        file_put_contents( $file, $kept . "\n", LOCK_EX );
    }

    private static function strip_block( string $content ): string {
        $pattern = '/\R?# BEGIN ' . preg_quote( self::MARKER, '/' ) . '\R.*?# END ' . preg_quote( self::MARKER, '/' ) . '\R?/s';
        $result  = preg_replace( $pattern, '', $content );
        return is_string( $result ) ? $result : $content;
    }

    private static function rules_state( string $dir, string $server, bool $enabled ): string {
        if ( ! in_array( $server, [ 'apache', 'unknown' ], true ) ) {
            return 'n/a';
        }
        $file = '' !== $dir ? trailingslashit( $dir ) . '.htaccess' : '';
        if ( '' !== $file && file_exists( $file ) && str_contains( (string) file_get_contents( $file ), '# BEGIN ' . self::MARKER ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local .htaccess
            return 'written';
        }
        if ( $enabled && ( '' === $dir || ! wp_is_writable( $dir ) || ( file_exists( $file ) && ! wp_is_writable( $file ) ) ) ) {
            return 'unwritable';
        }
        return 'missing';
    }

    // ── Directory index file ──────────────────────────────────────────────────

    /** An empty index.html stops a listing of the uploads root on any server. */
    public static function add_index_file(): bool {
        $dir = self::uploads_dir();
        if ( '' === $dir || ! is_dir( $dir ) ) {
            return false;
        }
        $file = trailingslashit( $dir ) . 'index.html';
        if ( file_exists( $file ) ) {
            return true;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- creating an empty index file
        $ok = false !== file_put_contents( $file, '' );
        delete_transient( self::PROBE_KEY );
        return $ok;
    }

    // ── AJAX ──────────────────────────────────────────────────────────────────

    public static function ajax_recheck(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        // Re-apply so a rule removed by hand, or a host that only now allows
        // overrides, is picked up as well.
        if ( get_option( 'aswp_block_php_uploads', true ) ) {
            self::sync( true );
        }
        wp_send_json_success( self::status( true ) );
    }

    public static function ajax_add_index(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        if ( ! self::add_index_file() ) {
            wp_send_json_error( [ 'message' => 'Could not create wp-content/uploads/index.html (directory not writable).' ] );
        }
        wp_send_json_success( self::status( true ) );
    }

    // ── Paths ─────────────────────────────────────────────────────────────────

    /**
     * The uploads ROOT. On multisite wp_upload_dir() points at
     * uploads/sites/N; an .htaccess at the root covers every site.
     */
    public static function uploads_dir(): string {
        $u = wp_upload_dir( null, false );
        if ( ! is_array( $u ) || empty( $u['basedir'] ) ) {
            return '';
        }
        return (string) preg_replace( '#[\\\\/]sites[\\\\/]\d+$#', '', wp_normalize_path( (string) $u['basedir'] ) );
    }

    public static function uploads_url(): string {
        $u = wp_upload_dir( null, false );
        if ( ! is_array( $u ) || empty( $u['baseurl'] ) ) {
            return '';
        }
        return (string) preg_replace( '#/sites/\d+$#', '', untrailingslashit( (string) $u['baseurl'] ) );
    }

    public static function server_kind(): string {
        $sw = strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ?? '' ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- server variable
        if ( str_contains( $sw, 'apache' ) || str_contains( $sw, 'litespeed' ) ) {
            return 'apache';
        }
        if ( str_contains( $sw, 'nginx' ) ) {
            return 'nginx';
        }
        if ( str_contains( $sw, 'microsoft-iis' ) ) {
            return 'iis';
        }
        if ( str_contains( $sw, 'caddy' ) ) {
            return 'caddy';
        }
        return 'unknown';
    }
}

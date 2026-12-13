<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

class Hardening {

    public static function init(): void {
        // Force HTTPS for wp-admin and the login page.
        //
        // Until 1.1.42 this added a `force_ssl_admin` FILTER. WordPress has no
        // such filter, only a function of that name, so the setting did
        // nothing while the Hardening page and the Vulnerability Audit showed
        // it as secure. The FORCE_SSL_ADMIN constant cannot be used either:
        // core defines it before plugins load. Calling the function is what
        // works.
        //
        // It is switched on only after an administrator has been seen in
        // wp-admin over HTTPS (note_https_admin). That proves HTTPS works for
        // this site's admin, so a site that had the box ticked all along is
        // not suddenly redirected to an address that does not answer when it
        // updates. The proof names the host it was seen on: a copy of the
        // database on another address (staging, a local machine) has to earn
        // its own. Safe Mode turns it off.
        if ( get_option( 'aswp_force_ssl_admin', false )
             && ! ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) ) {
            if ( self::https_admin_proven() && function_exists( 'force_ssl_admin' ) ) {
                force_ssl_admin( true );
            } else {
                add_action( 'admin_init', [ __CLASS__, 'note_https_admin' ] );
            }
        }

        // Disable file editor
        if ( get_option( 'aswp_disable_file_editor', true ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
            define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant
        }

        // Block REST API user endpoint
        if ( get_option( 'aswp_block_rest_users', true ) ) {
            add_filter( 'rest_endpoints', [ __CLASS__, 'disable_rest_users' ] );
        }

        // Disable XML-RPC
        if ( get_option( 'aswp_block_xmlrpc', true ) ) {
            add_filter( 'xmlrpc_enabled', '__return_false' );
            // `xmlrpc_enabled` only switches off the methods that need a
            // login. Pingbacks do not, and they are what "XML-RPC
            // amplification" is: until 1.1.43 pingback.ping still answered
            // while the About page listed that attack as covered.
            add_filter( 'xmlrpc_methods', [ __CLASS__, 'remove_pingback_methods' ] );
            add_filter( 'wp_headers', [ __CLASS__, 'remove_pingback_header' ] );
        }

        // Security headers
        add_action( 'send_headers', [ __CLASS__, 'send_security_headers' ] );

        // Remove unneeded wp_head items
        remove_action( 'wp_head', 'wlwmanifest_link' );
        remove_action( 'wp_head', 'rsd_link' );
        remove_action( 'wp_head', 'rest_output_link_wp_head' );

        // Auto-update plugins
        if ( get_option( 'aswp_auto_update_plugins', false ) ) {
            add_filter( 'auto_update_plugin', '__return_true' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook
        }

        // Auto-update themes
        if ( get_option( 'aswp_auto_update_themes', false ) ) {
            add_filter( 'auto_update_theme', '__return_true' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core hook
        }
    }

    /** XML-RPC is switched off: take the pingback methods out as well. */
    public static function remove_pingback_methods( $methods ) {
        if ( is_array( $methods ) ) {
            unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
        }
        return $methods;
    }

    /** ...and stop advertising the pingback address in every response. */
    public static function remove_pingback_header( $headers ) {
        if ( is_array( $headers ) ) {
            unset( $headers['X-Pingback'] );
        }
        return $headers;
    }

    /**
     * Record that an administrator reached wp-admin over HTTPS. Only is_ssl()
     * counts: a forwarded-protocol header can be sent by anyone, and a site
     * where WordPress itself does not see HTTPS would loop on the redirect.
     */
    public static function note_https_admin(): void {
        if ( is_ssl() && current_user_can( 'manage_options' ) && ! self::https_admin_proven() ) {
            $host = self::site_host();
            if ( '' !== $host ) {
                update_option( 'aswp_https_admin_ok', $host, true );
            }
        }
    }

    /** The site's host name, lower case, as the proof is stored and compared. */
    private static function site_host(): string {
        return strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
    }

    /** An administrator has been seen in wp-admin over HTTPS on THIS host. */
    private static function https_admin_proven(): bool {
        $proof = get_option( 'aswp_https_admin_ok' );
        return is_string( $proof ) && '' !== $proof && $proof === self::site_host();
    }

    /**
     * What "HTTPS Forced for Admin" is actually doing, measured from
     * WordPress rather than read back from the checkbox.
     *
     * @return array{state:string,desc:string} state: ok | pending | off
     */
    public static function https_admin_status(): array {
        $forced = function_exists( 'force_ssl_admin' ) && force_ssl_admin();
        if ( $forced ) {
            return [
                'state' => 'ok',
                'desc'  => 'WordPress is redirecting the login page and wp-admin to HTTPS.',
            ];
        }
        if ( ! get_option( 'aswp_force_ssl_admin', false ) ) {
            return [
                'state' => 'off',
                'desc'  => 'The login page and wp-admin can be opened over plain http://, where passwords and session cookies can be read in transit.',
            ];
        }
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) {
            return [
                'state' => 'pending',
                'desc'  => 'Switched on, but paused by Safe Mode.',
            ];
        }
        // Proven during this very request (note_https_admin ran on
        // admin_init, after init() decided): active from the next page load.
        // Until 1.1.46 the audit re-run that follows "Enable" said "pending"
        // to an administrator who was already on https.
        if ( self::https_admin_proven() ) {
            return [
                'state' => 'ok',
                'desc'  => 'HTTPS works for wp-admin on this site, so from the next page load WordPress redirects the login page and wp-admin to HTTPS.',
            ];
        }
        return [
            'state' => 'pending',
            'desc'  => 'Switched on, but not active yet. Open wp-admin once with https:// in the address. That shows HTTPS works here, and from then on http:// is redirected.',
        ];
    }

    public static function disable_rest_users( $endpoints ) {
        if ( ! is_array( $endpoints ) ) return $endpoints;
        if ( ! is_user_logged_in() ) {
            if ( isset( $endpoints['/wp/v2/users'] ) ) {
                unset( $endpoints['/wp/v2/users'] );
            }
            if ( isset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] ) ) {
                unset( $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
            }
        }
        return $endpoints;
    }

    public static function send_security_headers(): void {
        if ( headers_sent() ) return;

        // The Security Headers module sends the configurable headers. When it
        // is switched OFF, off has to mean off: until 1.1.43 this fallback
        // still sent X-Frame-Options, Referrer-Policy and a Permissions-Policy
        // that turned geolocation, microphone and camera off for the whole
        // site, which no page mentioned and no setting could change. A site
        // owner who switched the headers off because one of them broke an
        // embed or a map kept the problem. Only the two things that cannot
        // break a page remain.
        if ( ! get_option( 'aswp_headers_enabled', true ) ) {
            header( 'X-Content-Type-Options: nosniff' );
            header_remove( 'X-Powered-By' );
        }
    }
}

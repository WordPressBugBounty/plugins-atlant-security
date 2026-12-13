<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * One description per hardening option, shared by the Settings page, the
 * Hardening checklist, the Vulnerability Audit and the setup wizard.
 *
 * Each entry carries the text the pages used to repeat (and contradict), and
 * a `warn` for the options that can break something when switched on: the
 * pages show it as a confirmation before the change is saved. The setup
 * wizard already explained some of these consequences; the other pages
 * enabled the same options with one click and no warning at all.
 */
class HardeningCatalog {

    /**
     * @return array<string, array{label: string, desc: string, recommended: bool, warn?: string}>
     */
    public static function options(): array {
        static $options = null;
        if ( null !== $options ) {
            return $options;
        }

        $options = [
            'aswp_disable_file_editor' => [
                'label'       => 'WordPress File Editor Disabled',
                'desc'        => 'Prevents editing theme and plugin files from wp-admin (sets DISALLOW_FILE_EDIT). An attacker with an admin session would otherwise have a built-in PHP editor.',
                'recommended' => true,
            ],
            'aswp_block_xmlrpc' => [
                'label'       => 'XML-RPC Disabled',
                'desc'        => 'Refuses logins and pingbacks over XML-RPC, the two ways it is abused (password guessing and traffic amplification). Most sites never use it.',
                'recommended' => true,
                'warn'        => "Disabling XML-RPC breaks the WordPress mobile apps, Jetpack, and any service that publishes to this site through xmlrpc.php.\n\nIf you use any of those, keep XML-RPC on: the login protection, the rate limiter and the WAF cover its abuse anyway.",
            ],
            'aswp_hide_wp_version' => [
                'label'       => 'WordPress Version Hidden',
                'desc'        => 'Removes the version number from the generator tag, feeds and core asset URLs, so scanners cannot pick exploits by version.',
                'recommended' => true,
            ],
            'aswp_block_rest_users' => [
                'label'       => 'REST API User Enumeration Blocked',
                'desc'        => 'Hides /wp-json/wp/v2/users from visitors who are not logged in. It lists every username otherwise.',
                'recommended' => true,
            ],
            'aswp_block_author_enum' => [
                'label'       => 'Author ID Scans Blocked',
                'desc'        => 'Sends ?author=N probes to the home page instead of letting WordPress redirect them to the author archive, which spells out the username.',
                'recommended' => true,
            ],
            'aswp_mask_author_slug' => [
                'label'       => 'Usernames Hidden in Author URLs',
                'desc'        => 'Rebuilds /author/... from each user\'s display name instead of the login name. Archives keep working and old URLs redirect. Needs a display name that differs from the username.',
                'recommended' => false,
                'warn'        => "Enabling this rewrites your public author archive URLs, using each author's display name instead of their username.\n\nAuthor archives keep working, and the previous URLs are redirected to the new ones so existing links do not break. You can undo it at any time with \"Restore original author URLs\" on the Hardening page.\n\nAuthors whose display name is still identical to their username are listed afterwards so you can give them a real name.",
            ],
            'aswp_log_enabled' => [
                'label'       => 'Visitor Logging Enabled',
                'desc'        => 'Records every request, which is what the dashboard, the visitor log, auto-blocking and incident review are built on.',
                'recommended' => true,
            ],
            'aswp_force_ssl_admin' => [
                'label'       => 'HTTPS Forced for Admin',
                'desc'        => 'Forces HTTPS for the login page and wp-admin so passwords and cookies never travel in the clear.',
                'recommended' => false,
                'warn'        => "Only enable this when the site already works over https:// - open your site with https:// first and make sure it loads without a certificate warning.\n\nIf HTTPS is not set up correctly, the login page and wp-admin redirect to an address that does not answer, and you are locked out until the setting is turned off again (Safe Mode: add define( 'ASWP_SAFE_MODE', true ); to wp-config.php).",
            ],
            'aswp_block_php_uploads' => [
                'label'       => 'PHP Execution in Uploads Blocked',
                'desc'        => 'Writes a rule into wp-content/uploads/.htaccess that refuses to run PHP from the uploads folder, where a successful upload exploit lands its web shell. Verified by a self-test on the Hardening page.',
                'recommended' => true,
            ],
            'aswp_auto_update_plugins' => [
                'label'       => 'Auto-Update Plugins',
                'desc'        => 'Installs plugin updates on their own, so a published vulnerability is patched before it is exploited.',
                'recommended' => false,
                'warn'        => "Plugin updates will install by themselves, including major versions that can change behaviour or break the layout, at whatever hour WordPress runs its update check.\n\nKeep backups running and look at the site after update days. Turn this off if a plugin update has broken the site before.",
            ],
            'aswp_auto_update_themes' => [
                'label'       => 'Auto-Update Themes',
                'desc'        => 'Installs theme updates on their own. Safe for stock themes; customised themes without a child theme lose their changes.',
                'recommended' => false,
                'warn'        => "Theme updates will install by themselves.\n\nIf the active theme was edited directly instead of through a child theme, an update overwrites those edits. Check that first.",
            ],
        ];

        return $options;
    }

    public static function get( string $option ): array {
        return self::options()[ $option ] ?? [ 'label' => $option, 'desc' => '', 'recommended' => false ];
    }

    /** The confirmation shown before switching an option on, or '' when none is needed. */
    public static function warning( string $option ): string {
        return (string) ( self::options()[ $option ]['warn'] ?? '' );
    }
}

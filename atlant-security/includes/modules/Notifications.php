<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Handles email, webhook, and Slack notifications for security events.
 *
 * Until 1.1.37 the only thing that ever raised an alert was the malware
 * scanner: modules logged events to the database, and nothing turned any of
 * them into a notification, although this page promised "lockout
 * notifications". Modules now fire `aswp_security_event` for the events in
 * catalog(); handle_event() applies the severity threshold and a per-type
 * roll-up window, and every delivery attempt is recorded for the
 * Notifications page.
 */
class Notifications {

    private const LEVELS = [ 'low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3 ];

    /** At most one alert of a type per window; noisy types are rolled up for longer. */
    private const DEFAULT_THROTTLE = 15 * MINUTE_IN_SECONDS;
    private const THROTTLE = [
        'login_lockout'      => 6 * HOUR_IN_SECONDS,
        'waf_autoblock'      => 6 * HOUR_IN_SECONDS,
        'honeypot_triggered' => 6 * HOUR_IN_SECONDS,
        'outbound_blocked'   => HOUR_IN_SECONDS,
    ];

    /** Alerts about one account: each account gets its own roll-up window. */
    private const PER_SUBJECT = [ 'admin_created', '2fa_locked' ];

    /** Delivery attempts kept for the "Recent alerts" table. */
    private const LOG_OPTION = 'aswp_notify_log';
    private const LOG_SIZE   = 30;

    /** Users already reported as new administrators during this request. */
    private static array $admins_reported = [];

    public static function init(): void {
        // Hook into security events
        add_action( 'aswp_security_event', [ __CLASS__, 'handle_event' ], 10, 3 );

        // A new administrator is the single most useful alert a security
        // plugin can send, and these hooks fire whether or not the audit log
        // is switched on. set_user_role also fires (before user_register)
        // when an account is created with a role.
        add_action( 'set_user_role', [ __CLASS__, 'on_role_set' ], 20, 3 );
        add_action( 'add_user_role', [ __CLASS__, 'on_role_added' ], 20, 2 );
        add_action( 'granted_super_admin', [ __CLASS__, 'on_super_admin' ], 20, 1 );
        // Code that writes the capabilities meta directly - the usual way a
        // backdoor makes itself an administrator - fires none of the above.
        // update_user_meta runs before the write, so the old value can be
        // compared: re-saving an existing administrator is not news.
        add_action( 'update_user_meta',  [ __CLASS__, 'before_caps_update' ], 20, 4 );
        add_action( 'added_user_meta',   [ __CLASS__, 'on_caps_meta' ], 20, 4 );
        add_action( 'updated_user_meta', [ __CLASS__, 'on_caps_meta' ], 20, 4 );

        add_action( 'aswp_notify_rollup', [ __CLASS__, 'send_rollup' ], 10, 3 );
        add_action( 'wp_ajax_aswp_notify_test', [ __CLASS__, 'ajax_test' ] );

        // Daily digest cron - ONLY scheduled while the digest is enabled.
        // Previously it was scheduled unconditionally (and the digest was on by
        // default), so every site mailed a morning summary nobody asked for.
        // Now: schedule when enabled, and actively unschedule when disabled so
        // the event stops firing the moment an admin turns the digest off (or
        // the opt-in migration turns it off) - no leftover cron, no stray mail.
        if ( get_option( 'aswp_notify_digest', false ) ) {
            if ( ! wp_next_scheduled( 'aswp_daily_digest' ) ) {
                // Fire at 08:00 SITE time (not 08:00 UTC).
                $next_8am = \FortressWP\Time::to_ts(
                    wp_date( 'Y-m-d', strtotime( '+1 day' ) ) . ' 08:00:00'
                );
                wp_schedule_event(
                    $next_8am ?: strtotime( 'tomorrow 08:00:00' ),
                    'daily',
                    'aswp_daily_digest'
                );
            }
        } else {
            $existing = wp_next_scheduled( 'aswp_daily_digest' );
            if ( $existing ) {
                wp_unschedule_event( $existing, 'aswp_daily_digest' );
            }
        }
        add_action( 'aswp_daily_digest', [ __CLASS__, 'send_daily_digest' ] );
    }

    /**
     * Everything that can raise an alert, with its severity - shown on the
     * Notifications page so the threshold can be chosen knowingly - and the
     * subject line its alerts carry.
     *
     * @return array<string, array{0: string, 1: string, 2: string}> type => [ description, severity, subject ]
     */
    public static function catalog(): array {
        return [
            'php_upload'         => [ 'A PHP file was uploaded through the media library (it is deleted at once)', 'critical', 'PHP file uploaded to the media library' ],
            'admin_created'      => [ 'A new administrator account was created, or an account was made administrator', 'high', 'New administrator account' ],
            '2fa_locked'         => [ 'Ten wrong two-factor codes for one account: someone has that password', 'high', 'Two-factor lockout: someone has an account password' ],
            'suspicious_cron'    => [ 'Cron Guard found an unexpected scheduled task (a common malware foothold)', 'medium', 'Unexpected scheduled task' ],
            'outbound_blocked'   => [ 'An outbound request from the site was blocked', 'medium', 'Outbound request blocked' ],
            '2fa_email_failed'   => [ 'A two-factor login code could not be emailed', 'medium', 'Two-factor code could not be emailed' ],
            'login_lockout'      => [ 'An IP was locked out after failed logins (low; medium at the 24-hour tier)', 'low', 'Login lockout' ],
            'waf_autoblock'      => [ 'The firewall auto-blocked an attacking IP', 'low', 'Firewall blocked an attacking IP' ],
            'honeypot_triggered' => [ 'A bot fell into a honeypot trap and was banned', 'low', 'Honeypot ban' ],
        ];
    }

    /** Subject line for an alert type; types outside the catalog get their name. */
    private static function subject_for( string $type ): string {
        return self::catalog()[ $type ][2] ?? ucwords( str_replace( '_', ' ', $type ) );
    }

    /** Did a channel take the alert of the last event? See last_event_sent(). */
    private static bool $last_sent = false;

    /**
     * Whether the last event raised was handed to a channel, as opposed to
     * dropped (threshold, mute, no channel), held back or failed. For a
     * module that must not count such an event as reported.
     */
    public static function last_event_sent(): bool {
        return self::$last_sent;
    }

    /** Whether an alert of this severity has a channel to go to right now. */
    public static function would_send( string $severity ): bool {
        $threshold = (string) get_option( 'aswp_notify_severity', 'medium' );
        if ( self::muted() || ( self::LEVELS[ $severity ] ?? 1 ) < ( self::LEVELS[ $threshold ] ?? 1 ) ) {
            return false;
        }
        return ( get_option( 'aswp_notify_email_enabled', false ) && get_option( 'aswp_notify_email', get_option( 'admin_email' ) ) )
            || ( get_option( 'aswp_notify_webhook_enabled', false ) && get_option( 'aswp_webhook_url', '' ) )
            || ( get_option( 'aswp_notify_slack_enabled', false ) && get_option( 'aswp_slack_webhook_url', '' ) );
    }

    // ── Main entry point ───────────────────────────────────────────────────────
    public static function handle_event( $type = '', $message = '', $severity = 'medium' ): void {
        self::$last_sent = false;
        $type     = sanitize_key( is_scalar( $type ) ? (string) $type : '' );
        $message  = is_scalar( $message ) ? (string) $message : '';
        $severity = is_string( $severity ) && isset( self::LEVELS[ $severity ] ) ? $severity : 'medium';
        if ( '' === $type ) return;

        $threshold = (string) get_option( 'aswp_notify_severity', 'medium' );
        if ( self::LEVELS[ $severity ] < ( self::LEVELS[ $threshold ] ?? 1 ) ) return;

        // Roll-up: one alert per kind per window. Repeats inside the window
        // are counted and reported - with the next alert of that kind, or by
        // a scheduled summary when the window ends - so a site under constant
        // attack gets a summary instead of a flood.
        //
        // A "kind" is the type AND the severity, so a low lockout cannot
        // swallow the medium "persistent attacker" one; for alerts about one
        // account it is also that account, so two new administrators in ten
        // minutes are two alerts, not one alert and a counter.
        $key = $type . '|' . $severity;
        if ( in_array( $type, self::PER_SUBJECT, true ) ) {
            $key .= '|' . explode( "\n", $message, 2 )[0];
        }
        $window = self::THROTTLE[ $type ] ?? self::DEFAULT_THROTTLE;
        $tkey   = 'aswp_notif_throttle_' . md5( $key );
        $state  = get_transient( $tkey );
        if ( is_array( $state ) && (int) ( $state['until'] ?? 0 ) > time() ) {
            $state['suppressed'] = (int) ( $state['suppressed'] ?? 0 ) + 1;
            set_transient( $tkey, $state, (int) $state['until'] - time() + DAY_IN_SECONDS );
            if ( 1 === $state['suppressed'] ) {
                wp_schedule_single_event( (int) $state['until'] + 30, 'aswp_notify_rollup', [ $tkey, $type, $severity ] );
            }
            return;
        }
        $held_back = is_array( $state ) ? (int) ( $state['suppressed'] ?? 0 ) : 0;
        set_transient( $tkey, [ 'until' => time() + $window, 'suppressed' => 0 ], $window + DAY_IN_SECONDS );

        if ( $held_back > 0 ) {
            $message .= sprintf(
                "\n\n%d more alert(s) of this kind were held back since the previous one. At most one is sent every %s; the full list is in the Atlant Security event log.",
                $held_back,
                human_time_diff( 0, $window )
            );
        }

        foreach ( self::send_alert( self::subject_for( $type ), $message, $severity, $type ) as $outcome ) {
            if ( str_starts_with( $outcome, 'sent' ) || str_starts_with( $outcome, 'queued' ) ) {
                self::$last_sent = true;
            }
        }
    }

    /**
     * Cron, at the end of a roll-up window: report what was held back if no
     * later alert of that kind has done so already.
     */
    public static function send_rollup( $tkey = '', $type = '', $severity = 'medium' ): void {
        $tkey     = is_string( $tkey ) ? $tkey : '';
        $type     = sanitize_key( is_scalar( $type ) ? (string) $type : '' );
        $severity = is_string( $severity ) && isset( self::LEVELS[ $severity ] ) ? $severity : 'medium';
        if ( ! str_starts_with( $tkey, 'aswp_notif_throttle_' ) ) return;

        $state = get_transient( $tkey );
        $count = is_array( $state ) ? (int) ( $state['suppressed'] ?? 0 ) : 0;
        if ( $count <= 0 ) return;
        $state['suppressed'] = 0;
        set_transient( $tkey, $state, DAY_IN_SECONDS );

        self::send_alert( self::subject_for( $type ) . ' (summary)', sprintf(
            '%d more alert(s) of this kind were held back during the last %s, after the one already sent. The details of each are in the Atlant Security event log.',
            $count,
            human_time_diff( 0, self::THROTTLE[ $type ] ?? self::DEFAULT_THROTTLE )
        ), $severity, $type );
    }

    // ── New administrators ─────────────────────────────────────────────────────

    public static function on_role_set( $user_id, $role = '', $old_roles = [] ): void {
        if ( 'administrator' === $role ) {
            self::report_admin( (int) $user_id, is_array( $old_roles ) ? $old_roles : [] );
        }
    }

    public static function on_role_added( $user_id, $role = '' ): void {
        if ( 'administrator' === $role ) {
            self::report_admin( (int) $user_id, [] );
        }
    }

    public static function on_super_admin( $user_id ): void {
        self::report_admin( (int) $user_id, [], true );
    }

    /** Was each user an administrator just before their capabilities were rewritten? */
    private static array $was_admin = [];

    private static function is_caps_key( $meta_key ): bool {
        global $wpdb;
        return is_string( $meta_key ) && $wpdb->get_blog_prefix() . 'capabilities' === $meta_key;
    }

    private static function caps_say_admin( $value ): bool {
        $caps = maybe_unserialize( $value );
        return is_array( $caps ) && ! empty( $caps['administrator'] );
    }

    public static function before_caps_update( $meta_id, $user_id = 0, $meta_key = '', $value = null ): void {
        if ( self::is_caps_key( $meta_key ) ) {
            self::$was_admin[ (int) $user_id ] = self::caps_say_admin( get_user_meta( (int) $user_id, $meta_key, true ) );
        }
    }

    /**
     * @param int    $meta_id
     * @param int    $user_id
     * @param string $meta_key
     * @param mixed  $value
     */
    public static function on_caps_meta( $meta_id, $user_id = 0, $meta_key = '', $value = null ): void {
        if ( ! self::is_caps_key( $meta_key ) || ! self::caps_say_admin( $value ) ) return;
        $user_id = (int) $user_id;
        if ( ! empty( self::$was_admin[ $user_id ] ) ) return; // already was one
        // set_role() writes this meta too; report_admin() reports a user once
        // per request however many of these hooks fire.
        self::report_admin( $user_id, [] );
    }

    private static function report_admin( int $user_id, array $old_roles, bool $super = false ): void {
        if ( $user_id <= 0 || isset( self::$admins_reported[ $user_id ] ) || in_array( 'administrator', $old_roles, true ) ) {
            return;
        }
        $user = get_userdata( $user_id );
        if ( ! $user ) return;
        self::$admins_reported[ $user_id ] = true;

        $actor   = wp_get_current_user();
        $by      = $actor && $actor->ID ? $actor->user_login : 'no logged-in user (a script, an import or a direct registration)';
        $created = ( time() - (int) strtotime( (string) $user->user_registered . ' UTC' ) ) < 10 * MINUTE_IN_SECONDS;
        $what    = $super ? 'was given network super admin rights' : ( $created ? 'was created as an administrator' : 'was made an administrator' );

        do_action( 'aswp_security_event', 'admin_created', sprintf(
            "The account \"%s\" (%s) %s.\nDone by: %s, from IP %s.\n\nIf you did not expect this, the site may be compromised: remove the account under Users, then run \"Audit Admin Accounts\" on the Atlant Security Post-Breach page.",
            $user->user_login,
            $user->user_email,
            $what,
            $by,
            \FortressWP\RequestLogger::get_real_ip()
        ), 'high' );
    }

    /**
     * Global mute check. Lets a site (or multisite network) admin silence
     * ALL Atlant notifications from ONE place instead of toggling every
     * subsite by hand:
     *
     *   - define( 'ASWP_DISABLE_NOTIFICATIONS', true ); in wp-config.php
     *     silences every email / webhook / Slack across the whole install
     *     (all subsites) immediately.
     *   - On multisite, a network option `aswp_disable_notifications` (set
     *     via update_site_option / WP-CLI) does the same, no code change.
     *   - Safe Mode (ASWP_BLOCKING_DISABLED) also mutes notifications.
     */
    private static function muted(): bool {
        if ( defined( 'ASWP_DISABLE_NOTIFICATIONS' ) && ASWP_DISABLE_NOTIFICATIONS ) {
            return true;
        }
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) {
            return true;
        }
        if ( function_exists( 'get_site_option' ) && get_site_option( 'aswp_disable_notifications', false ) ) {
            return true;
        }
        return false;
    }

    /**
     * Send an alert on every enabled channel and record what happened.
     *
     * @return array<string, string> channel => outcome
     */
    public static function send_alert( string $subject, string $body, string $severity = 'high', string $type = '' ): array {
        if ( self::muted() ) {
            self::log_delivery( $type, $subject, $severity, [ 'all channels' => 'muted (ASWP_DISABLE_NOTIFICATIONS, network mute or Safe Mode)' ] );
            return [];
        }

        $results = [];
        $email = (string) get_option( 'aswp_notify_email', get_option( 'admin_email' ) );
        if ( $email && get_option( 'aswp_notify_email_enabled', false ) ) {
            [ $ok, $error ] = self::send_email( $email, $subject, $body, $severity );
            $results['email'] = $ok ? 'sent to ' . $email : 'failed: ' . ( '' !== $error ? $error : 'wp_mail() returned false' );
        }

        $webhook = (string) get_option( 'aswp_webhook_url', '' );
        if ( $webhook && get_option( 'aswp_notify_webhook_enabled', false ) ) {
            $results['webhook'] = self::send_webhook( $webhook, $subject, $body, $severity );
        }

        $slack = (string) get_option( 'aswp_slack_webhook_url', '' );
        if ( $slack && get_option( 'aswp_notify_slack_enabled', false ) ) {
            $results['slack'] = self::send_slack( $slack, $subject, $body, $severity );
        }

        self::log_delivery( $type, $subject, $severity, $results ?: [ 'all channels' => 'none enabled - nothing was sent' ] );
        return $results;
    }

    /** Newest first. */
    public static function recent_deliveries(): array {
        $log = get_option( self::LOG_OPTION, [] );
        return is_array( $log ) ? $log : [];
    }

    private static function log_delivery( string $type, string $subject, string $severity, array $results ): void {
        $log = self::recent_deliveries();
        array_unshift( $log, [
            'at'       => current_time( 'mysql' ),
            'type'     => $type,
            'severity' => $severity,
            'subject'  => mb_substr( $subject, 0, 160 ),
            'results'  => $results,
        ] );
        update_option( self::LOG_OPTION, array_slice( $log, 0, self::LOG_SIZE ), false );
    }

    /**
     * "Send test" on the Notifications page. Uses the address or URL in the
     * form, so a channel can be checked before it is saved, and waits for the
     * answer instead of firing and forgetting like real alerts do.
     */
    public static function ajax_test(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        $channel = isset( $_POST['channel'] ) ? sanitize_key( wp_unslash( $_POST['channel'] ) ) : '';
        $target  = isset( $_POST['target'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['target'] ) ) ) : '';
        $subject = 'Test alert from Atlant Security';
        $body    = sprintf(
            "This is a test sent from the Notifications page by %s at %s.\nIf you can read it, real alerts will reach you here.",
            wp_get_current_user()->user_login,
            current_time( 'mysql' )
        );
        $muted_note = self::muted() ? ' Note: real alerts are currently muted on this site (ASWP_DISABLE_NOTIFICATIONS, the network mute, or Safe Mode).' : '';

        switch ( $channel ) {
            case 'email':
                if ( ! is_email( $target ) ) {
                    wp_send_json_error( [ 'message' => 'Enter a valid email address first.' ] );
                }
                [ $ok, $error ] = self::send_email( $target, $subject, $body, 'low' );
                $outcome = $ok ? 'sent to ' . $target : 'failed: ' . ( '' !== $error ? $error : 'wp_mail() returned false' );
                $message = $ok
                    ? "Sent to $target. If nothing arrives within a few minutes, check the spam folder; if it is not there either, this site's outgoing mail is not being delivered (an SMTP plugin usually fixes that)."
                    : 'WordPress could not send the email' . ( '' !== $error ? ' (' . $error . ')' : '' ) . '. The site has no working outgoing mail; install and configure an SMTP plugin, then test again.';
                break;
            case 'slack':
            case 'webhook':
                $outcome = 'slack' === $channel
                    ? self::send_slack( $target, $subject, $body, 'low', true )
                    : self::send_webhook( $target, $subject, $body, 'low', true );
                $ok      = str_starts_with( $outcome, 'delivered' );
                $message = ucfirst( $outcome ) . '.';
                break;
            default:
                wp_send_json_error( [ 'message' => 'Unknown channel.' ] );
        }

        self::log_delivery( 'test', $subject, 'low', [ $channel => $outcome ] );
        $ok ? wp_send_json_success( [ 'message' => $message . $muted_note ] ) : wp_send_json_error( [ 'message' => $message . $muted_note ] );
    }

    // ── Email ──────────────────────────────────────────────────────────────────
    /**
     * @return array{0: bool, 1: string} [ accepted by wp_mail(), mailer error if it reported one ]
     */
    private static function send_email( string $to, string $subject, string $body, string $severity ): array {
        $site  = esc_html( get_bloginfo( 'name' ) );
        $url   = esc_url( home_url() );
        // admin_url(), not home_url() + /wp-admin: WordPress can live in a
        // sub-directory, and the "Manage Alerts" link pointed at Settings.
        $dashboard = esc_url( admin_url( 'admin.php?page=aswp-security' ) );
        $manage    = esc_url( admin_url( 'admin.php?page=aswp-security-notifications' ) );
        $ip    = esc_html( \FortressWP\RequestLogger::get_real_ip() );
        $time  = esc_html( current_time( 'mysql' ) );
        $subject = esc_html( $subject );
        $body    = esc_html( $body );
        $color = match ( $severity ) {
            'critical' => '#c0392b',
            'high'     => '#e67e22',
            'medium'   => '#2471a3',
            default    => '#27ae60',
        };
        $badge = strtoupper( $severity );

        $html = '<!DOCTYPE html>'
            . '<html><head><meta charset="utf-8"></head>'
            . '<body style="margin:0;padding:0;background:#f0f2f5;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;">'
            . '<table width="100%" cellpadding="0" cellspacing="0" style="background:#f0f2f5;padding:40px 20px;">'
            . '<tr><td align="center">'
            . '<table width="560" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 4px 20px rgba(0,0,0,.1);">'
            . '<tr><td style="background:' . $color . ';padding:24px 32px;">'
            . '<p style="margin:0;color:#fff;font-size:0.8rem;font-weight:700;letter-spacing:.1em;text-transform:uppercase;">Atlant Security Alert</p>'
            . '<h1 style="margin:8px 0 0;color:#fff;font-size:1.4rem;">' . $subject . '</h1>'
            . '</td></tr>'
            . '<tr><td style="padding:28px 32px;">'
            . '<p style="margin:0 0 20px;color:#555;line-height:1.7;white-space:pre-line;">' . $body . '</p>'
            . '<table width="100%" cellpadding="0" cellspacing="0" style="background:#f8f9fa;border-radius:8px;padding:16px;">'
            . '<tr><td style="padding:4px 12px;color:#888;font-size:.8rem;">Site</td>'
            . '<td style="padding:4px 12px;color:#333;font-size:.8rem;font-weight:600;">' . $site . '</td></tr>'
            . '<tr><td style="padding:4px 12px;color:#888;font-size:.8rem;">URL</td>'
            . '<td style="padding:4px 12px;color:#333;font-size:.8rem;">' . $url . '</td></tr>'
            . '<tr><td style="padding:4px 12px;color:#888;font-size:.8rem;">Time</td>'
            . '<td style="padding:4px 12px;color:#333;font-size:.8rem;">' . $time . '</td></tr>'
            . '<tr><td style="padding:4px 12px;color:#888;font-size:.8rem;">IP</td>'
            . '<td style="padding:4px 12px;color:#333;font-size:.8rem;font-family:monospace;">' . $ip . '</td></tr>'
            . '<tr><td style="padding:4px 12px;color:#888;font-size:.8rem;">Severity</td>'
            . '<td style="padding:4px 12px;">'
            . '<span style="background:' . $color . ';color:#fff;padding:2px 8px;border-radius:12px;font-size:.7rem;font-weight:700;">' . $badge . '</span>'
            . '</td></tr></table>'
            . '<p style="margin:20px 0 0;">'
            . '<a href="' . $dashboard . '" style="background:' . $color . ';color:#fff;padding:10px 20px;border-radius:6px;text-decoration:none;font-weight:600;font-size:.85rem;">'
            . 'View Security Dashboard &rarr;</a></p>'
            . '</td></tr>'
            . '<tr><td style="background:#f8f9fa;padding:16px 32px;text-align:center;">'
            . '<p style="margin:0;color:#aaa;font-size:.72rem;">'
            . 'Atlant Security on ' . $site . ' | <a href="' . $manage . '" style="color:#aaa;">Manage Alerts</a>'
            . '</p></td></tr>'
            . '</table></td></tr></table>'
            . '</body></html>';

        $headers = [
            'Content-Type: text/html; charset=UTF-8',
            'From: Atlant Security <' . get_option( 'admin_email' ) . '>',
        ];

        // wp_mail() only says true/false; the mailer's own reason arrives
        // on wp_mail_failed. Catch it for the delivery log and the test.
        $error = '';
        $catch = static function ( $wp_error ) use ( &$error ) {
            if ( is_wp_error( $wp_error ) ) {
                $error = $wp_error->get_error_message();
            }
        };
        add_action( 'wp_mail_failed', $catch );
        $ok = (bool) wp_mail( $to, "[{$badge}] {$subject} - {$site}", $html, $headers );
        remove_action( 'wp_mail_failed', $catch );

        return [ $ok, $error ];
    }

    /**
     * Refuse URLs that are malformed or resolve to private / metadata
     * addresses. @return string '' when the URL may be called, otherwise why not.
     */
    private static function outbound_refusal( string $url ): string {
        // SSRF protection - `wp_http_validate_url()` checks scheme + parsed
        // structure but does NOT block private/loopback/link-local IP ranges
        // or DNS-rebinding tricks. We layer our own resolver-based check on
        // top: resolve the host, reject if any returned IP is in a private
        // or metadata range. (For full DNS-rebinding protection the cURL
        // CURLOPT_RESOLVE pin in OutboundMonitor also fires on this path.)
        if ( '' === $url || ! wp_http_validate_url( $url ) ) {
            return 'not sent: the URL is not a valid public http(s) address';
        }
        if ( ! self::host_is_public( $url ) ) {
            return 'not sent: the host does not resolve, or resolves to a private or internal address';
        }
        return '';
    }

    /**
     * What a blocking POST came back with, in words for the log. The status
     * code only, never the body: the test must not double as a way to read
     * other servers' responses.
     */
    private static function describe_response( $response ): string {
        if ( is_wp_error( $response ) ) {
            if ( 'aswp_outbound_blocked' === $response->get_error_code() ) {
                return 'failed: blocked by the Outbound Monitor - ' . $response->get_error_message();
            }
            return 'failed: the receiver could not be reached (' . $response->get_error_code() . ')';
        }
        $code = (int) wp_remote_retrieve_response_code( $response );
        if ( $code >= 200 && $code < 300 ) {
            return 'delivered (HTTP ' . $code . ')';
        }
        if ( $code >= 300 && $code < 400 ) {
            return 'rejected: the receiver answered with a redirect (HTTP ' . $code . '); use the final URL, redirects are not followed';
        }
        return 'rejected by the receiver: HTTP ' . $code;
    }

    /**
     * Request options shared by both senders. Redirects are never followed:
     * the host check above only vets the first address, and a public URL
     * that redirects to an internal one would otherwise carry the request
     * past it. A webhook that redirects is misconfigured anyway.
     */
    private static function post_args( string $json, bool $blocking ): array {
        return [
            'body'           => $json,
            'headers'        => [ 'Content-Type' => 'application/json' ],
            'timeout'        => $blocking ? 10 : 5,
            // Real alerts never hold up the request that triggered them; the
            // test waits so it can report what the receiver said.
            'blocking'       => $blocking,
            'redirection'    => 0,
            // The admin is checking the address they are configuring, so
            // the Outbound Monitor lets it past its domain allowlist (its
            // private-network block still applies). Saved addresses are
            // allowlisted already.
            'aswp_notify_test' => $blocking,
        ];
    }

    // ── Webhook (generic JSON) ─────────────────────────────────────────────────
    private static function send_webhook( string $url, string $subject, string $body, string $severity, bool $blocking = false ): string {
        $refusal = self::outbound_refusal( $url );
        if ( '' !== $refusal ) {
            return $refusal;
        }

        $response = wp_remote_post( $url, self::post_args( (string) wp_json_encode( [
            'source'    => 'aswp-security',
            'site'      => home_url(),
            'subject'   => $subject,
            'body'      => $body,
            'severity'  => $severity,
            'timestamp' => current_time( 'c' ),
            'ip'        => \FortressWP\RequestLogger::get_real_ip(),
        ] ), $blocking ) );
        return $blocking ? self::describe_response( $response ) : 'queued (sent without waiting for an answer)';
    }

    // ── Slack ──────────────────────────────────────────────────────────────────
    private static function send_slack( string $url, string $subject, string $body, string $severity, bool $blocking = false ): string {
        $refusal = self::outbound_refusal( $url );
        if ( '' !== $refusal ) {
            return $refusal;
        }
        $color = match ( $severity ) {
            'critical' => '#c0392b',
            'high'     => '#e67e22',
            'medium'   => '#2471a3',
            default    => '#27ae60',
        };
        $response = wp_remote_post( $url, self::post_args( (string) wp_json_encode( [
            'text'        => "🛡️ *Atlant Security Alert* - " . home_url(),
            'attachments' => [ [
                'color'   => $color,
                'title'   => $subject,
                'text'    => $body,
                'fields'  => [
                    [ 'title' => 'Severity', 'value' => strtoupper( $severity ), 'short' => true ],
                    [ 'title' => 'Time',     'value' => current_time( 'mysql' ),  'short' => true ],
                    [ 'title' => 'IP',       'value' => \FortressWP\RequestLogger::get_real_ip(), 'short' => true ],
                ],
                'footer'  => 'Atlant Security',
                'ts'      => time(),
            ] ],
        ] ), $blocking ) );
        return $blocking ? self::describe_response( $response ) : 'queued (sent without waiting for an answer)';
    }

    // ── Daily digest ───────────────────────────────────────────────────────────
    public static function send_daily_digest(): void {
        if ( self::muted() ) return;
        // Opt-in: the digest is OFF unless the admin explicitly enabled it,
        // and the email channel must also be enabled below.
        if ( ! get_option( 'aswp_notify_digest', false ) ) return;

        global $wpdb;
        $cutoff_24h = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $total   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_visitor_log WHERE created_at >= %s", $cutoff_24h ) );
        $bots    = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_visitor_log WHERE is_bot=1 AND created_at >= %s", $cutoff_24h ) );
        $blocked = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE created_at >= %s", $cutoff_24h ) );
        $waf     = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s AND created_at >= %s", 'waf_block', $cutoff_24h ) );
        $logins  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type = %s AND created_at >= %s", 'login_failed', $cutoff_24h ) );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        $body = "📊 Atlant Security Daily Digest\n\n"
              . "Last 24 hours on " . home_url() . ":\n\n"
              . "• Total requests:      $total\n"
              . "• Bot requests:        $bots\n"
              . "• Security events:     $blocked\n"
              . "• WAF blocks:          $waf\n"
              . "• Failed logins:       $logins\n\n"
              . "View your full dashboard: " . admin_url( 'admin.php?page=aswp-security' );

        // Daily digest goes out at low severity but is OPT-IN via the
        // `aswp_notify_digest` toggle - bypass the severity threshold so
        // users with `aswp_notify_severity = 'medium'` (the default) still
        // receive their digest. send_email() / send_slack() / send_webhook()
        // are called directly to skip the dedup + threshold gate.
        $results = [];
        $email   = (string) get_option( 'aswp_notify_email', get_option( 'admin_email' ) );
        if ( $email && get_option( 'aswp_notify_email_enabled', false ) ) {
            [ $ok, $error ] = self::send_email( $email, 'Daily Security Digest', $body, 'low' );
            $results['email'] = $ok ? 'sent to ' . $email : 'failed: ' . ( '' !== $error ? $error : 'wp_mail() returned false' );
        }
        $webhook = (string) get_option( 'aswp_webhook_url', '' );
        if ( $webhook && get_option( 'aswp_notify_webhook_enabled', false ) ) {
            $results['webhook'] = self::send_webhook( $webhook, 'Daily Security Digest', $body, 'low' );
        }
        $slack = (string) get_option( 'aswp_slack_webhook_url', '' );
        if ( $slack && get_option( 'aswp_notify_slack_enabled', false ) ) {
            $results['slack'] = self::send_slack( $slack, 'Daily Security Digest', $body, 'low' );
        }
        self::log_delivery( 'daily_digest', 'Daily Security Digest', 'low', $results ?: [ 'all channels' => 'none enabled - nothing was sent' ] );
    }

    /**
     * SSRF guard: returns false if the URL's host resolves to ANY private,
     * loopback, link-local, CGNAT, or cloud-metadata address.
     *
     * Resolves both IPv4 (A) and IPv6 (AAAA). If the host has even ONE
     * private IP in its DNS records, we refuse - protects against
     * round-robin tricks where attacker mixes a public and a private record.
     */
    private static function host_is_public( string $url ): bool {
        $host = wp_parse_url( $url, PHP_URL_HOST );
        if ( ! is_string( $host ) || '' === $host ) {
            return false;
        }
        $host = strtolower( $host );

        // Block loopback hostname aliases outright.
        if ( in_array( $host, [ 'localhost', 'localhost.localdomain', '0.0.0.0', '[::1]', '::1' ], true ) ) {
            return false;
        }
        if ( str_starts_with( $host, '[' ) && str_ends_with( $host, ']' ) ) {
            $host = substr( $host, 1, -1 );
        }

        // Resolve all A + AAAA records. If anything resolves to a private
        // / metadata range, refuse the request.
        $ips = [];
        if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
            $ips[] = $host;
        } elseif ( is_callable( [ OutboundMonitor::class, 'resolve_all_ips' ] ) ) {
            // The Outbound Monitor's lookup: absolute name first, so a missing
            // IPv6 record is not answered from the server's search domain.
            $ips = OutboundMonitor::resolve_all_ips( $host );
        } else {
            if ( function_exists( 'dns_get_record' ) ) {
                foreach ( (array) @dns_get_record( $host, DNS_A ) as $r ) {       // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                    if ( ! empty( $r['ip'] ) )    { $ips[] = (string) $r['ip']; }
                }
                foreach ( (array) @dns_get_record( $host, DNS_AAAA ) as $r ) {    // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                    if ( ! empty( $r['ipv6'] ) )  { $ips[] = (string) $r['ipv6']; }
                }
            }
            if ( empty( $ips ) && function_exists( 'gethostbynamel' ) ) {
                $list = @gethostbynamel( $host );                                 // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
                if ( is_array( $list ) ) { $ips = array_merge( $ips, $list ); }
            }
        }
        if ( empty( $ips ) ) {
            return false; // unresolvable = treat as suspicious
        }

        $blocked_extras = [ '169.254.169.254', '100.100.100.200' ]; // AWS/Alibaba metadata
        foreach ( array_unique( array_filter( $ips ) ) as $ip ) {
            // An IPv4 address written as IPv6 (::ffff:10.0.0.1) is still that
            // IPv4 address; PHP's private-range flag does not look inside it.
            // Every way of writing it: "::ffff:a9fe:a9fe" and the NAT64 form
            // "64:ff9b::a9fe:a9fe" are 169.254.169.254 too, and until 1.1.43
            // only the dotted form was recognised here.
            if ( is_callable( [ OutboundMonitor::class, 'embedded_ipv4' ] ) ) {
                $ip = OutboundMonitor::embedded_ipv4( $ip );
            } elseif ( 1 === preg_match( '/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i', $ip, $m ) ) {
                $ip = $m[1];
            }
            if ( in_array( $ip, $blocked_extras, true ) ) {
                return false;
            }
            if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) === false ) {
                // PHP says "private OR reserved" - refuse.
                return false;
            }
            // Ranges PHP does not count as private or reserved but which are
            // never a public webhook: carrier-grade NAT (100.64.0.0/10, which
            // also holds cloud metadata addresses), IETF protocol assignments
            // and the benchmarking range.
            foreach ( [ '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15' ] as $cidr ) {
                if ( self::ipv4_in_cidr( $ip, $cidr ) ) {
                    return false;
                }
            }
        }
        return true;
    }

    private static function ipv4_in_cidr( string $ip, string $cidr ): bool {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
            return false;
        }
        [ $net, $bits ] = explode( '/', $cidr );
        $mask = -1 << ( 32 - (int) $bits );
        return ( ip2long( $ip ) & $mask ) === ( ip2long( $net ) & $mask );
    }
}

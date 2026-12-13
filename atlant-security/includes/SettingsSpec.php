<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Limits for the plugin's numeric settings, in one place.
 *
 * The settings pages are saved over AJAX, so the min / max attributes on
 * their number inputs are never enforced by a browser form. Until 1.1.42
 * nothing else enforced them either, and "0" or an empty field meant:
 *
 *   log retention 0     the hourly cleanup deleted every log row
 *   max attempts 0      the first wrong password locked the address for 24 h
 *   lockout duration 0  lockouts that lasted no time at all
 *   auto-block 0        firewall blocks that never expired
 *
 * The limits are applied when a value is saved (ajax_save_settings) AND when
 * it is read (SettingsSpec::int), so a bad value already sitting in the
 * database is harmless without anyone having to re-save the page.
 */
class SettingsSpec {

    /** option => [ min, max, default ] */
    private const INT_RANGES = [
        'aswp_log_retention_days'   => [ 1, 365, 30 ],
        'aswp_login_max_attempts'   => [ 1, 20, 5 ],
        'aswp_login_lockout_1'      => [ 30, 86400, 300 ],
        'aswp_login_lockout_2'      => [ 60, 604800, 1800 ],
        'aswp_login_lockout_3'      => [ 300, 2592000, 86400 ],
        'aswp_auto_block_duration'  => [ 60, 2592000, 3600 ],
        'aswp_password_min_length'  => [ 8, 128, 12 ],
        'aswp_passphrase_words'     => [ 3, 8, 4 ],
        'aswp_cron_rate_limit'      => [ 10, 600, 60 ],
        'aswp_hsts_max_age'         => [ 300, 63072000, 31536000 ],
        // 0 is a real choice for these two: "unlimited" and "off".
        'aswp_max_sessions'         => [ 0, 50, 3 ],
        'aswp_session_idle_timeout' => [ 0, 86400, 0 ],
    ];

    /**
     * [ min, max, default ] for a numeric setting, or null when the option is
     * not one. Per-category rate limits (aswp_rate_<category>_max / _window)
     * accept 0, which the rate limiter reads as "use the built-in default".
     *
     * @return array{0:int,1:int,2:int}|null
     */
    public static function range( string $key ): ?array {
        if ( isset( self::INT_RANGES[ $key ] ) ) {
            return self::INT_RANGES[ $key ];
        }
        if ( preg_match( '/^aswp_rate_[a-z0-9_]+_(max|window)$/', $key, $m ) ) {
            return 'max' === $m[1] ? [ 0, 100000, 0 ] : [ 0, 86400, 0 ];
        }
        return null;
    }

    public static function is_int_setting( string $key ): bool {
        return null !== self::range( $key );
    }

    /**
     * Bring a submitted or stored value inside the setting's limits. Anything
     * that is not a whole number (an emptied field, text) becomes the default.
     *
     * @param mixed $value
     */
    public static function clamp( string $key, $value ): int {
        $range = self::range( $key );
        if ( null === $range ) {
            return (int) $value;
        }
        [ $min, $max, $default ] = $range;
        if ( is_bool( $value ) ) {
            // Values saved before 1.1.42: "1" and "0" were stored as booleans.
            $value = $value ? 1 : 0;
        }
        if ( is_string( $value ) ) {
            $value = trim( $value );
        }
        if ( ! is_numeric( $value ) ) {
            return $default;
        }
        return (int) max( $min, min( $max, (int) $value ) );
    }

    /** The setting's stored value, limited to its range. */
    public static function int( string $key ): int {
        $range = self::range( $key );
        if ( null === $range ) {
            return (int) get_option( $key, 0 );
        }
        return self::clamp( $key, get_option( $key, $range[2] ) );
    }

    /**
     * Clean a trap address typed into a settings field: lower-case letters,
     * digits, "-", "_" and "." only (the dot so a stored "wp-login-old.php"
     * keeps meaning what it meant). Returns '' when nothing usable is left,
     * which callers must treat as "not set" - an empty trap address matches
     * the home page. Compare request paths with it in lower case.
     *
     * @param mixed $value
     */
    public static function slug( $value ): string {
        $value = is_scalar( $value ) ? strtolower( trim( (string) $value ) ) : '';
        $value = trim( $value, " \t\n\r\0\x0B/" );
        $value = (string) preg_replace( '/[^a-z0-9_.\-]/', '', $value );
        return trim( $value, '.' );
    }
}

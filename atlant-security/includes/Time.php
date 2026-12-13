<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Timezone-correct time helpers.
 *
 * THE PROBLEM THIS SOLVES
 * -----------------------
 * Every timestamp the plugin stores is written with `current_time('mysql')`,
 * which returns the WordPress *site-local* wall-clock time (NOT UTC). See the
 * project timezone rule in CLAUDE.md.
 *
 * WordPress sets PHP's default timezone to UTC very early in bootstrap
 * (`date_default_timezone_set('UTC')`). That means:
 *
 *   - `strtotime('2026-05-22 09:00:00')` interprets the string as UTC and
 *     returns the Unix timestamp for 09:00 *UTC*.
 *   - `wp_date($format, $ts)` formats a real Unix timestamp in the *site*
 *     timezone.
 *
 * So the very common pattern `wp_date($fmt, strtotime($stored))` is WRONG
 * for our stored values: it takes a site-local wall-clock string, reads it
 * as UTC, then shifts it into the site timezone a SECOND time. On a site in
 * America/New_York the displayed time ends up 4-5 hours off. On a UTC site
 * the bug is invisible (offset 0) - which is why it went unnoticed.
 *
 * Likewise `strtotime($stored) > time()` and `human_time_diff(time(),
 * strtotime($stored))` mix two different time frames (a site-local string
 * read as UTC, vs. a real UTC epoch) and are off by the site's GMT offset.
 *
 * THE FIX
 * -------
 * Convert a stored site-local string to a *real* Unix timestamp by parsing
 * it explicitly in the site timezone (`wp_timezone()`), then either compare
 * it against `time()` or format it with `wp_date()`. Both then agree.
 */
final class Time {

	/**
	 * Convert a site-local 'Y-m-d H:i:s' string (as produced by
	 * `current_time('mysql')`) into a real Unix (UTC) timestamp.
	 *
	 * Use this anywhere a stored timestamp must be compared against
	 * `time()`, fed to `human_time_diff()`, or handed to `wp_date()`.
	 *
	 * Returns 0 for empty / zero / unparseable input so callers can do a
	 * simple truthiness check.
	 */
	public static function to_ts( ?string $mysql_local ): int {
		$mysql_local = trim( (string) $mysql_local );
		if ( '' === $mysql_local || str_starts_with( $mysql_local, '0000-00-00' ) ) {
			return 0;
		}

		// Parse the string explicitly as site-local time. DateTimeImmutable
		// with an explicit timezone interprets the wall-clock in that zone
		// and is DST-aware, so getTimestamp() yields the correct UTC epoch.
		try {
			$dt = new \DateTimeImmutable( $mysql_local, wp_timezone() );
			return $dt->getTimestamp();
		} catch ( \Exception $e ) {
			// Fallback: strtotime() reads the string as UTC (WP's default
			// PHP timezone), so subtract the site offset to land on real UTC.
			$epoch = strtotime( $mysql_local );
			return $epoch ? $epoch - self::offset() : 0;
		}
	}

	/**
	 * Format a stored site-local 'Y-m-d H:i:s' string for display, in the
	 * site timezone. This is the correct replacement for the buggy
	 * `wp_date($format, strtotime($stored))` pattern.
	 *
	 * Returns an empty string for empty / unparseable input.
	 */
	public static function display( ?string $mysql_local, string $format = 'M j, Y H:i' ): string {
		$ts = self::to_ts( $mysql_local );
		return $ts ? (string) wp_date( $format, $ts ) : '';
	}

	/**
	 * Human-readable "x ago" for a stored site-local timestamp, e.g.
	 * "5 minutes ago". Correct replacement for
	 * `human_time_diff(strtotime($stored)) . ' ago'`.
	 *
	 * Returns an empty string for empty / unparseable input.
	 */
	public static function ago( ?string $mysql_local ): string {
		$ts = self::to_ts( $mysql_local );
		if ( ! $ts ) {
			return '';
		}
		/* translators: %s: human-readable time difference, e.g. "5 minutes". */
		return sprintf( __( '%s ago', 'atlant-security' ), human_time_diff( $ts, time() ) );
	}

	/**
	 * The site's GMT offset, in seconds, for the current moment.
	 *
	 * DST-aware: computed from `wp_timezone()` against "now", so it is
	 * correct on both sides of a daylight-saving transition. Used both
	 * server-side and handed to the admin JavaScript via wp_localize_script
	 * so the browser can render stored timestamps in the SITE timezone
	 * instead of the visitor's own.
	 */
	public static function offset(): int {
		try {
			return (int) wp_timezone()->getOffset( new \DateTimeImmutable( 'now', new \DateTimeZone( 'UTC' ) ) );
		} catch ( \Exception $e ) {
			// get_option('gmt_offset') is a float number of hours.
			return (int) round( (float) get_option( 'gmt_offset', 0 ) * HOUR_IN_SECONDS );
		}
	}
}

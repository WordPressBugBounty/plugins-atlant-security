<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

class LoginProtection {

    /**
     * The "Too many failed attempts" message when this request was refused
     * because the address is locked out, '' otherwise (see generic_error()).
     */
    private static string $lock_message = '';

    /** True on wp-login.php's registration and "set a new password" screens (see generic_error()). */
    private static bool $readable_errors = false;

    public static function init(): void {
        // Brute force tracking
        add_action( 'wp_login_failed', [ __CLASS__, 'on_login_failed' ] );
        add_filter( 'authenticate',    [ __CLASS__, 'check_lockout' ], 30, 3 );

        // Ending a lockout by hand. Until 1.1.36 the only way out of a 24-hour
        // lockout was to whitelist the IP, which also exempts it from the WAF,
        // the rate limiter and the block list for good.
        add_action( 'wp_ajax_aswp_unlock_ip',       [ __CLASS__, 'ajax_unlock_ip' ] );
        add_action( 'wp_ajax_aswp_clear_lockouts',  [ __CLASS__, 'ajax_clear_lockouts' ] );
        // Reset the per-IP failed-attempt counter on a successful login.
        // Without this the counter only ever grows: it is never decremented,
        // and cleanup_logs never touched the table - so an IP that accumulated
        // enough lifetime failures (trivial on shared NAT / offices) was pinned
        // in the 24h lockout tier forever, locked out by a single future typo.
        add_action( 'wp_login', [ __CLASS__, 'on_login_success' ], 5, 2 );

        // Generic error messages (prevent username enumeration)
        add_filter( 'login_errors',    [ __CLASS__, 'generic_error' ] );
        // Until 1.1.43 generic_error() was also registered on
        // 'lost_password_errors', which is not a WordPress hook, so it never
        // ran. Core's hook is 'lostpassword_errors', and it must be given
        // back a WP_Error: this callback returns text, so registering it
        // there would stop every password-reset request with a fatal error.
        // The lost-password form on wp-login.php already gets the generic
        // message through 'login_errors' above.

        // wp-login.php fires these only on its registration and "set a new
        // password" screens. No login is attempted on them, so their errors
        // are shown as written (see generic_error()).
        add_action( 'login_form_register',  [ __CLASS__, 'keep_form_errors' ] );
        add_action( 'login_form_rp',        [ __CLASS__, 'keep_form_errors' ] );
        add_action( 'login_form_resetpass', [ __CLASS__, 'keep_form_errors' ] );

        // Author enumeration block.
        //
        // Priority 0 is load-bearing. WordPress core registers
        // redirect_canonical() on template_redirect at priority 10 from
        // default-filters.php, which loads before any plugin - so at equal
        // priority core always ran FIRST and 301'd /?author=1 straight to
        // /author/<username>/ before this callback existed. The block was
        // dead code on every site with pretty permalinks; it only ever fired
        // for authors with no published posts, because core's canonical
        // branch requires one. Running at 0 puts us in front of it.
        if ( get_option( 'aswp_block_author_enum', true ) ) {
            add_action( 'template_redirect', [ __CLASS__, 'block_author_enum' ], 0 );
        }

        // Hide WP version.
        // The generator meta tag is the primary disclosure vector - removing
        // it below is what actually hides the version. For enqueued assets we
        // MASK the version in the `ver` query string rather than stripping it,
        // and only on the front end - see mask_version_query() for why
        // stripping it broke React admin screens (My Jetpack et al.).
        if ( get_option( 'aswp_hide_wp_version', true ) ) {
            remove_action( 'wp_head', 'wp_generator' );
            add_filter( 'the_generator', '__return_empty_string' );
            add_filter( 'script_loader_src', [ __CLASS__, 'mask_version_query' ], 15, 1 );
            add_filter( 'style_loader_src',  [ __CLASS__, 'mask_version_query' ], 15, 1 );
        }
    }

    public static function on_login_failed( $username = '' ): void {
        global $wpdb;
        $username = is_scalar( $username ) ? (string) $username : '';
        $ip       = \FortressWP\RequestLogger::get_real_ip();
        // Failures are counted per address, or per /64 network for IPv6
        // (see lockout_key()). Events and alerts keep the real address.
        $key      = self::lockout_key( $ip );

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache

        // A login refused during a lockout is not counted. Until 1.1.43 it
        // was: every retry pushed the lockout further out and up the ladder,
        // so someone who kept trying (the form never said they were locked
        // out) reached the 24-hour tier without one more real password guess.
        //
        // "Refused" means check_lockout() refused THIS request, which it
        // records in $lock_message. Asking the table whether a lock exists
        // now is not the same thing: of forty guesses sent at once, all
        // checked before the first failure was written, thirty-nine found
        // the lock their sibling had just set and were not counted, so the
        // ladder climbed one step per burst instead of one per guess. (In
        // Safe Mode and for a whitelisted address nothing is refused, and
        // failures go on being counted.)
        if ( '' !== self::$lock_message ) {
            $wpdb->insert(
                $wpdb->prefix . 'aswp_events',
                [
                    'event_type'  => 'login_failed',
                    'severity'    => 'high',
                    'ip'          => $ip,
                    'url'         => wp_login_url(),
                    'method'      => 'POST',
                    'description' => sprintf( 'Login attempt during a lockout, not counted (user: %s)', esc_html( $username ) ),
                    'created_at'  => current_time( 'mysql' ),
                ],
                [ '%s','%s','%s','%s','%s','%s','%s' ]
            );
            return;
        }

        // A tally per account the failures from this address were guesses
        // AT, beside the count for the address. See on_login_success() for
        // why: the address count is cleared by any login, the tally only by
        // a login to that account (or a day without another failure).
        //
        // Every account has a tally of its own (see tally_get()). Until
        // 1.1.51 they were one list per address, which took no new account
        // once it held 200: someone with an account of their own put 200
        // others on it, and from then on guessed at every further account
        // for ever, as if there were no tally.
        $owner = self::failure_owner( $username );
        $tally = 0;
        $entry = [ 0, 0, 0 ];
        if ( 'x' !== $owner ) {
            $entry = self::tally_get( $key, $owner );
            $tally = $entry[0] + 1;
            $entry = [ $tally, time(), $entry[2] ];
            self::tally_set( $key, $owner, $entry );
        }

        // Attempt atomic increment first to avoid TOCTOU race conditions
        $updated = $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}aswp_login_attempts
                SET attempt_count = attempt_count + 1, last_attempt = %s
              WHERE ip = %s",
            current_time( 'mysql' ),
            $key
        ) );

        if ( $updated === false ) {
            // DB error - default to 1 to be safe
            $count = 1;
        } elseif ( $updated > 0 ) {
            $count = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT attempt_count FROM {$wpdb->prefix}aswp_login_attempts WHERE ip = %s LIMIT 1", $key
            ) );
        } else {
            $wpdb->insert(
                $wpdb->prefix . 'aswp_login_attempts',
                [ 'ip' => $key, 'attempt_count' => 1, 'last_attempt' => current_time( 'mysql' ) ],
                [ '%s','%d','%s' ]
            );
            $count = 1;
        }

        // The lockout is decided on the larger of the two: failures from the
        // address since anyone last logged in from it, and failures at this
        // one account from the address.
        $address_count = $count;
        $count         = max( $count, $tally );

        // Calculate lockout
        // Read through SettingsSpec so a stored 0 or blank (possible before 1.1.42)
        // cannot turn the first wrong password into a 24-hour lockout, or a
        // lockout into one that lasts no time.
        $max = \FortressWP\SettingsSpec::int( 'aswp_login_max_attempts' );
        if ( $count >= $max ) {
            $durations = [
                $max           => \FortressWP\SettingsSpec::int( 'aswp_login_lockout_1' ),
                $max * 2       => \FortressWP\SettingsSpec::int( 'aswp_login_lockout_2' ),
                $max * 4       => \FortressWP\SettingsSpec::int( 'aswp_login_lockout_3' ),
            ];
            $lock = 300;
            foreach ( $durations as $threshold => $dur ) {
                if ( $count >= $threshold ) $lock = $dur;
            }
            if ( $address_count >= $max ) {
                $until = wp_date( 'Y-m-d H:i:s', time() + $lock );
                $wpdb->update(
                    $wpdb->prefix . 'aswp_login_attempts',
                    [ 'locked_until' => $until ],
                    [ 'ip' => $key ],
                    [ '%s' ], [ '%s' ]
                );
            } else {
                // Only the tally reached the limit: others have logged in
                // from this address in between. Refused from now on are
                // logins to THIS account from this address (see
                // check_lockout()), not everyone at the address: locking a
                // school because one pupil forgot a password, which 1.1.42
                // never did, is not what the tally is for.
                $entry[2] = time() + $lock;
                self::tally_set( $key, $owner, $entry );
            }

            // Alert once per tier per IP (a failure after a lockout has run
            // out locks it again). The tier is compared with the last one alerted rather
            // than matched on an exact count, which parallel failures could
            // step over. Ordinary brute-force noise is low; reaching the
            // longest tier means a persistent attacker.
            $tier = $count >= $max * 4 ? 3 : ( $count >= $max * 2 ? 2 : 1 );
            $mark = 'aswp_lockout_alerted_' . md5( $key );
            if ( (int) get_transient( $mark ) < $tier ) {
                set_transient( $mark, $tier, DAY_IN_SECONDS );
                do_action( 'aswp_security_event', 'login_lockout', sprintf(
                    'IP %s is locked out of the login page for %s after %d failed attempts on %s.',
                    $key === $ip ? $ip : $ip . ' (with the rest of its network, ' . $key . ')',
                    human_time_diff( 0, $lock ),
                    $count,
                    self::describe_target( $username )
                ), 3 === $tier ? 'medium' : 'low' );
            }
        }

        // Log security event
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'login_failed',
                'severity'    => $count >= $max ? 'high' : 'medium',
                'ip'          => $ip,
                'url'         => wp_login_url(),
                'method'      => 'POST',
                'description' => sprintf( 'Failed login attempt #%d (user: %s)', $count, esc_html( $username ) ),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%s','%s','%s','%s' ]
        );

        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
    }

    /**
     * Clear the per-IP failed-attempt counter after a successful login.
     *
     * Brute-force protection is about password GUESSING; once the correct
     * password is supplied the recent-failure history for that IP is no longer
     * relevant, so we wipe the row (count + any expired lockout state). This is
     * what stops the lockout tier from escalating on a lifetime basis. A
     * 2FA-required login fires wp_login on password success too; clearing here
     * is still correct (the password was right; 2FA attempts are tracked
     * separately by the TwoFA module).
     */
    public static function on_login_success( $user_login = '', $user = null ): void {
        global $wpdb;
        // When the account last signed in. The Vulnerability Audit's "dormant
        // administrators" check and the Post-Breach user review read this;
        // until 1.1.42 nothing wrote it, so every administrator was reported
        // as never having logged in.
        if ( $user instanceof \WP_User && $user->ID > 0 ) {
            update_user_meta( $user->ID, 'aswp_last_login', current_time( 'mysql' ) );
            if ( ! get_option( 'aswp_last_login_since' ) ) {
                update_option( 'aswp_last_login_since', current_time( 'mysql' ), false );
            }
        }
        $ip = \FortressWP\RequestLogger::get_real_ip();
        if ( '' === $ip ) return;

        // A login clears the count of failures from the address, as it
        // always has: at an address many people share (an office, a school)
        // people mistype all day, and the count must not pile up on them.
        //
        // That alone let anyone with an account of their own guess at
        // another for ever: four guesses at "alice", one login to one's own
        // account, and again. So failures are also tallied by the account
        // they were a guess AT (see failure_owner()), and that tally is
        // cleared only by a login to that account. Five failures at one
        // account from one address lock the address whoever else logged in
        // from it meanwhile.
        $own = [ 'n' . md5( strtolower( trim( (string) $user_login ) ) ) => 1 ];
        if ( $user instanceof \WP_User ) {
            $own[ 'u' . (int) $user->ID ] = 1;
            $own[ 'n' . md5( strtolower( trim( (string) $user->user_login ) ) ) ] = 1;
            $own[ 'n' . md5( strtolower( trim( (string) ( $user->user_email ?? '' ) ) ) ) ] = 1;
        }

        // The row for the address and, for IPv6, the row for its /64 network
        // (a row written before 1.1.43 is under the full address).
        foreach ( array_unique( [ $ip, self::lockout_key( $ip ) ] ) as $row ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- per-IP counter reset on successful auth
            $wpdb->delete( $wpdb->prefix . 'aswp_login_attempts', [ 'ip' => $row ], [ '%s' ] );
            delete_transient( 'aswp_lockout_alerted_' . md5( $row ) );

            foreach ( array_keys( $own ) as $owner ) {
                delete_transient( self::tally_name( $row, $owner ) );
            }

            // A list written by 1.1.51 or earlier (see failure_list()).
            $names = self::failure_list( $row );
            $left  = array_diff_key( $names, $own );
            if ( count( $left ) !== count( $names ) || ! $left ) {
                if ( $left ) {
                    set_transient( 'aswp_failed_names_' . md5( $row ), $left, DAY_IN_SECONDS );
                } else {
                    delete_transient( 'aswp_failed_names_' . md5( $row ) );
                }
            }
        }
    }

    /**
     * The tally for one account at one address: [ failures, time of the last,
     * locked until (0: not) ], or [ 0, 0, 0 ] when there is none.
     *
     * Each is a transient of its own, so there is no list that can fill up.
     * A tally whose last failure is more than a day old, or from before
     * "Clear all lockouts" or an "Unlock" of the address (nor from the very
     * second either was pressed), does not count. Until it has been written
     * again, a tally on a list written by 1.1.51 or earlier still counts, so
     * the update lifts no lockout and resets no count.
     *
     * @return array{0:int,1:int,2:int}
     */
    private static function tally_get( string $key, string $owner ): array {
        $entry = get_transient( self::tally_name( $key, $owner ) );
        if ( ! self::tally_is_current( $entry, $key ) ) {
            $entry = self::failure_list( $key )[ $owner ] ?? null;
        }
        if ( ! self::tally_is_current( $entry, $key ) ) {
            return [ 0, 0, 0 ];
        }
        return [ (int) $entry[0], (int) $entry[1], (int) ( $entry[2] ?? 0 ) ];
    }

    /** @param array{0:int,1:int,2:int} $entry */
    private static function tally_set( string $key, string $owner, array $entry ): void {
        set_transient( self::tally_name( $key, $owner ), $entry, DAY_IN_SECONDS );
    }

    /** The transient that holds one account's tally at one address (or /64 network). */
    private static function tally_name( string $key, string $owner ): string {
        return 'aswp_failed_at_' . md5( $key . '|' . $owner );
    }

    /** A stored tally that is well formed and still counts (see tally_get()). */
    private static function tally_is_current( $entry, string $key ): bool {
        if ( ! is_array( $entry ) || (int) ( $entry[0] ?? 0 ) < 1 ) {
            return false;
        }
        $last = (int) ( $entry[1] ?? 0 );
        return $last >= time() - DAY_IN_SECONDS
            && $last > (int) get_option( 'aswp_lockouts_cleared_at', 0 )
            && $last > self::unlocked_at( $key );
    }

    /**
     * When the administrator last unlocked this address or network (0:
     * never, or more than a day ago). The tallies cannot be listed and
     * deleted where an object cache holds them, so an unlock is a time
     * before which they are ignored, as "Clear all lockouts" is.
     */
    private static function unlocked_at( string $key ): int {
        $marks = get_option( 'aswp_lockouts_unlocked_at', [] );
        return is_array( $marks ) ? (int) ( $marks[ md5( $key ) ] ?? 0 ) : 0;
    }

    /**
     * The list of tallies 1.1.51 and earlier kept for an address, one per
     * account the failures were a guess at, without those whose last failure
     * is more than a day old. Read only, for tally_get(); a login still takes
     * the account off it (on_login_success()), and it expires a day after it
     * was last written.
     *
     * @return array<string,array{0:int,1:int,2:int}> [ owner => [ count, time of the last, locked until (0: not) ], ... ]
     */
    private static function failure_list( string $key ): array {
        $stored = get_transient( 'aswp_failed_names_' . md5( $key ) );
        $names  = [];
        // Not older than a day, and not from before "Clear all lockouts"
        // (nor from the very second it was pressed).
        $day_ago = time() - DAY_IN_SECONDS;
        $cleared = (int) get_option( 'aswp_lockouts_cleared_at', 0 );
        foreach ( is_array( $stored ) ? $stored : [] as $owner => $entry ) {
            $last = is_array( $entry ) ? (int) ( $entry[1] ?? 0 ) : 0;
            if ( ! is_array( $entry ) || (int) ( $entry[0] ?? 0 ) < 1 || $last < $day_ago || $last <= $cleared ) {
                continue;
            }
            $names[ (string) $owner ] = [ (int) $entry[0], (int) $entry[1], (int) ( $entry[2] ?? 0 ) ];
        }
        return $names;
    }

    /**
     * Whose password a failed login was a guess at: "u12" (account 12),
     * "u12,15" (the name is account 12's user name and account 15's e-mail
     * address: WordPress tries both), or "x" (no such account: not tallied,
     * the count for the address covers it).
     */
    private static function failure_owner( string $typed ): string {
        $typed = trim( $typed );
        if ( ! function_exists( 'get_user_by' ) ) {
            return 'n' . md5( strtolower( $typed ) );
        }
        $ids      = [];
        $by_login = '' === $typed ? false : get_user_by( 'login', $typed );
        if ( $by_login instanceof \WP_User ) {
            $ids[] = (int) $by_login->ID;
        }
        if ( function_exists( 'is_email' ) && is_email( $typed ) ) {
            $by_email = get_user_by( 'email', $typed );
            if ( $by_email instanceof \WP_User ) {
                $ids[] = (int) $by_email->ID;
            }
        }
        $ids = array_values( array_unique( $ids ) );
        sort( $ids );
        return $ids ? 'u' . implode( ',', $ids ) : 'x';
    }

    /**
     * What failed logins are counted under: the address itself for IPv4, the
     * /64 network for IPv6, written as "2001:db8:1:2::/64".
     *
     * Until 1.1.43 an IPv6 address was counted on its own. One home or server
     * connection is given a whole /64 (18 billion billion addresses), so a
     * bot that used a new address for each guess never reached the limit.
     * Addresses whose first 64 bits do not identify one connection are still
     * counted singly: loopback and IPv4-mapped (first half all zero), NAT64
     * (64:ff9b::/96 and 64:ff9b:1::/48) and Teredo (2001::/32). There the
     * client's IPv4 address sits in the second half, and counting by /64
     * would lock all of those visitors out together.
     */
    public static function lockout_key( string $ip ): string {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
            return $ip;
        }
        $packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above, false is handled
        if ( ! is_string( $packed ) || 16 !== strlen( $packed ) ) {
            return $ip;
        }
        $head = substr( $packed, 0, 8 );
        if ( str_repeat( "\0", 8 ) === $head
            || "\x00\x64\xff\x9b" === substr( $packed, 0, 4 )
            || "\x20\x01\x00\x00" === substr( $packed, 0, 4 ) ) {
            return $ip;
        }
        $network = @inet_ntop( $head . str_repeat( "\0", 8 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- false is handled
        return is_string( $network ) && '' !== $network ? $network . '/64' : $ip;
    }

    /**
     * The rows to delete for what the Login Security page (or another
     * module) asks to unlock: an IP address, or a /64 network exactly as
     * lockout_key() writes it. [] when it is neither.
     *
     * @return string[]
     */
    private static function lockout_rows( string $target ): array {
        $target = trim( $target );
        if ( filter_var( $target, FILTER_VALIDATE_IP ) ) {
            return array_values( array_unique( [ $target, self::lockout_key( $target ) ] ) );
        }
        if ( str_ends_with( $target, '/64' ) ) {
            $network = substr( $target, 0, -3 );
            if ( filter_var( $network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
                return array_values( array_unique( [ $target, self::lockout_key( $network ) ] ) );
            }
        }
        return [];
    }

    /**
     * When the lockout for this key ends ('' when it is not locked). The full
     * address is looked up as well, so a lockout stored under an IPv6 address
     * before 1.1.43 still holds until it runs out.
     */
    private static function locked_until( string $key, string $ip ): string {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $until = $wpdb->get_var( $wpdb->prepare(
            "SELECT locked_until FROM {$wpdb->prefix}aswp_login_attempts
              WHERE ip IN ( %s, %s ) AND locked_until IS NOT NULL AND locked_until > %s
              ORDER BY locked_until DESC LIMIT 1",
            $key,
            $ip,
            current_time( 'mysql' )
        ) );
        return is_string( $until ) ? $until : '';
    }

    /**
     * Who was being guessed, for an alert. What people type into the username
     * field is often a password typed in the wrong box, so free text never
     * leaves the site: only a real account name is named.
     */
    private static function describe_target( string $typed ): string {
        $typed = trim( $typed );
        if ( '' !== $typed && username_exists( $typed ) ) {
            return sprintf( 'the existing account "%s"', mb_substr( $typed, 0, 60 ) );
        }
        if ( '' !== $typed && is_email( $typed ) && email_exists( $typed ) ) {
            return "an existing account's email address";
        }
        return 'a username that does not exist on this site';
    }

    /**
     * End the lockout for one IP and reset its failure count, so the next
     * mistake starts the ladder from the first tier again.
     */
    public static function unlock_ip( string $ip ): bool {
        global $wpdb;
        // An address, or a /64 network as the Login Security page lists it.
        // An IPv6 lockout is stored under its network, so for an IPv6
        // address both rows go (IPManager's unblock passes the address).
        $rows = self::lockout_rows( $ip );
        if ( ! $rows ) {
            return false;
        }
        $ok = true;
        // The per-account tallies of these rows are ignored from now on (see
        // unlocked_at()). Marks older than a day go: so do the tallies.
        $marks = get_option( 'aswp_lockouts_unlocked_at', [] );
        $marks = array_filter(
            is_array( $marks ) ? $marks : [],
            static fn( $at ) => (int) $at >= time() - DAY_IN_SECONDS
        );
        foreach ( $rows as $row ) {
            delete_transient( 'aswp_lockout_alerted_' . md5( $row ) );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- lockout state
            $ok = ( false !== $wpdb->delete( $wpdb->prefix . 'aswp_login_attempts', [ 'ip' => $row ], [ '%s' ] ) ) && $ok;
            delete_transient( 'aswp_failed_names_' . md5( $row ) );
            $marks[ md5( $row ) ] = time();
        }
        update_option( 'aswp_lockouts_unlocked_at', $marks, false );
        return $ok;
    }

    /**
     * Clear every lockout and failure count. Returns how many IPs were affected.
     * Rows are deleted rather than zeroed so the page's "IPs tracked" count
     * and the lockout ladder both start over.
     */
    public static function clear_all_lockouts(): int {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- lockout state
        $n = $wpdb->query( "DELETE FROM {$wpdb->prefix}aswp_login_attempts" );
        // The per-account tallies (see tally_get()) are transients, one
        // per account and address, which cannot be listed and deleted where an object
        // cache holds them. Every tally older than this moment is ignored
        // instead. Without it the lockout was lifted and came straight back
        // at the next wrong password.
        update_option( 'aswp_lockouts_cleared_at', time(), false );
        return false === $n ? 0 : (int) $n;
    }

    public static function ajax_unlock_ip(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
        // An IPv6 lockout is listed, and posted here, as its /64 network.
        if ( ! self::lockout_rows( $ip ) ) {
            wp_send_json_error( [ 'message' => 'Invalid IP address.' ] );
        }
        self::unlock_ip( $ip );
        self::audit( 'unlock_ip', $ip, "Login lockout lifted and failure count reset for $ip." );
        wp_send_json_success( [ 'message' => "$ip can log in again; its failed-attempt count is back to zero." ] );
    }

    public static function ajax_clear_lockouts(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
        }
        $n = self::clear_all_lockouts();
        self::audit( 'clear_lockouts', (string) $n, "Cleared all login lockouts and failure counts ($n IPs)." );
        wp_send_json_success( [ 'message' => sprintf( 'Cleared %d tracked IP(s). Every lockout is lifted.', $n ), 'count' => $n ] );
    }

    private static function audit( string $action, string $object_id, string $description ): void {
        global $wpdb;
        $user = wp_get_current_user();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
        $wpdb->insert(
            $wpdb->prefix . 'aswp_audit_log',
            [
                'user_id'     => (int) $user->ID,
                'username'    => (string) $user->user_login,
                'action'      => $action,
                'object_type' => 'login_lockout',
                'object_id'   => $object_id,
                'description' => $description,
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    public static function check_lockout( $user, $username, $password ) {
        if ( empty( $username ) ) return $user;

        // Safe Mode: keep counting failures, but never refuse a login.
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return $user;

        $ip = \FortressWP\RequestLogger::get_real_ip();

        // Whitelisted IPs bypass lockout entirely
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) return $user;

        $locked_until = self::locked_until( self::lockout_key( $ip ), $ip );
        if ( '' !== $locked_until ) {
            // locked_until is stored WP-local; convert to a real UTC epoch
            // before diffing against time() (also real UTC).
            $remaining = human_time_diff( time(), \FortressWP\Time::to_ts( $locked_until ) );
            // Kept for generic_error(), which would otherwise replace it.
            self::$lock_message = sprintf(
                /* translators: %s: human-readable time remaining (e.g. "5 minutes") */
                __( 'Too many failed attempts. Try again in %s.', 'atlant-security' ),
                $remaining
            );
            return new \WP_Error( 'aswp_locked', self::$lock_message );
        }

        // A lockout for this one account from this address (see the tally
        // in on_login_failed()).
        $owner = self::failure_owner( (string) $username );
        if ( 'x' !== $owner ) {
            $until = self::tally_get( self::lockout_key( $ip ), $owner )[2];
            if ( $until > time() ) {
                self::$lock_message = sprintf(
                    /* translators: %s: human-readable time remaining (e.g. "5 minutes") */
                    __( 'Too many failed attempts. Try again in %s.', 'atlant-security' ),
                    human_time_diff( time(), $until )
                );
                return new \WP_Error( 'aswp_locked', self::$lock_message );
            }
        }
        return $user;
    }

    /** wp-login.php is showing its registration or "set a new password" screen. */
    public static function keep_form_errors(): void {
        self::$readable_errors = true;
    }

    public static function generic_error( $error = '' ): string {
        // A locked-out visitor is told so, with the time left. Until 1.1.43
        // this message was replaced by the generic one below like every
        // other, so people kept retrying a correct password. The lockout is
        // per address and applies whatever was typed, so the message says
        // nothing about the username or the password. WooCommerce's login
        // form shows its errors through this filter too.
        if ( '' !== self::$lock_message ) {
            return self::$lock_message;
        }
        // A failed CAPTCHA says so. It is decided before (or regardless of)
        // the password, so right and wrong passwords get the same message and
        // it tells nothing about the account, while a person told "check your
        // credentials" would never know to complete the challenge.
        // WooCommerce shows its login errors through this filter too.
        if ( class_exists( Captcha::class ) ) {
            $captcha = Captcha::failure_message();
            if ( '' !== $captcha ) {
                return $captcha;
            }
        }
        // Registration and "set a new password" on wp-login.php: no login is
        // attempted there, and the errors are what the person has to fix
        // ("the passwords do not match", a password-policy rule, "that email
        // is already registered"). Until 1.1.43 they all read "Login failed".
        // Everything else, the login and lost-password forms included, keeps
        // the generic text, so a wrong username and a wrong password still
        // read the same.
        if ( self::$readable_errors && is_string( $error ) && '' !== $error ) {
            return $error;
        }
        return __( 'Login failed. Please check your credentials and try again.', 'atlant-security' );
    }

    public static function block_author_enum(): void {
        if ( is_admin() ) {
            return;
        }

        // On plain permalinks the author archive IS ?author=N, so blocking it
        // would delete author archives outright rather than hide a username.
        // This setting exists to kill the ID probe, not the archive.
        if ( '' === (string) get_option( 'permalink_structure', '' ) ) {
            return;
        }

        // Only redirect GETs: a redirect on a POST that merely carries
        // ?author= in its query string would convert it to a GET and drop the
        // request body.
        $method = strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- simple comparison
        if ( 'GET' === $method && isset( $_GET['author'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- frontend enumeration block, no form context
            // 302, not 301: a permanent redirect is cached by browsers and
            // CDNs, so toggling this setting off later would leave visitors
            // stuck on a cached bounce to the home page.
            wp_safe_redirect( home_url( '/' ), 302 );
            exit;
        }
    }

    /**
     * Mask the WordPress version in an enqueued asset URL WITHOUT breaking
     * browser cache-busting.
     *
     * Bug history (reported on 1.1.17): this used to strip the `ver` query arg
     * entirely, from every script and style, on the front end AND in wp-admin.
     * That destroys cache invalidation - a browser caches
     * wp-includes/js/dist/*.min.js under its bare (query-less) URL and then
     * serves that stale copy indefinitely, even across WordPress updates that
     * change the file's contents. On admin screens built with @wordpress/data
     * (e.g. My Jetpack) that yields a version-incompatible mix of the
     * @wordpress/* package family and the screen renders blank
     * ("isShallowEqual is not a function", private-apis opt-in errors).
     *
     * The fix:
     *   - Never touch wp-admin assets (return unchanged under is_admin()), so
     *     admin React apps always get their exact, matching ver strings.
     *   - On the front end, only rewrite the `ver` that actually leaks the WP
     *     version - i.e. equals $wp_version (core assets). Replace it with a
     *     short, stable token derived from the version. The token still CHANGES
     *     on every WordPress update, so cache-busting keeps working, but the
     *     literal version is no longer exposed. Plugin/theme assets carrying
     *     their own ver are left completely untouched.
     */
    public static function mask_version_query( $src ) {
        if ( ! is_string( $src ) || '' === $src || is_admin() ) {
            return $src;
        }

        $query = (string) wp_parse_url( $src, PHP_URL_QUERY );
        if ( '' === $query ) {
            return $src;
        }

        parse_str( $query, $args );
        if ( ! isset( $args['ver'] ) || ! is_scalar( $args['ver'] ) ) {
            return $src;
        }

        global $wp_version;
        if ( (string) $args['ver'] !== (string) $wp_version ) {
            // A plugin/theme version, or already masked - leave it alone.
            return $src;
        }

        // Stable per-version token: changes when WordPress is updated (so the
        // browser correctly refetches), but does not reveal the version number.
        $token = substr( md5( 'aswp-ver|' . (string) $wp_version ), 0, 10 );
        return add_query_arg( 'ver', $token, $src );
    }
}

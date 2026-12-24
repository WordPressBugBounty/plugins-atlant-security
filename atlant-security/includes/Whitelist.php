<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * Central whitelist checker.
 * Cached per-request in a static array so we only hit the DB once per IP.
 * Called at the TOP of every security module before any blocking logic.
 */
class Whitelist {

    /** Per-request in-memory cache: ip => bool */
    private static array $cache = [];

    /** Grace period: always allow the currently logged-in admin's IP */
    private static ?bool $admin_grace = null;

    // ── Primary check ──────────────────────────────────────────────────────────
    /**
     * Returns true if this IP should bypass ALL security checks.
     */
    public static function is_allowed( string $ip ): bool {
        if ( isset( self::$cache[ $ip ] ) ) {
            return self::$cache[ $ip ];
        }

        // 1. Explicit whitelist table
        if ( self::in_whitelist_table( $ip ) ) {
            return self::$cache[ $ip ] = true;
        }

        // 2. Localhost / loopback - only auto-whitelisted when the site is
        //    actually running behind no proxy. On hosts where REMOTE_ADDR is
        //    always 127.0.0.1 because nginx/Apache/Cloudflare sits in front,
        //    auto-whitelisting loopback is a lockpick: every visitor looks
        //    like the server. Skip the auto-allow when ANY proxy config is
        //    configured (Cloudflare integration on, or trusted proxies set).
        if ( in_array( $ip, [ '127.0.0.1', '::1', 'localhost' ], true )
             && ! self::has_proxy_configured() ) {
            return self::$cache[ $ip ] = true;
        }

        // 3. Admin grace: if LOGGED-IN user is administrator, bypass IP blocks (not WAF)
        //    Configurable - can be disabled via aswp_whitelist_admin_grace option
        if ( get_option( 'aswp_whitelist_admin_grace', true ) && self::is_admin_ip() ) {
            return self::$cache[ $ip ] = true;
        }

        // ── NOTE on Cloudflare: we deliberately do NOT auto-allow ANY Cloudflare
        //    edge IP here. The Cloudflare integration is used by `RequestLogger::get_real_ip()`
        //    to extract the REAL client IP from `HTTP_CF_CONNECTING_IP` - that
        //    value is what flows into this function. Treating Cloudflare ranges
        //    as inherently safe would be a footgun: 104.16.0.0/13 is a huge
        //    public subnet that routine traffic can originate from, and a
        //    misconfigured site (proxy header off; Cloudflare integration on)
        //    would silently exempt all 1M+ IPs in those ranges.
        //
        //    The Google and Microsoft switches below are narrower: since 1.1.43
        //    is_google_ip() / is_microsoft_ip() match only the addresses the
        //    two companies publish for their own crawlers (before, they matched
        //    all of Google Cloud and most of Azure, where anyone can rent a
        //    server and send any User-Agent). The request must still also call
        //    itself one of those crawlers.

        // 4. Trust Google IPs ONLY when paired with a verifiable Google bot UA.
        //    (The User-Agent is tested first: it is one string compare, the
        //    address test walks the whole range list.)
        if ( get_option( 'aswp_google_integration', false )
             && self::request_ua_matches( [ 'googlebot', 'mediapartners-google', 'adsbot-google', 'apis-google', 'feedfetcher-google' ] )
             && self::is_google_ip( $ip ) ) {
            return self::$cache[ $ip ] = true;
        }

        // 5. Trust Microsoft IPs ONLY when paired with a verifiable Microsoft bot UA.
        if ( get_option( 'aswp_microsoft_integration', false )
             && self::request_ua_matches( [ 'bingbot', 'msnbot', 'bingpreview', 'adidxbot' ] )
             && self::is_microsoft_ip( $ip ) ) {
            return self::$cache[ $ip ] = true;
        }

        return self::$cache[ $ip ] = false;
    }

    /**
     * True when the current request's User-Agent matches any needle.
     * Used to make IP-based whitelisting safer - even if a request comes from
     * a Google/Microsoft IP range, it's only auto-allowed if the UA actually
     * claims to be one of their bots. This filters out legitimate Google
     * Cloud customers (huge public IP space) that happen to visit the site.
     */
    private static function request_ua_matches( array $needles ): bool {
        if ( empty( $_SERVER['HTTP_USER_AGENT'] ) ) {
            return false;
        }
        $ua = strtolower( (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- substring match below
        foreach ( $needles as $needle ) {
            if ( str_contains( $ua, strtolower( $needle ) ) ) {
                return true;
            }
        }
        return false;
    }

    // ── DB lookup ──────────────────────────────────────────────────────────────
    private static function in_whitelist_table( string $ip ): bool {
        global $wpdb;

        // Safety: table might not exist if activation hook failed.
        // Use information_schema with exact-match - `SHOW TABLES LIKE`
        // treats `_` in the prefix as a wildcard and false-matches similarly
        // named tables on shared databases. This is documented in CLAUDE.md
        // as a known gotcha.
        if ( ! self::table_exists() ) return false;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        if ( $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}aswp_whitelist
              WHERE type = 'ip'
                AND value = %s
              LIMIT 1",
            $ip
        ) ) ) {
            return true;
        }
        return self::in_whitelisted_range( $ip );
    }

    private static function table_exists(): bool {
        global $wpdb;
        static $table_exists = null;
        if ( $table_exists === null ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $table_exists = (bool) $wpdb->get_var( $wpdb->prepare(
                "SELECT TABLE_NAME FROM information_schema.TABLES
                  WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s LIMIT 1",
                $wpdb->prefix . 'aswp_whitelist'
            ) );
        }
        return $table_exists;
    }

    /** Range entries for this request (null: not read yet). */
    private static ?array $ranges = null;

    /**
     * True when a whitelisted range (1.1.51 on) holds the address. The
     * ranges are read only while `aswp_whitelist_has_ranges` says there are
     * some (add() and remove() keep it, the IP Whitelist page checks it), so
     * a site without ranges runs the one query it always ran.
     */
    private static function in_whitelisted_range( string $ip ): bool {
        if ( ! get_option( 'aswp_whitelist_has_ranges', false ) ) {
            return false;
        }
        if ( null === self::$ranges ) {
            self::$ranges = self::read_ranges();
        }
        return self::matches_any( $ip, self::$ranges );
    }

    /** @return string[] The range entries in the table. */
    private static function read_ranges(): array {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $values = $wpdb->get_col( $wpdb->prepare(
            "SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE type = 'ip' AND value LIKE %s",
            '%/%'
        ) );
        return array_values( array_filter( (array) $values, 'is_string' ) );
    }

    /**
     * Re-reads the ranges and records whether there are any, in an
     * autoloaded option: it must exist on every site (0 when there are no
     * ranges), or get_option() would ask the database for it on every
     * request. Run on update (main file), by the hourly log cleanup, and
     * whenever an entry is added or removed or the list is shown.
     */
    public static function refresh_ranges(): void {
        self::$cache  = [];
        self::$ranges = self::table_exists() ? self::read_ranges() : [];
        $has          = ! empty( self::$ranges );
        $stored       = get_option( 'aswp_whitelist_has_ranges', null );
        if ( null === $stored || false === $stored || (bool) $stored !== $has ) {
            update_option( 'aswp_whitelist_has_ranges', $has ? 1 : 0, true );
        }
    }

    /**
     * True when an IP Whitelist entry (an address, or since 1.1.51 a range)
     * holds the address. Only the table: unlike is_allowed(), not the
     * logged-in administrator's grace or the crawler switches, so pages can
     * say whether an address is really listed.
     */
    public static function is_listed( string $ip ): bool {
        return '' !== $ip && self::in_whitelist_table( $ip );
    }

    /**
     * True when any of these whitelist entries holds the address.
     *
     * @param array<int|string,mixed> $entries Entry values as stored.
     */
    public static function matches_any( string $ip, array $entries ): bool {
        foreach ( $entries as $entry ) {
            if ( is_string( $entry ) && self::entry_covers( $entry, $ip ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * True when one whitelist entry holds the address: the same address, or
     * a range that contains it. A range counts only in the exact form
     * parse_entry() stores, so a row written some other way (by hand in the
     * database, with "/0", with host bits or "/8abc") holds nothing; an
     * entry that exempts the whole internet must not be possible.
     */
    public static function entry_covers( string $entry, string $ip ): bool {
        if ( '' === $ip ) {
            return false;
        }
        if ( ! str_contains( $entry, '/' ) ) {
            // As the table's `value = %s` compares: without regard to case
            // (an IPv6 address typed in capitals) or trailing spaces.
            return 0 === strcasecmp( rtrim( $entry ), $ip );
        }
        static $valid = [];
        if ( ! isset( $valid[ $entry ] ) ) {
            $valid[ $entry ] = self::parse_entry( $entry )['entry'] === $entry;
        }
        return $valid[ $entry ] && self::ip_in_cidr( $ip, $entry );
    }

    /** Widest ranges the IP Whitelist takes: /8 for IPv4 (16.7 million addresses), /32 for IPv6. */
    public const MIN_PREFIX_V4 = 8;
    public const MIN_PREFIX_V6 = 32;

    /**
     * Reads what an administrator typed as a whitelist entry: one address
     * (stored as typed, as it always was), or a range as address/prefix
     * (stored as its network address, so 160.79.104.9/21 is kept as
     * 160.79.104.0/21 and a second spelling of it is a duplicate). A range
     * of one address (/32, /128) is stored as that address.
     *
     * @return array{entry:string,error:string} entry '' and an error when it is neither.
     */
    public static function parse_entry( string $raw ): array {
        $raw = trim( $raw );
        if ( '' === $raw ) {
            return [ 'entry' => '', 'error' => 'Enter an IP address or a range such as 203.0.113.0/24.' ];
        }
        if ( ! str_contains( $raw, '/' ) ) {
            return false !== filter_var( $raw, FILTER_VALIDATE_IP )
                ? [ 'entry' => $raw, 'error' => '' ]
                : [ 'entry' => '', 'error' => 'Invalid IP address. Enter one address (203.0.113.42) or a range (203.0.113.0/24, 2001:db8::/48).' ];
        }
        $bad = [ 'entry' => '', 'error' => 'Invalid range. Write it as address/prefix, for example 203.0.113.0/24 or 2001:db8::/48.' ];
        // Digits only after the slash: ip_in_cidr() still reads "/8abc" as 8
        // for old Trusted Proxy entries, a new entry must not.
        if ( 1 !== preg_match( '#^([0-9A-Fa-f:.]+)/(\d{1,3})$#D', $raw, $m ) ) {
            return $bad;
        }
        if ( false === filter_var( $m[1], FILTER_VALIDATE_IP ) ) {
            return $bad;
        }
        $bin = inet_pton( $m[1] );
        if ( false === $bin ) {
            return $bad;
        }
        $max  = strlen( $bin ) * 8;
        $bits = (int) $m[2];
        $min  = 32 === $max ? self::MIN_PREFIX_V4 : self::MIN_PREFIX_V6;
        if ( $bits > $max ) {
            return $bad;
        }
        if ( $bits < $min ) {
            return [
                'entry' => '',
                'error' => sprintf( 'That range is too wide: a whitelisted range skips every security check, so the widest allowed is /%d for %s.', $min, 32 === $max ? 'IPv4' : 'IPv6' ),
            ];
        }
        $mask = str_repeat( "\xff", intdiv( $bits, 8 ) );
        if ( $bits % 8 ) {
            $mask .= chr( ( 0xff << ( 8 - $bits % 8 ) ) & 0xff );
        }
        $mask    = str_pad( $mask, strlen( $bin ), "\x00" );
        $network = inet_ntop( $bin & $mask );
        if ( false === $network ) {
            return $bad;
        }
        // IPv4 written as IPv6 (::ffff:a.b.c.d, ::a.b.c.d): the plugin reads
        // those addresses as IPv4, so such a range would hold nothing, and
        // ::ffff:0.0.0.0/96 would be all of IPv4 past the /8 limit.
        if ( 128 === $max && $bits < $max && ( self::ranges_overlap( $network . '/' . $bits, '::ffff:0:0/96' ) || self::ranges_overlap( $network . '/' . $bits, '::/96' ) ) ) {
            return [ 'entry' => '', 'error' => 'Write an IPv4 range in IPv4 form, for example 203.0.113.0/24.' ];
        }
        return [ 'entry' => $bits === $max ? $network : $network . '/' . $bits, 'error' => '' ];
    }

    /**
     * Why a range from parse_entry() must not be listed ('' when it may):
     * it would exempt every visitor rather than the addresses it names.
     *  - loopback: behind a proxy on the same server every visitor comes
     *    from 127.0.0.1 or ::1;
     *  - Cloudflare's servers: every visitor arrives from them while the
     *    plugin reads the address Cloudflare connected from, and anyone's
     *    Cloudflare Worker sends from them too;
     *  - the address this administrator's own request came from, when that
     *    request came through a proxy (proxy_hint()): then the range holds
     *    the proxy, which every visitor shares.
     * A single address is not checked here: listing one was always possible.
     */
    public static function range_problem( string $entry ): string {
        if ( ! str_contains( $entry, '/' ) ) {
            return '';
        }
        foreach ( [ '127.0.0.1', '::1' ] as $loop ) {
            if ( self::ip_in_cidr( $loop, $entry ) ) {
                return 'That range holds the server itself (' . $loop . '). Behind a proxy on the same server every visitor comes from that address, so the range would exempt everyone.';
            }
        }
        foreach ( self::get_cloudflare_ranges() as $cf ) {
            if ( self::ranges_overlap( $entry, (string) $cf ) ) {
                return 'That range holds Cloudflare servers (' . $cf . '). Every visitor of a site behind Cloudflare arrives from them, and so do Cloudflare Workers anyone can run, so it would exempt everyone. If the plugin shows a Cloudflare address as yours, see "Site is behind Cloudflare" under Settings.';
            }
        }
        $remote = isset( $_SERVER['REMOTE_ADDR'] ) ? RequestLogger::normalize_ip( sanitize_text_field( wp_unslash( (string) $_SERVER['REMOTE_ADDR'] ) ) ) : '';
        if ( '' !== $remote && self::ip_in_cidr( $remote, $entry )
             && ( ! empty( self::proxy_hint() ) || self::request_forwarded_by( $remote ) ) ) {
            return 'That range holds ' . $remote . ', a proxy your own requests come through (or a browser extension adds a forwarding header). If every visitor comes through it, the range would exempt everyone. If it is your office\'s own proxy and the site is only for that network, list its address on its own.';
        }
        return '';
    }

    /**
     * True when this request came from $remote on behalf of someone else: it
     * names another address in a forwarding header, and $remote is not a
     * listed trusted proxy (the plugin then reads visitors past it, so a range
     * holding it does not cover them). Only used to refuse a whitelist range.
     */
    private static function request_forwarded_by( string $remote ): bool {
        if ( RequestLogger::is_trusted_proxy( $remote ) ) {
            return false;
        }
        foreach ( [ 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_FORWARDED', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_CLIENT_IP', 'HTTP_CF_CONNECTING_IP', 'HTTP_FASTLY_CLIENT_IP', 'HTTP_X_CLUSTER_CLIENT_IP' ] as $key ) {
            if ( empty( $_SERVER[ $key ] ) || ! is_string( $_SERVER[ $key ] ) ) {
                continue;
            }
            $value = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
            // Forwarded: for=1.2.3.4;proto=https, for="1.2.3.4:4711",
            // for="[2001:db8::1]:443", several for= in one header.
            if ( 'HTTP_FORWARDED' === $key ) {
                preg_match_all( '/for="?(?:\[([0-9a-f:.]+)\]|(\d{1,3}(?:\.\d{1,3}){3})|([0-9a-f:]+))/i', $value, $m, PREG_SET_ORDER );
                $found = [];
                foreach ( $m as $set ) {
                    $found[] = (string) ( ( $set[1] ?? "" ) ?: ( ( $set[2] ?? "" ) ?: ( $set[3] ?? "" ) ) );
                }
                $value = implode( ',', $found );
            }
            foreach ( explode( ',', $value ) as $part ) {
                $ip = RequestLogger::normalize_ip( trim( $part ) );
                if ( '' !== $ip && false !== filter_var( $ip, FILTER_VALIDATE_IP ) && $ip !== $remote ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * True when the site is configured to sit behind a reverse proxy / CDN.
     * When this is true, REMOTE_ADDR frequently equals a loopback or private
     * address and must NOT be treated as trusted.
     */
    private static function has_proxy_configured(): bool {
        if ( get_option( 'aswp_cloudflare_integration', false ) ) return true;

        $trusted_raw = get_option( 'aswp_trust_proxy_ips', '' );
        if ( is_string( $trusted_raw ) ) {
            return trim( $trusted_raw ) !== '';
        }
        return is_array( $trusted_raw ) && ! empty( array_filter( $trusted_raw ) );
    }

    // ── What the administrator's own request shows about proxies ───────────────

    /**
     * What the request being served shows about a proxy in front of this site
     * that the settings do not account for, for an admin notice
     * (Admin::proxy_notice()).
     *
     * It reads this one request and the settings, nothing else: nothing is
     * stored, and nothing a visitor sends can make it appear, because the
     * notice is only rendered for a logged-in administrator and the request
     * is then the administrator's own. It changes nothing about which
     * address the plugin uses: that is RequestLogger::get_real_ip(), as in
     * 1.1.42. (Development builds of 1.1.43 worked the proxies out by
     * themselves; that was held back until it has been tried on real ones.)
     *
     * Returns [] when there is nothing to report, otherwise:
     *   'remote' => REMOTE_ADDR of this request, which is the address the
     *               plugin used for it,
     *   'header' => the header that named somebody else,
     *   'kind'   => 'cloudflare' the request came from a Cloudflare address
     *                            with CF-Connecting-IP, and "Site is behind
     *                            Cloudflare" is off,
     *               'cloudflare_noheader' it came from a Cloudflare address
     *                            without a usable CF-Connecting-IP (removed
     *                            at Cloudflare), whatever the switch says,
     *               'local'      it came from this server itself with an
     *                            X-Forwarded-For naming another address, and
     *                            127.0.0.1 is not under Trusted Proxy IPs,
     *               'unreadable' it came from this server itself with a
     *                            forwarding header the plugin cannot use: an
     *                            X-Forwarded-For in which it meets an entry
     *                            that is not an address before it finds a
     *                            visitor, or only X-Real-IP (which it never
     *                            reads),
     *               'private' / 'public' it came from another address that
     *                            is not listed, with an X-Forwarded-For
     *                            naming a different one,
     *   'via'    => for 'local', 'private' and 'public': the address
     *               get_real_ip() would give for this request if 'remote'
     *               were listed (the same walk through X-Forwarded-For, from
     *               the right, past the listed proxies),
     *   'via_cloudflare' => true when 'via' is a Cloudflare address: the
     *               site is behind Cloudflare as well, and Cloudflare's
     *               ranges have to be listed too (the switch reads
     *               CF-Connecting-IP only on requests that come straight
     *               from Cloudflare),
     *   'whitelisted' => for 'local' and 'unreadable': whether a request
     *               from the server's own address passes every check (true),
     *               or counts as one un-whitelisted address shared by
     *               everyone who arrives that way (false),
     *   'source' => 'current', 'seen' => now (kept for the notice code).
     */
    public static function proxy_hint(): array {
        if ( ! class_exists( 'FortressWP\\RequestLogger' ) ) {
            return [];
        }
        return self::proxy_hint_for_request();
    }

    /**
     * What the administrator's own page load shows about Cloudflare, for the
     * box under "Site is behind Cloudflare" on the Settings page (1.1.44).
     *
     * Like proxy_hint() it reads the request being served and the settings,
     * stores nothing, and has no say in which address the plugin uses: that
     * is RequestLogger::get_real_ip(), unchanged. It is only ever called
     * while a page is drawn for an administrator.
     *
     *   'state'   => 'none'           no Cloudflare address and no Cloudflare header on this request
     *                'switch_off'     from a Cloudflare address, with the visitor's address in
     *                                 CF-Connecting-IP, and the switch is off: the one case the switch is for
     *                'header_missing' from a Cloudflare address, without a usable CF-Connecting-IP
     *                'working'        the plugin used the very address Cloudflare reports for the
     *                                 visitor, by whatever route (the switch, a listed proxy, a web
     *                                 server that puts the address back)
     *                'behind_proxy'   Cloudflare's headers, but the request reached WordPress from this
     *                                 server or its network: a proxy stands between; the switch does nothing here
     *                'elsewhere'      Cloudflare's headers, from a public address that is not Cloudflare's
     *   'remote'  => REMOTE_ADDR, normalized
     *   'visitor' => the address in CF-Connecting-IP, or ''
     *   'used'    => what get_real_ip() answered for this request
     *   'switch'  => whether "Site is behind Cloudflare" is on
     *   'edge_rows' => IP Whitelist entries that are Cloudflare addresses (at most 5, among the
     *                  2,000 newest): "my IP" whitelisted while the plugin saw a Cloudflare
     *                  server. Not the visitor's own address, should that lie in Cloudflare's ranges.
     *   'visitor_listed' => whether the visitor's own address is on the IP Whitelist
     *   'from_edge' => whether REMOTE_ADDR is a Cloudflare address
     *
     * @return array{state:string,remote:string,visitor:string,used:string,switch:bool,edge_rows:string[],visitor_listed:bool}
     */
    public static function cloudflare_status(): array {
        $out = [ 'state' => 'none', 'remote' => '', 'visitor' => '', 'used' => '', 'switch' => (bool) get_option( 'aswp_cloudflare_integration', false ), 'edge_rows' => [], 'visitor_listed' => false, 'from_edge' => false ];
        if ( ! class_exists( 'FortressWP\\RequestLogger' ) ) {
            return $out;
        }
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- addresses are normalized (or dropped); the other headers are only tested for being there
        $remote  = RequestLogger::normalize_ip( isset( $_SERVER['REMOTE_ADDR'] ) ? (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) : '' );
        $visitor = RequestLogger::normalize_ip( isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? (string) wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) : '' );
        $signs   = ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) || self::request_was_proxied_by_cloudflare();
        // phpcs:enable
        $out['remote']  = $remote;
        $out['visitor'] = $visitor;
        $out['used']    = RequestLogger::get_real_ip();
        if ( '' === $remote ) {
            return $out;
        }

        $used      = $out['used'];
        $from_edge = self::is_cloudflare_ip( $remote );
        $out['from_edge'] = $from_edge;
        $proxied   = self::request_was_proxied_by_cloudflare();
        if ( ! $from_edge && ! $signs ) {
            return $out;
        }
        if ( '' !== $visitor && $used === $visitor && ! ( $from_edge && $visitor === $remote ) ) {
            // The plugin used the address Cloudflare reports, however it got it.
            $out['state'] = 'working';
        } elseif ( $from_edge ) {
            if ( '' !== $visitor && $visitor !== $remote ) {
                // Not used although it is there: the switch is off (and the
                // plugin took the Cloudflare server), or a listed proxy led
                // it to some other address.
                $out['state'] = $used === $remote ? 'switch_off' : 'elsewhere';
            } elseif ( '' === $visitor && $proxied ) {
                $out['state'] = $used === $remote ? 'header_missing' : 'elsewhere';
            }
        } else {
            $out['state'] = ( self::is_loopback_ip( $remote ) || self::is_private_ip( $remote ) ) ? 'behind_proxy' : 'elsewhere';
        }
        if ( 'none' === $out['state'] ) {
            return $out;
        }

        // IP Whitelist entries that are Cloudflare servers. One query for
        // the newest 2,000 entries, on a page drawn for an administrator.
        global $wpdb;
        $ranges = self::get_cloudflare_ranges();
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE type = %s ORDER BY created_at DESC LIMIT 2000",
            'ip'
        ) );
        foreach ( (array) $rows as $row ) {
            $value = (string) ( $row->value ?? '' );
            if ( str_contains( $value, '/' ) ) {
                // A range (1.1.51 on): it lists the visitor when it holds the
                // visitor's address, and is a Cloudflare entry when it
                // shares addresses with a Cloudflare range.
                if ( '' !== $visitor && self::entry_covers( $value, $visitor ) ) {
                    $out['visitor_listed'] = true;
                } elseif ( count( $out['edge_rows'] ) < 5 && self::entry_covers( $value, explode( '/', $value )[0] ) ) {
                    foreach ( $ranges as $range ) {
                        if ( self::ranges_overlap( $value, (string) $range ) ) {
                            $out['edge_rows'][] = $value;
                            break;
                        }
                    }
                }
                continue;
            }
            $ip = RequestLogger::normalize_ip( $value );
            if ( '' === $ip ) {
                continue;
            }
            if ( '' !== $visitor && $ip === $visitor ) {
                $out['visitor_listed'] = true;
                continue;
            }
            if ( count( $out['edge_rows'] ) >= 5 ) {
                continue;
            }
            foreach ( $ranges as $range ) {
                if ( self::ip_in_cidr( $ip, (string) $range ) ) {
                    $out['edge_rows'][] = $ip;
                    break;
                }
            }
        }
        return $out;
    }

    /**
     * Did Cloudflare proxy this request? By the headers it adds to every
     * request it forwards and that no rule in a Cloudflare account takes
     * off: its request id, and its mark in CDN-Loop. (Only ever asked about
     * an administrator's own page load, to choose what to tell them.)
     */
    private static function request_was_proxied_by_cloudflare(): bool {
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- only tested for being there
        return ! empty( $_SERVER['HTTP_CF_RAY'] )
            || ( isset( $_SERVER['HTTP_CDN_LOOP'] ) && false !== stripos( (string) wp_unslash( $_SERVER['HTTP_CDN_LOOP'] ), 'cloudflare' ) );
        // phpcs:enable
    }

    /** proxy_hint() without the class check (kept apart so that the check stays first). */
    private static function proxy_hint_for_request(): array {
        // phpcs:disable WordPress.Security.ValidatedSanitizedInput -- addresses are normalized (or dropped) below
        $remote = RequestLogger::normalize_ip( isset( $_SERVER['REMOTE_ADDR'] ) ? (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) : '' );
        $xff    = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? trim( (string) wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) : '';
        $xri    = isset( $_SERVER['HTTP_X_REAL_IP'] ) ? trim( (string) wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) ) : '';
        $cf     = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? trim( (string) wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) : '';
        // phpcs:enable

        // A header was used for this request (Cloudflare with the switch on,
        // or a listed proxy), or there is no address to speak of: nothing to say.
        if ( '' === $remote || RequestLogger::get_real_ip() !== $remote || RequestLogger::is_trusted_proxy( $remote ) ) {
            return [];
        }

        // What get_real_ip() would answer for this request if $remote were a
        // listed proxy: the same walk through X-Forwarded-For, from the
        // right, past every listed proxy, stopping at an entry that is not
        // an address. The notice names that address, so it has to be the
        // one the plugin would really take, not simply the last entry: with
        // a load balancer already listed, or Cloudflare's ranges, the walk
        // goes past them.
        $parts = '' !== $xff ? explode( ',', $xff ) : [];
        $via   = '';     // the address the walk ends at
        $stuck = false;  // it met an entry that is not an address first
        for ( $i = count( $parts ) - 1; $i >= 0; $i-- ) {
            $candidate = RequestLogger::normalize_ip( (string) $parts[ $i ] );
            if ( '' === $candidate ) {
                $stuck = true;
                break;
            }
            if ( $candidate !== $remote && ! RequestLogger::is_trusted_proxy( $candidate ) ) {
                $via = $candidate;
                break;
            }
        }
        $hint = static function ( string $kind, string $header, ?bool $whitelisted = null ) use ( $remote, $via ): array {
            $out = [ 'remote' => $remote, 'header' => $header, 'kind' => $kind, 'source' => 'current', 'seen' => time() ];
            if ( 'X-Forwarded-For' === $header && '' !== $via ) {
                $out['via']            = $via;
                $out['via_cloudflare'] = self::is_cloudflare_ip( $via );
            }
            if ( null !== $whitelisted ) {
                $out['whitelisted'] = $whitelisted;
            }
            return $out;
        };

        if ( self::is_loopback_ip( $remote ) ) {
            // The same two rules as is_allowed(): a whitelist row, or the
            // automatic trust of 127.0.0.1 and ::1 while no proxy is configured.
            $open = self::in_whitelist_table( $remote )
                 || ( in_array( $remote, [ '127.0.0.1', '::1' ], true ) && ! self::has_proxy_configured() );
            if ( '' !== $via ) {
                // A header that names only the server itself says nothing.
                return self::is_loopback_ip( $via ) ? [] : $hint( 'local', 'X-Forwarded-For', $open );
            }
            if ( $stuck ) {
                return $hint( 'unreadable', 'X-Forwarded-For', $open );
            }
            $real = RequestLogger::normalize_ip( $xri );
            if ( '' === $xff && '' !== $real && ! self::is_loopback_ip( $real ) ) {
                return $hint( 'unreadable', 'X-Real-IP', $open );
            }
            return [];
        }

        if ( self::is_cloudflare_ip( $remote ) ) {
            // With the switch on and a usable header get_real_ip() would not
            // have answered with REMOTE_ADDR, so the switch is off here or
            // the header is of no use. A Cloudflare address is never reported
            // as a proxy to list.
            $visitor = RequestLogger::normalize_ip( $cf );
            if ( '' !== $visitor && $visitor !== $remote && ! get_option( 'aswp_cloudflare_integration', false ) ) {
                return $hint( 'cloudflare', 'CF-Connecting-IP' );
            }
            // No header to read (1.1.44): Cloudflare sends it on every
            // request unless a rule in the Cloudflare account removes it,
            // and then the switch cannot help. Until this was said the
            // plugin saw one Cloudflare server after another and nothing
            // explained why. Only when the request was proxied by
            // Cloudflare, which its request id shows: an administrator on
            // Cloudflare's own VPN reaches a site that is not behind
            // Cloudflare from a Cloudflare address too, with neither header.
            if ( '' === $visitor && self::request_was_proxied_by_cloudflare() ) {
                return $hint( 'cloudflare_noheader', 'CF-Connecting-IP' );
            }
            return [];
        }

        // Any other address that is not listed. A proxy hands on an address
        // other than its own (and other than the proxies already listed),
        // and a public one counts only when what it handed on is public too:
        // that is what a CDN or load balancer does, while an office or ISP
        // proxy in front of the viewer passes on a private address.
        if ( '' === $via ) {
            return [];
        }
        if ( self::is_private_ip( $remote ) ) {
            return $hint( 'private', 'X-Forwarded-For' );
        }
        if ( self::is_private_ip( $via ) || self::is_loopback_ip( $via ) ) {
            return [];
        }
        return $hint( 'public', 'X-Forwarded-For' );
    }

    private static function is_loopback_ip( string $ip ): bool {
        return '::1' === $ip || ( str_starts_with( $ip, '127.' ) && false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) );
    }

    /**
     * Addresses that cannot be reached from the internet: RFC 1918, carrier
     * NAT (100.64.0.0/10), link-local and IPv6 unique-local. A request from
     * one of these came through the server's own network.
     */
    private static function is_private_ip( string $ip ): bool {
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || self::is_loopback_ip( $ip ) ) {
            return false;
        }
        foreach ( [ '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fc00::/7', 'fe80::/10' ] as $range ) {
            if ( self::ip_in_cidr( $ip, $range ) ) {
                return true;
            }
        }
        return false;
    }

    // ── Admin grace ────────────────────────────────────────────────────────────
    private static function is_admin_ip(): bool {
        if ( self::$admin_grace !== null ) return self::$admin_grace;

        // Only meaningful after WordPress auth runs
        if ( ! function_exists( 'is_user_logged_in' ) ) {
            return self::$admin_grace = false;
        }

        if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
            return self::$admin_grace = true;
        }

        // Recently-authenticated admin BROWSER (HMAC-signed, httponly, 72h
        // cookie refreshed on every wp-admin load). This is what lets an admin
        // whose session expired log back in from a shared/office IP that an
        // attacker (or their own typos) pushed into a 24h brute-force lockout:
        // the lockout is keyed by IP, but this cookie proves the browser, and
        // an attacker on the same IP does not have it.
        if ( class_exists( 'FortressWP\\modules\\CustomLoginURL' )
             && \FortressWP\modules\CustomLoginURL::has_admin_grace_cookie() ) {
            return self::$admin_grace = true;
        }

        return self::$admin_grace = false;
    }

    // ── Cloudflare IP ranges ───────────────────────────────────────────────────

    /** Hardcoded fallback - used when remote fetch fails or hasn't run yet. */
    private const CF_IPV4_FALLBACK = [
        '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '104.16.0.0/13',   '104.24.0.0/14',   '108.162.192.0/18',
        '131.0.72.0/22',   '141.101.64.0/18',  '162.158.0.0/15',
        '172.64.0.0/13',   '173.245.48.0/20',  '188.114.96.0/20',
        '190.93.240.0/20', '197.234.240.0/22', '198.41.128.0/17',
    ];
    private const CF_IPV6_FALLBACK = [
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32',
        '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    public static function is_cloudflare_ip( string $ip ): bool {
        $ranges = self::get_cloudflare_ranges();
        foreach ( $ranges as $range ) {
            if ( self::ip_in_cidr( $ip, $range ) ) return true;
        }
        return false;
    }

    /**
     * Returns cached Cloudflare IP ranges (IPv4 + IPv6).
     * Fetched weekly via cron; falls back to hardcoded list.
     */
    public static function get_cloudflare_ranges(): array {
        $cached = get_transient( 'aswp_cloudflare_ip_ranges' );
        if ( is_array( $cached ) && ! empty( $cached ) ) {
            return $cached;
        }
        return array_merge( self::CF_IPV4_FALLBACK, self::CF_IPV6_FALLBACK );
    }

    /**
     * Fetches current Cloudflare IP ranges from their official endpoints.
     * Called by weekly cron hook `aswp_refresh_cloudflare_ips`.
     */
    public static function refresh_cloudflare_ranges(): void {
        $ranges = [];

        // Each list falls back to the bundled copy when its download fails.
        // Until 1.1.43 a refresh in which only one of the two answered stored
        // that one alone, and for the next week Cloudflare's other address
        // family was not recognised: visitors arriving over it shared the edge
        // address. (A list that is already stored is read as it is, as in
        // 1.1.42; it is replaced by the next weekly refresh.)
        foreach ( [
            'https://www.cloudflare.com/ips-v4' => self::CF_IPV4_FALLBACK,
            'https://www.cloudflare.com/ips-v6' => self::CF_IPV6_FALLBACK,
        ] as $url => $fallback ) {
            $response = wp_remote_get( $url, [
                'timeout'   => 10,
                'sslverify' => true,
            ] );
            $fetched = [];
            if ( ! is_wp_error( $response ) && wp_remote_retrieve_response_code( $response ) === 200 ) {
                $body  = wp_remote_retrieve_body( $response );
                $lines = array_filter( array_map( 'trim', explode( "\n", $body ) ) );
                foreach ( $lines as $line ) {
                    // Validate each line looks like a CIDR
                    if ( preg_match( '#^[\da-f.:]+/\d{1,3}$#i', $line ) ) {
                        $fetched[] = $line;
                    }
                }
            }
            $ranges = array_merge( $ranges, $fetched ? $fetched : $fallback );
        }

        if ( ! empty( $ranges ) ) {
            set_transient( 'aswp_cloudflare_ip_ranges', $ranges, WEEK_IN_SECONDS );
        }
    }
    // ── Google crawler IP ranges ─────────────────────────────────────────────
    //
    // Until 1.1.43 these two lists were the whole of Google (goog.json, and a
    // bundled copy that named 34.64.0.0/10, 35.208.0.0/12 and the like) and
    // most of Azure. Anyone can rent an address in those: a Google Cloud or
    // Azure VM sending "User-Agent: Googlebot" was whitelisted while "Trust
    // Google / Microsoft IPs" was on, and with the switch off it still could
    // never be auto-blocked by the firewall or banned by a honeypot.
    //
    // They now hold only addresses that Google's and Bing's own crawlers send
    // from, as each company publishes them for exactly this check.

    /**
     * Where Google publishes the addresses of its own crawlers and fetchers.
     * Left out on purpose: user-triggered-fetchers.json (code that Google
     * Cloud customers run, on gae.googleusercontent.com addresses, with any
     * User-Agent they like) and user-triggered-agents.json (agents browsing
     * for a user).
     */
    private const GOOGLE_CRAWLER_LISTS = [
        'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
        'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
        'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
    ];

    /**
     * Bundled copy of those three lists (snapshot 2026-11-18, neighbouring
     * ranges merged), used until the weekly refresh has run. The refresh only
     * runs while "Trust Google's crawlers" is on, so on most sites this copy is what
     * keeps Googlebot from being auto-blocked.
     */
    private const GOOGLE_IPV4_FALLBACK = [
        '34.22.85.0/27',      '34.64.82.64/28',     '34.65.242.112/28',   '34.80.50.80/28',
        '34.88.194.0/28',     '34.89.10.80/28',     '34.89.198.80/28',    '34.96.162.48/28',
        '34.100.182.96/28',   '34.101.50.144/28',   '34.118.66.0/28',     '34.118.254.0/28',
        '34.126.178.96/28',   '34.146.150.144/28',  '34.147.110.144/28',  '34.151.74.144/28',
        '34.152.50.64/28',    '34.154.114.144/28',  '34.155.98.32/28',    '34.165.18.176/28',
        '34.175.160.64/28',   '34.176.130.16/28',   '35.247.243.240/28',  '64.233.172.0/23',
        '66.102.6.0/23',      '66.102.8.0/23',      '66.249.64.0/23',     '66.249.66.0/24',
        '66.249.67.0/26',     '66.249.67.64/27',    '66.249.68.0/22',     '66.249.72.0/22',
        '66.249.76.0/23',     '66.249.78.0/24',     '66.249.79.0/26',     '66.249.79.64/27',
        '66.249.79.128/25',   '66.249.80.0/22',     '66.249.84.0/24',     '66.249.85.0/25',
        '66.249.85.128/26',   '66.249.87.0/24',     '66.249.88.0/22',     '66.249.92.0/23',
        '72.14.199.0/24',     '74.125.148.0/23',    '74.125.150.0/25',    '74.125.150.128/26',
        '74.125.150.192/27',  '74.125.151.0/24',    '74.125.208.0/24',    '74.125.209.0/25',
        '74.125.209.128/26',  '74.125.209.192/27',  '74.125.210.0/24',    '74.125.211.0/25',
        '74.125.212.0/24',    '74.125.213.0/25',    '74.125.214.0/23',    '74.125.216.0/22',
        '108.177.2.0/24',     '142.250.32.0/24',    '142.250.33.0/25',    '142.250.33.128/27',
        '172.253.180.0/26',   '172.253.180.64/27',  '172.253.181.0/24',   '172.253.182.0/25',
        '172.253.182.128/27', '172.253.183.0/24',   '192.178.4.0/24',     '192.178.5.0/27',
        '192.178.6.0/23',     '192.178.8.0/25',     '192.178.8.128/27',   '192.178.9.0/24',
        '192.178.10.0/25',    '192.178.10.128/27',  '192.178.11.0/24',    '192.178.12.0/25',
        '192.178.12.128/26',  '192.178.12.192/27',  '192.178.13.0/24',    '192.178.14.0/27',
        '192.178.15.0/24',    '192.178.16.0/24',    '192.178.17.0/27',    '209.85.238.0/24',
    ];
    private const GOOGLE_IPV6_FALLBACK = [
        '2001:4860:4801:2::/64',    '2001:4860:4801:c::/64',
        '2001:4860:4801:f::/64',    '2001:4860:4801:10::/60',
        '2001:4860:4801:20::/59',   '2001:4860:4801:40::/61',
        '2001:4860:4801:48::/62',   '2001:4860:4801:4c::/63',
        '2001:4860:4801:4e::/64',   '2001:4860:4801:50::/61',
        '2001:4860:4801:58::/63',   '2001:4860:4801:60::/59',
        '2001:4860:4801:80::/61',   '2001:4860:4801:88::/64',
        '2001:4860:4801:90::/61',   '2001:4860:4801:a0::/61',
        '2001:4860:4801:a8::/62',   '2001:4860:4801:ac::/63',
        '2001:4860:4801:ae::/64',   '2001:4860:4801:b0::/62',
        '2001:4860:4801:b4::/63',   '2001:4860:4801:b6::/64',
        '2001:4860:4801:2008::/64', '2001:4860:4801:200c::/63',
        '2001:4860:4801:2010::/60', '2001:4860:4801:2020::/59',
        '2001:4860:4801:2040::/61', '2001:4860:4801:2048::/62',
        '2001:4860:4801:204c::/63', '2001:4860:4801:204e::/64',
        '2001:4860:4801:2050::/62', '2001:4860:4801:2054::/63',
        '2001:4860:4801:2056::/64', '2001:4860:4801:2060::/59',
        '2001:4860:4801:2080::/61', '2001:4860:4801:2088::/64',
        '2001:4860:4801:2090::/61', '2001:4860:4801:20a0::/62',
        '2001:4860:4801:20a4::/63', '2001:4860:4801:20a6::/64',
        '2001:4860:4801:20b0::/62', '2001:4860:4801:20b4::/63',
        '2001:4860:4801:20b6::/64', '2001:4860:4801:4004::/64',
        '2001:4860:4801:4008::/63', '2001:4860:4801:400f::/64',
        '2001:4860:4801:4010::/64', '2001:4860:4801:4015::/64',
        '2001:4860:4801:4016::/63', '2001:4860:4801:4018::/64',
        '2001:4860:4801:401a::/63', '2001:4860:4801:401c::/64',
        '2001:4860:4801:4020::/61', '2001:4860:4801:4028::/62',
        '2001:4860:4801:4030::/60', '2001:4860:4801:4040::/59',
        '2001:4860:4801:4060::/61', '2001:4860:4801:4068::/62',
        '2001:4860:4801:406c::/63', '2001:4860:4801:406e::/64',
        '2001:4860:4801:4070::/60', '2001:4860:4801:4080::/61',
        '2001:4860:4801:4088::/62', '2001:4860:4801:4090::/62',
        '2001:4860:4801:4094::/63', '2001:4860:4801:4096::/64',
        '2001:4860:4801:40a0::/62', '2001:4860:4801:40a4::/64',
        '2001:4860:4801:40b0::/61', '2001:4860:4801:40b8::/63',
        '2001:4860:4801:40ba::/64', '2001:4860:4801:40c0::/62',
        '2001:4860:4801:40c4::/63', '2001:4860:4801:40c6::/64',
        '2001:4860:4801:40d0::/60', '2001:4860:4801:40e0::/62',
        '2001:4860:4801:40f0::/60', '2001:4860:4801:4100::/61',
        '2001:4860:4801:4110::/62', '2001:4860:4801:4114::/64',
        '2001:4860:4801:4120::/60', '2001:4860:4801:4130::/62',
        '2001:4860:4801:4134::/63', '2001:4860:4801:4136::/64',
        '2001:4860:4801:4140::/61', '2001:4860:4801:4150::/61',
        '2001:4860:4801:4158::/62', '2001:4860:4801:415c::/63',
        '2001:4860:4801:415e::/64', '2001:4860:4801:4160::/61',
        '2001:4860:4801:4168::/62',
    ];

    /** True when $ip is an address Google's crawlers and fetchers send from. */
    public static function is_google_ip( string $ip ): bool {
        foreach ( self::get_google_ranges() as $range ) {
            if ( self::ip_in_cidr( $ip, $range ) ) return true;
        }
        return false;
    }

    public static function get_google_ranges(): array {
        // A new name on purpose: 'aswp_google_ip_ranges' can still hold the
        // whole-of-Google list for a week after the update.
        $cached = get_transient( 'aswp_google_crawler_ranges' );
        if ( is_array( $cached ) && ! empty( $cached ) ) {
            return $cached;
        }
        return array_merge( self::GOOGLE_IPV4_FALLBACK, self::GOOGLE_IPV6_FALLBACK );
    }

    /**
     * Fetches the current Google crawler ranges from Google's published lists.
     * Called by weekly cron hook `aswp_refresh_google_ips`.
     *
     * @see https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests
     */
    public static function refresh_google_ranges(): void {
        $ranges = [];
        foreach ( self::GOOGLE_CRAWLER_LISTS as $url ) {
            $response = wp_remote_get( $url, [
                'timeout'   => 15,
                'sslverify' => true,
            ] );
            if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
                return; // an incomplete list is worse than last week's
            }

            $data = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( ! is_array( $data ) || empty( $data['prefixes'] ) || ! is_array( $data['prefixes'] ) ) {
                return;
            }

            foreach ( $data['prefixes'] as $entry ) {
                $cidr = is_array( $entry ) ? ( $entry['ipv4Prefix'] ?? $entry['ipv6Prefix'] ?? '' ) : '';
                if ( is_string( $cidr ) && $cidr && preg_match( '#^[\da-f.:]+/\d{1,3}$#i', $cidr ) ) {
                    $ranges[] = $cidr;
                }
            }
        }

        if ( ! empty( $ranges ) ) {
            set_transient( 'aswp_google_crawler_ranges', array_values( array_unique( $ranges ) ), WEEK_IN_SECONDS );
            delete_transient( 'aswp_google_ip_ranges' ); // the list used before 1.1.43
        }
    }

    // ── Bing crawler IP ranges ────────────────────────────────────────────────

    /**
     * Bundled copy of Bing's published crawler list (bingbot.json as served
     * on 2026-11-19), used until the weekly refresh has run.
     */
    private const MS_IPV4_FALLBACK = [
        '13.66.139.0/24',     '13.66.144.0/24',     '13.67.10.16/28',     '13.69.66.240/28',
        '13.71.172.224/28',   '20.15.133.160/27',   '20.36.108.32/28',    '20.43.120.16/28',
        '20.74.197.0/28',     '20.79.107.240/28',   '20.125.163.80/28',   '40.77.139.0/25',
        '40.77.167.0/24',     '40.77.177.0/24',     '40.77.178.0/23',     '40.77.188.0/22',
        '40.77.202.0/24',     '40.79.131.208/28',   '40.79.186.176/28',   '51.105.67.0/28',
        '52.130.224.112/28',  '52.167.144.0/24',    '52.231.148.0/28',    '65.55.210.0/24',
        '139.217.52.0/28',    '157.55.39.0/24',     '191.233.204.224/28', '199.30.24.0/23',
        '207.46.13.0/24',
    ];

    /** True when $ip is an address Bing's crawler sends from. */
    public static function is_microsoft_ip( string $ip ): bool {
        foreach ( self::get_microsoft_ranges() as $range ) {
            if ( self::ip_in_cidr( $ip, $range ) ) return true;
        }
        return false;
    }

    public static function get_microsoft_ranges(): array {
        // A new name on purpose: 'aswp_microsoft_ip_ranges' can still hold the
        // Azure ranges for a week after the update.
        $cached = get_transient( 'aswp_bing_crawler_ranges' );
        if ( is_array( $cached ) && ! empty( $cached ) ) {
            return $cached;
        }
        return self::MS_IPV4_FALLBACK;
    }

    /**
     * Fetches Bing's current crawler ranges.
     * Called by weekly cron hook `aswp_refresh_microsoft_ips`.
     *
     * @see https://www.bing.com/toolbox/bingbot.json
     */
    public static function refresh_microsoft_ranges(): void {
        $ranges = [];

        $response = wp_remote_get( 'https://www.bing.com/toolbox/bingbot.json', [
            'timeout'   => 15,
            'sslverify' => true,
        ] );
        if ( ! is_wp_error( $response ) && wp_remote_retrieve_response_code( $response ) === 200 ) {
            $data = json_decode( wp_remote_retrieve_body( $response ), true );
            if ( is_array( $data ) && ! empty( $data['prefixes'] ) && is_array( $data['prefixes'] ) ) {
                foreach ( $data['prefixes'] as $entry ) {
                    $cidr = is_array( $entry ) ? ( $entry['ipv4Prefix'] ?? $entry['ipv6Prefix'] ?? '' ) : '';
                    if ( is_string( $cidr ) && $cidr && preg_match( '#^[\da-f.:]+/\d{1,3}$#i', $cidr ) ) {
                        $ranges[] = $cidr;
                    }
                }
            }
        }

        // Deduplicate and cache
        $ranges = array_values( array_unique( $ranges ) );
        if ( ! empty( $ranges ) ) {
            set_transient( 'aswp_bing_crawler_ranges', $ranges, WEEK_IN_SECONDS );
            delete_transient( 'aswp_microsoft_ip_ranges' ); // the list used before 1.1.43
        }
    }

    // ── CIDR helper (IPv4 + IPv6) ────────────────────────────────────────────
    public static function ip_in_cidr( string $ip, string $cidr ): bool {
        // "address/number". Until 1.1.43 whatever stood after the slash was
        // cast to a number: "10.0.0.0/" and "10.0.0.0/abc" became /0 and
        // matched every address, so one typing mistake under Trusted Proxy
        // IPs made every visitor a trusted proxy. Those match nothing now.
        // What begins with a number is still read as that number, as it
        // always was ("/8 ", "/08", "/8abc"): an entry that has worked on
        // someone's site must not stop working because of an update.
        $parts = explode( '/', $cidr );
        if ( count( $parts ) < 2 || 1 !== preg_match( '/^\s*\+?\d/', $parts[1] ) ) {
            return false;
        }
        [ $subnet, $bits ] = $parts;
        $bits = (int) $bits;

        $ip_bin     = @inet_pton( $ip );
        $subnet_bin = @inet_pton( $subnet );
        if ( $ip_bin === false || $subnet_bin === false ) return false;

        // Both addresses must be the same family (same byte length)
        if ( strlen( $ip_bin ) !== strlen( $subnet_bin ) ) return false;

        $max_bits = strlen( $ip_bin ) * 8; // 32 for IPv4, 128 for IPv6
        if ( $bits < 0 || $bits > $max_bits ) return false;

        // Build binary mask
        $mask = str_repeat( "\xff", (int) ( $bits / 8 ) );
        if ( $bits % 8 ) {
            $mask .= chr( 0xff << ( 8 - ( $bits % 8 ) ) & 0xff );
        }
        $mask = str_pad( $mask, strlen( $ip_bin ), "\x00" );

        return ( $ip_bin & $mask ) === ( $subnet_bin & $mask );
    }

    /**
     * True when two ranges share addresses: one of them holds the other's
     * first address (ranges are either nested or apart).
     */
    private static function ranges_overlap( string $a, string $b ): bool {
        return self::ip_in_cidr( explode( '/', $a )[0], $b ) || self::ip_in_cidr( explode( '/', $b )[0], $a );
    }

    // ── Management API ─────────────────────────────────────────────────────────

    /**
     * Adds an address, or since 1.1.51 a range (parse_entry()), to the list.
     * A single address is also taken off the block list; addresses blocked
     * inside a new range stay listed there, but nothing enforces their block
     * while the range is whitelisted (every check asks is_allowed() first).
     */
    public static function add( string $ip, string $label = '', int $by_user = 0 ): bool {
        global $wpdb;
        $ip = self::parse_entry( $ip )['entry'];
        if ( '' === $ip || '' !== self::range_problem( $ip ) ) return false;

        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache

        // Clear from block list first
        $wpdb->delete( $wpdb->prefix . 'aswp_blocked_ips', [ 'ip' => $ip ], [ '%s' ] );

        $exists = $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}aswp_whitelist WHERE type='ip' AND value=%s", $ip
        ) );
        if ( $exists ) return true; // already whitelisted

        $ok = (bool) $wpdb->insert(
            $wpdb->prefix . 'aswp_whitelist',
            [
                'type'       => 'ip',
                'value'      => $ip,
                'label'      => $label ?: "Added " . current_time( 'mysql' ),
                'created_by' => $by_user ?: get_current_user_id(),
                'created_at' => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%d', '%s' ]
        );

        // phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

        // Bust cache (all of it: a range covers more than its own text)
        self::$cache = [];
        if ( $ok && str_contains( $ip, '/' ) ) {
            self::refresh_ranges();
        }
        return $ok;
    }

    /** The value of one entry ('' when there is no such entry). */
    public static function value_of( int $id ): string {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $row = $wpdb->get_row( $wpdb->prepare(
            "SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE id=%d", $id
        ) );
        return $row ? (string) $row->value : '';
    }

    public static function remove( int $id ): bool {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $row = $wpdb->get_row( $wpdb->prepare(
            "SELECT value FROM {$wpdb->prefix}aswp_whitelist WHERE id=%d", $id
        ) );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $ok  = (bool) $wpdb->delete( $wpdb->prefix . 'aswp_whitelist', [ 'id' => $id ], [ '%d' ] );
        if ( $ok && $row ) {
            self::$cache = [];
            if ( str_contains( (string) $row->value, '/' ) ) {
                self::refresh_ranges();
            }
        }
        return $ok;
    }

    /**
     * Every entry, newest first, each with `covers_me`: whether it holds the
     * address the plugin sees for the current request (the page marks it
     * "You" and warns before it is removed).
     */
    public static function get_all(): array {
        $me   = self::my_ip();
        $rows = [];
        // The page that lists them keeps the "there are ranges" flag true.
        self::refresh_ranges();
        foreach ( self::get_rows() as $row ) {
            $copy            = clone $row;
            $copy->covers_me = self::entry_covers( (string) $row->value, $me );
            $rows[]          = $copy;
        }
        return $rows;
    }

    private static function get_rows(): array {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        return (array) $wpdb->get_results( $wpdb->prepare(
            "SELECT id, type, value, label, created_by, created_at
               FROM {$wpdb->prefix}aswp_whitelist
              WHERE type = %s
              ORDER BY created_at DESC",
            'ip'
        ) );
    }

    public static function my_ip(): string {
        return RequestLogger::get_real_ip();
    }
}

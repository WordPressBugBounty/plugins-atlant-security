<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Author Slug Masking - keep author archives, drop the username from them.
 *
 * WordPress builds author archive URLs from `user_nicename`, and on
 * registration it sets `user_nicename = sanitize_title( user_login )`. On a
 * default install that turns /author/<username>/ into a public directory of
 * valid login names. Core's users sitemap publishes the whole list. Author
 * archives are legitimate content, so this module does not remove them: it
 * rebuilds the public slug from the display name the user already chose.
 *
 * ── Why 1.1.31 produced broken URLs, and what changed ────────────────────────
 *
 * 1.1.31 handed wp_update_user() whatever sanitize_title() returned.
 * sanitize_title() percent-encodes anything outside Latin-1 - Cyrillic, Greek,
 * CJK, Arabic, Hebrew, emoji - producing e.g. "%d0%b8%d0%b2%d0%b0%d0%bd".
 * wp_insert_user() then runs that through sanitize_user( ..., true ), which
 * deletes %xx octets outright, so the value that reached the database was
 * EMPTY, and WordPress handed "-2", "-3" to each following collision. Author
 * URLs on sites with non-Latin names became meaningless.
 *
 * Worse, the module then refused to repair them: it only ever acted on slugs
 * that still equalled the login, and a broken slug does not. Once damaged, a
 * user was stranded with no way back short of editing the database.
 *
 * This version:
 *   - builds slugs that are plain ASCII or refuses to write at all,
 *     transliterating non-Latin scripts where the server can;
 *   - re-reads the user after every write and reverts if WordPress stored
 *     something other than what was asked for (another plugin filtering
 *     `pre_user_nicename` will do exactly that);
 *   - records the slug each user had BEFORE the first change, so a rollback
 *     is always available;
 *   - recognises and repairs its own damage;
 *   - keeps retired slugs resolving with a 301, so links already published
 *     do not start 404ing;
 *   - exposes explicit "regenerate from display names" and "restore original"
 *     actions instead of a one-way switch.
 *
 * The one thing it still cannot do is invent an identity. A user whose login
 * is "admin" and whose display name is also "admin" has nothing to hide
 * behind; those accounts are listed on the Hardening page so the operator can
 * set a real name.
 */
class AuthorSlug {

	/** Feature toggle. Opt-in: turning it on rewrites public author URLs. */
	public const OPT = 'aswp_mask_author_slug';

	/** Usermeta: the nicename this module saw before it first changed anything. */
	private const META_ORIGINAL = 'aswp_nicename_original';

	/** Usermeta: the nicename this module wrote, so it can recognise its own work. */
	private const META_APPLIED = 'aswp_nicename_applied';

	/** Option: retired slug => user ID, so previously published URLs still resolve. */
	private const OPT_REDIRECTS = 'aswp_author_slug_retired';

	/** Network-wide map for accounts that belong to several sites (multisite). */
	private const SITE_OPT_REDIRECTS = 'aswp_author_slug_retired_network';

	/** How many published authors the status rows and the Author URLs panel look at: one number, so they agree. */
	public const AUDIT_LIMIT = 200;

	/** Hard cap on the retired-slug map so the option cannot grow without bound. */
	private const MAX_REDIRECTS = 500;

	/** audit_users() results for this request (one page asks twice); emptied by every slug write. */
	private static array $audit_memo = [];

	/** Re-entrancy guard - wp_update_user() fires profile_update again. */
	private static bool $updating = false;

	public static function init(): void {
		// Registered even while the feature is OFF: enabling it must be able to
		// sweep existing accounts, the admin actions must stay reachable, and
		// URLs already rewritten must keep resolving after it is switched off.
		add_action( 'update_option_' . self::OPT, [ __CLASS__, 'on_setting_changed' ], 10, 2 );
		add_action( 'template_redirect', [ __CLASS__, 'redirect_retired_slug' ], 0 );

		add_action( 'wp_ajax_aswp_author_slugs_regenerate', [ __CLASS__, 'ajax_regenerate' ] );
		add_action( 'wp_ajax_aswp_author_slugs_restore',    [ __CLASS__, 'ajax_restore' ] );

		if ( ! get_option( self::OPT, false ) ) {
			return;
		}

		// Keep new and edited accounts masked from then on. Priority 20 so
		// other plugins have finished writing the profile first.
		add_action( 'user_register',  [ __CLASS__, 'on_user_saved' ], 20 );
		add_action( 'profile_update', [ __CLASS__, 'on_user_saved' ], 20 );

		// Until 1.1.46 init() was never called, so switching the setting on
		// did not run the first sweep below. Sites that switched it on get
		// that sweep once, on an administrator's page load, so the Audit Log
		// names who ran it.
		if ( ! get_option( self::OPT_SWEPT, false ) ) {
			add_action( 'admin_init', [ __CLASS__, 'catch_up_sweep' ] );
		}
	}

	/** Option: the first sweep has run (see init()). */
	private const OPT_SWEPT = 'aswp_author_slug_swept';

	public static function catch_up_sweep(): void {
		if ( ! current_user_can( 'manage_options' ) || get_option( self::OPT_SWEPT, false ) ) {
			return;
		}
		// Flag first: a sweep that dies half way must not run on every page.
		update_option( self::OPT_SWEPT, 1, false );
		self::sweep();
	}

	public static function on_user_saved( $user_id = 0 ): void {
		self::mask( (int) $user_id );
	}

	/** Sweep existing accounts the first time the feature is enabled. */
	public static function on_setting_changed( $old_value = null, $new_value = null ): void {
		if ( $new_value && ! $old_value ) {
			update_option( self::OPT_SWEPT, 1, false );
			self::sweep();
		}
	}

	// ── Bulk operations ──────────────────────────────────────────────────────

	/**
	 * Conservative pass: fix slugs that expose the login or that are broken.
	 * Never touches a slug the operator chose deliberately.
	 *
	 * @return int Number of accounts changed.
	 */
	public static function sweep( int $limit = 500 ): int {
		$changed = 0;
		foreach ( self::candidate_users( $limit ) as $user ) {
			if ( 'changed' === self::mask( $user->ID ) ) {
				$changed++;
			}
		}
		return $changed;
	}

	/**
	 * Rebuild EVERY author's slug from their display name, including accounts
	 * whose slug was set by hand or replaced by something else. This is the
	 * explicit repair action; it is never run automatically.
	 *
	 * @return array{changed:int,rejected:int,needs_name:\WP_User[],not_allowed:\WP_User[]}
	 */
	public static function regenerate_all( int $limit = 500 ): array {
		$changed = 0;
		$rejected = 0;
		$needs_name = [];
		$not_allowed = [];

		foreach ( self::candidate_users( $limit, true ) as $user ) {
			switch ( self::mask( $user->ID, true, true ) ) {
				case 'not_allowed':
					$not_allowed[] = $user;
					break;
				case 'changed':
					$changed++;
					break;
				case 'needs_name':
					$needs_name[] = $user;
					break;
				case 'rejected':
					$rejected++;
					break;
			}
		}

		return [ 'changed' => $changed, 'rejected' => $rejected, 'needs_name' => $needs_name, 'not_allowed' => $not_allowed ];
	}

	/**
	 * Roll every account back to the slug it had before this module first
	 * touched it.
	 *
	 * @return array{restored:int,skipped:int,not_allowed:int}
	 */
	public static function restore_all(): array {
		$restored    = 0;
		$skipped     = 0;
		$not_allowed = 0;

		foreach ( self::touched_users() as $user ) {
			if ( ! self::may_change( $user, true ) ) {
				$not_allowed++;
				continue;
			}
			$original = (string) get_user_meta( $user->ID, self::META_ORIGINAL, true );
			$current  = (string) $user->user_nicename;

			if ( '' === $original || $original === $current ) {
				self::forget( $user->ID );
				$skipped++;
				continue;
			}

			self::$updating = true;
			$result = wp_update_user( [ 'ID' => $user->ID, 'user_nicename' => $original ] );
			self::$updating = false;
			self::refresh( $user->ID );

			if ( is_wp_error( $result ) ) {
				$skipped++;
				continue;
			}

			self::remember_retired_slug( $current, $user->ID );
			self::forget( $user->ID );
			self::audit( $user->ID, (string) $user->user_login, sprintf(
				'Author archive slug restored from "%s" to its original value "%s".',
				$current,
				$original
			) );
			$restored++;
		}

		return [ 'restored' => $restored, 'skipped' => $skipped, 'not_allowed' => $not_allowed ];
	}

	// ── Single account ───────────────────────────────────────────────────────

	/**
	 * Give one account a public slug that is not its login name.
	 *
	 * @param bool $force    Rewrite even when the current slug is not exposing the
	 *                       login (used by regenerate_all()).
	 * @param bool $explicit An administrator's own Rebuild click, as opposed to
	 *                       an automatic pass (see may_change()).
	 * @return string 'changed' | 'skipped' | 'needs_name' | 'rejected' | 'not_allowed'
	 */
	public static function mask( int $user_id, bool $force = false, bool $explicit = false ): string {
		if ( self::$updating || $user_id <= 0 ) {
			return 'skipped';
		}

		$user = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return 'skipped';
		}
		if ( ! self::may_change( $user, $explicit ) ) {
			return 'not_allowed';
		}

		if ( ! $force && ! self::needs_masking( $user ) ) {
			return 'skipped';
		}

		$wanted = self::candidate_slug( $user );
		if ( '' === $wanted ) {
			return 'needs_name';
		}

		$current = (string) $user->user_nicename;
		if ( $wanted === $current ) {
			return 'skipped';
		}

		$unique = self::make_unique( $wanted, $user_id );
		if ( '' === $unique ) {
			return 'skipped';
		}

		// Record the starting point once, so a rollback is always possible even
		// after several rewrites.
		if ( '' === (string) get_user_meta( $user_id, self::META_ORIGINAL, true ) ) {
			update_user_meta( $user_id, self::META_ORIGINAL, $current );
		}

		self::$updating = true;
		$result = wp_update_user( [ 'ID' => $user_id, 'user_nicename' => $unique ] );
		self::$updating = false;
		self::refresh( $user_id );

		if ( is_wp_error( $result ) ) {
			return 'rejected';
		}

		// Verify what actually landed. wp_insert_user() re-sanitises the value
		// and fires `pre_user_nicename`, so core or another plugin can replace
		// it with something we never asked for. Leaving a mystery URL in place
		// is what made this feature untrustworthy, so revert instead.
		$after  = get_userdata( $user_id );
		$stored = $after instanceof \WP_User ? (string) $after->user_nicename : '';

		if ( ! self::stored_as_expected( $stored, $unique ) ) {
			self::$updating = true;
			wp_update_user( [ 'ID' => $user_id, 'user_nicename' => $current ] );
			self::$updating = false;
			self::refresh( $user_id );
			self::forget( $user_id );

			self::audit( $user_id, (string) $user->user_login, sprintf(
				'Refused to change the author slug: WordPress stored "%s" instead of the requested "%s", so something else is rewriting user_nicename (check for another security or privacy plugin filtering pre_user_nicename). The original slug "%s" was put back.',
				$stored,
				$unique,
				$current
			) );
			return 'rejected';
		}

		update_user_meta( $user_id, self::META_APPLIED, $stored );
		self::remember_retired_slug( $current, $user_id );
		self::audit( $user_id, (string) $user->user_login, sprintf(
			'Author archive slug changed from "%s" to "%s" so the URL no longer exposes the username.',
			$current,
			$stored
		) );

		return 'changed';
	}

	// ── Inspection helpers used by the admin UI ──────────────────────────────

	/** True when the public author slug still reveals the login name. */
	public static function slug_leaks_login( \WP_User $user ): bool {
		return strtolower( (string) $user->user_nicename ) === self::login_slug( $user );
	}

	/**
	 * A slug is only usable as an author URL if it is plain lowercase ASCII.
	 * Empty strings, bare "-2" and percent-encoded leftovers are not.
	 */
	public static function is_usable_slug( string $slug ): bool {
		// Underscores too: WordPress keeps them in slugs and resolves such an
		// author URL. Rejected, "john_doe" counted as broken, was rewritten
		// even when chosen by hand, and its old URL was not redirected.
		// At either end too ("john_", "_editor": sanitize_title() trims only
		// hyphens); at least one letter or digit.
		return 1 === preg_match( '/^(?=[a-z0-9_-]*[a-z0-9])[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/', $slug );
	}

	/**
	 * On multisite the slug (user_nicename) is one value for the whole
	 * network, while this setting and its buttons belong to one site.
	 * Accounts of this site alone can always be changed. A super admin, or an
	 * account that also belongs to another site, is changed only by a network
	 * administrator's own Rebuild or Restore click: never by an automatic pass
	 * (the first sweep, a profile save), which would rewrite that person's
	 * author URL on every site because someone opened one site's wp-admin.
	 */
	private static function may_change( \WP_User $user, bool $explicit = false ): bool {
		if ( ! is_multisite() || ! self::is_shared( $user ) ) {
			return true;
		}
		return $explicit && current_user_can( 'manage_network' );
	}

	/**
	 * Multisite: anything but an account of this site alone. A super admin,
	 * a member of several sites, or of one OTHER site (Network Admin runs in
	 * the main site, so a profile saved there must not be rewritten by the
	 * main site's setting).
	 */
	private static function is_shared( \WP_User $user ): bool {
		if ( ! is_multisite() ) {
			return false;
		}
		if ( is_super_admin( $user->ID ) ) {
			return true;
		}
		$ids = array_map( 'intval', array_keys( (array) get_blogs_of_user( $user->ID ) ) );
		return [ (int) get_current_blog_id() ] !== $ids;
	}

	/**
	 * A slug built from the name the user chose, or '' when no name they have
	 * can produce a usable one.
	 */
	public static function candidate_slug( \WP_User $user ): string {
		$first = (string) get_user_meta( $user->ID, 'first_name', true );
		$last  = (string) get_user_meta( $user->ID, 'last_name', true );

		$names = [
			(string) $user->display_name,
			trim( $first . ' ' . $last ),
			(string) $user->nickname,
		];

		$login_slug = self::login_slug( $user );

		foreach ( $names as $name ) {
			$slug = self::slug_from_name( (string) $name );
			if ( '' !== $slug && $slug !== $login_slug ) {
				return $slug;
			}
		}

		return '';
	}

	/**
	 * Current state of every account that has a public author archive.
	 *
	 * other_sites: on multisite, accounts that still show a username but
	 * belong to other sites too, which only a network administrator can
	 * change (see may_change()); listed apart so no page tells a site
	 * administrator to click a button that cannot change them.
	 *
	 * @return array{needs_name:\WP_User[],leaking:\WP_User[],broken:\WP_User[],other_sites:\WP_User[],masked:int}
	 */
	public static function audit_users( int $limit = self::AUDIT_LIMIT ): array {
		if ( isset( self::$audit_memo[ $limit ] ) ) {
			return self::$audit_memo[ $limit ];
		}
		$needs_name  = [];
		$leaking     = [];
		$broken      = [];
		$other_sites = [];
		$masked      = 0;

		foreach ( self::candidate_users( $limit, true ) as $user ) {
			$nicename = (string) $user->user_nicename;

			if ( ( ! self::is_usable_slug( $nicename ) || self::slug_leaks_login( $user ) ) && ! self::may_change( $user, true ) ) {
				$other_sites[] = $user;
				continue;
			}
			if ( ! self::is_usable_slug( $nicename ) ) {
				$broken[] = $user;
				continue;
			}
			if ( self::slug_leaks_login( $user ) ) {
				if ( '' === self::candidate_slug( $user ) ) {
					$needs_name[] = $user;
				} else {
					$leaking[] = $user;
				}
				continue;
			}
			$masked++;
		}

		return self::$audit_memo[ $limit ] = [
			'needs_name' => $needs_name,
			'leaking'    => $leaking,
			'broken'     => $broken,
			'other_sites' => $other_sites,
			'masked'     => $masked,
		];
	}

	/** How many accounts have a stored original slug available to roll back to. */
	public static function restorable_count(): int {
		return count( array_filter( self::touched_users(), static fn( $u ) => self::may_change( $u, true ) ) );
	}

	// ── Retired URLs ─────────────────────────────────────────────────────────

	/**
	 * An author URL published before the slug changed must keep working,
	 * otherwise every existing inbound link and search result 404s. Runs even
	 * when the feature is disabled, so switching it off never orphans a link.
	 */
	public static function redirect_retired_slug(): void {
		$requested = get_query_var( 'author_name' );
		if ( ! is_string( $requested ) || '' === $requested ) {
			return;
		}

		// Never shadow a slug that still resolves to a real user.
		if ( get_user_by( 'slug', $requested ) ) {
			return;
		}

		$map     = (array) get_option( self::OPT_REDIRECTS, [] );
		$user_id = isset( $map[ $requested ] ) ? (int) $map[ $requested ] : 0;
		if ( $user_id <= 0 && is_multisite() ) {
			// An account of several sites keeps its old URL on all of them.
			$net     = (array) get_site_option( self::SITE_OPT_REDIRECTS, [] );
			$user_id = isset( $net[ $requested ] ) ? (int) $net[ $requested ] : 0;
		}
		if ( $user_id <= 0 ) {
			return;
		}

		$url = get_author_posts_url( $user_id );
		if ( ! $url ) {
			return;
		}

		// The slug genuinely moved, so 301 is correct and keeps the SEO value.
		wp_safe_redirect( $url, 301 );
		exit;
	}

	private static function remember_retired_slug( string $slug, int $user_id ): void {
		if ( '' === $slug || ! self::is_usable_slug( $slug ) ) {
			return;
		}

		$map = (array) get_option( self::OPT_REDIRECTS, [] );
		unset( $map[ $slug ] );          // re-add at the end so the cap drops the oldest
		$map[ $slug ] = $user_id;

		if ( count( $map ) > self::MAX_REDIRECTS ) {
			$map = array_slice( $map, -self::MAX_REDIRECTS, null, true );
		}

		update_option( self::OPT_REDIRECTS, $map, false );

		// An account of several sites has this URL on all of them.
		$user = get_userdata( $user_id );
		if ( $user instanceof \WP_User && self::is_shared( $user ) ) {
			$net = (array) get_site_option( self::SITE_OPT_REDIRECTS, [] );
			unset( $net[ $slug ] );
			$net[ $slug ] = $user_id;
			if ( count( $net ) > self::MAX_REDIRECTS ) {
				$net = array_slice( $net, -self::MAX_REDIRECTS, null, true );
			}
			update_site_option( self::SITE_OPT_REDIRECTS, $net );
		}
	}

	/** Multisite: the sentence for accounts only a network administrator may change ('' when none). */
	private static function not_allowed_note( array $logins ): string {
		if ( ! $logins ) {
			return '';
		}
		return ' ' . sprintf(
			'%d account(s) also belong to other sites of this network, or are super admins, so only a network administrator can change their author URL here: %s.',
			count( $logins ),
			implode( ', ', array_slice( $logins, 0, 10 ) )
		);
	}

	// ── AJAX ─────────────────────────────────────────────────────────────────

	public static function ajax_regenerate(): void {
		check_ajax_referer( 'aswp_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
		}

		$result = self::regenerate_all();
		$logins = array_map( static fn( $u ) => $u->user_login, $result['needs_name'] );
		$shared = array_map( static fn( $u ) => (string) $u->user_login, $result['not_allowed'] );

		$message = sprintf(
			/* translators: %d: number of author URLs rebuilt */
			_n( '%d author URL rebuilt from its display name.', '%d author URLs rebuilt from their display names.', $result['changed'], 'atlant-security' ),
			$result['changed']
		);

		if ( $logins ) {
			$message .= ' ' . sprintf(
				'%d still need a display name that differs from the username: %s.',
				count( $logins ),
				implode( ', ', array_slice( $logins, 0, 10 ) )
			);
		}
		if ( $result['rejected'] ) {
			$message .= ' ' . sprintf(
				'%d were refused because something else is rewriting user_nicename - see the Audit Log for details.',
				$result['rejected']
			);
		}

		$message .= self::not_allowed_note( $shared );

		wp_send_json_success( [ 'message' => $message ] );
	}

	public static function ajax_restore(): void {
		check_ajax_referer( 'aswp_nonce', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( [ 'message' => 'Unauthorized' ], 403 );
		}

		$result = self::restore_all();

		$message = sprintf(
			'%d author URL(s) restored to the slug they had before Atlant Security changed them.',
			$result['restored']
		);
		if ( $result['skipped'] ) {
			$message .= sprintf( ' %d had no stored original to restore.', $result['skipped'] );
		}
		if ( 0 === $result['restored'] && 0 === $result['skipped'] && 0 === $result['not_allowed'] ) {
			$message = 'Nothing to restore: no author slug on this site was changed by Atlant Security.';
		}
		if ( $result['not_allowed'] ) {
			$message .= ' ' . sprintf(
				'%d belong to other sites of this network too, or are super admins: only a network administrator can restore them.',
				$result['not_allowed']
			);
		}

		wp_send_json_success( [ 'message' => $message ] );
	}

	// ── Internals ────────────────────────────────────────────────────────────

	private static function login_slug( \WP_User $user ): string {
		return strtolower( sanitize_title( (string) $user->user_login ) );
	}

	/**
	 * Turn a human name into a slug WordPress will actually store.
	 *
	 * Returns '' rather than risk writing a value that sanitize_user() will
	 * gut. See the class docblock for the full chain.
	 */
	private static function slug_from_name( string $name ): string {
		$name = trim( $name );
		if ( '' === $name ) {
			return '';
		}

		$slug = strtolower( (string) sanitize_title( $name ) );
		if ( self::is_usable_slug( $slug ) ) {
			return $slug;
		}

		// Non-Latin script: sanitize_title() percent-encoded it. Transliterate
		// to ASCII first, and if the server cannot, refuse.
		foreach ( self::transliterations( $name ) as $latin ) {
			$slug = strtolower( (string) sanitize_title( $latin ) );
			if ( self::is_usable_slug( $slug ) ) {
				return $slug;
			}
		}

		return '';
	}

	/**
	 * ASCII renderings of a non-Latin name, best first. intl's transliterator
	 * handles Cyrillic/Greek/CJK properly; iconv is a weaker fallback that
	 * mostly helps with Latin-adjacent scripts.
	 *
	 * @return string[]
	 */
	private static function transliterations( string $name ): array {
		$out = [];

		if ( function_exists( 'transliterator_transliterate' ) ) {
			$latin = @transliterator_transliterate( 'Any-Latin; Latin-ASCII; Lower()', $name ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- returns false on unsupported input
			if ( is_string( $latin ) && '' !== trim( $latin ) ) {
				$out[] = $latin;
			}
		}

		if ( function_exists( 'iconv' ) ) {
			$latin = @iconv( 'UTF-8', 'ASCII//TRANSLIT//IGNORE', $name ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- emits a notice on unconvertible input
			if ( is_string( $latin ) && '' !== trim( $latin ) ) {
				$out[] = $latin;
			}
		}

		return $out;
	}

	/** WordPress may append its own -2/-3 uniqueness suffix; anything else is foreign. */
	private static function stored_as_expected( string $stored, string $wanted ): bool {
		if ( $stored === $wanted ) {
			return true;
		}
		return 1 === preg_match( '/^' . preg_quote( $wanted, '/' ) . '-\d+$/', $stored );
	}

	/**
	 * Act when the slug exposes the login, when it is not a usable slug at all
	 * (empty, "-2", percent-encoded damage from 1.1.31), or when a slug this
	 * module wrote has drifted from the display name it was built from.
	 */
	private static function needs_masking( \WP_User $user ): bool {
		$nicename = (string) $user->user_nicename;

		if ( ! self::is_usable_slug( $nicename ) ) {
			return true;
		}
		if ( self::slug_leaks_login( $user ) ) {
			return true;
		}

		$applied = (string) get_user_meta( $user->ID, self::META_APPLIED, true );
		if ( '' === $applied ) {
			return false; // A slug the operator chose. Leave it alone.
		}
		if ( $applied !== $nicename ) {
			return true; // Our slug was changed by something else.
		}

		// Follow a renamed display name.
		$wanted = self::candidate_slug( $user );
		return '' !== $wanted && ! self::stored_as_expected( $nicename, $wanted );
	}

	/**
	 * Ensure the slug is free. It must not collide with another account's
	 * nicename, and must not equal some OTHER account's login name - that
	 * would simply leak a different username.
	 */
	private static function make_unique( string $slug, int $user_id ): string {
		global $wpdb;

		for ( $i = 0; $i < 50; $i++ ) {
			$try = 0 === $i ? $slug : $slug . '-' . ( $i + 1 );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uniqueness check against the users table
			$taken = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT ID FROM {$wpdb->users} WHERE ( user_nicename = %s OR user_login = %s ) AND ID != %d LIMIT 1",
					$try,
					$try,
					$user_id
				)
			);

			if ( ! $taken ) {
				return $try;
			}
		}

		return '';
	}

	/**
	 * Accounts worth considering: those with a published post (the only ones
	 * with a resolvable archive or a users-sitemap entry), plus any account
	 * this module has already touched, so a repair or rollback can still reach
	 * a user who has since been unpublished.
	 *
	 * @return \WP_User[]
	 */
	private static function candidate_users( int $limit, bool $include_touched = false ): array {
		$users = get_users(
			[
				'has_published_posts' => true,
				'number'              => max( 1, $limit ),
				'orderby'             => 'ID',
			]
		);
		$users = array_filter( $users, static fn( $u ) => $u instanceof \WP_User );

		if ( $include_touched ) {
			$seen = [];
			foreach ( $users as $u ) {
				$seen[ $u->ID ] = true;
			}
			foreach ( self::touched_users() as $u ) {
				if ( ! isset( $seen[ $u->ID ] ) ) {
					$users[] = $u;
				}
			}
		}

		return array_values( $users );
	}

	/**
	 * Accounts this module has changed, i.e. those with a stored original.
	 *
	 * @return \WP_User[]
	 */
	private static function touched_users(): array {
		$users = get_users(
			[
				'meta_key'     => self::META_ORIGINAL, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- bounded admin-only lookup
				'meta_compare' => 'EXISTS',
				'number'       => 1000,
				'orderby'      => 'ID',
			]
		);
		return array_values( array_filter( $users, static fn( $u ) => $u instanceof \WP_User ) );
	}

	/** Drop the rollback bookkeeping for one account. */
	private static function forget( int $user_id ): void {
		delete_user_meta( $user_id, self::META_ORIGINAL );
		delete_user_meta( $user_id, self::META_APPLIED );
	}

	/** Make the next get_userdata() read from the database, not the cache. */
	private static function refresh( int $user_id ): void {
		self::$audit_memo = [];
		if ( function_exists( 'clean_user_cache' ) ) {
			clean_user_cache( $user_id );
		}
	}

	/** Changing a public URL is worth a line in the audit trail. */
	private static function audit( int $user_id, string $login, string $description ): void {
		global $wpdb;

		$actor = function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- audit trail
		$wpdb->insert(
			$wpdb->prefix . 'aswp_audit_log',
			[
				'user_id'     => $actor ? (int) $actor->ID : 0,
				'username'    => $actor && $actor->user_login ? $actor->user_login : 'system',
				'action'      => 'author_slug',
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'description' => sprintf( '[%s] %s', $login, $description ),
				'ip'          => class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '',
				'created_at'  => current_time( 'mysql' ),
			],
			[ '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
		);
	}
}

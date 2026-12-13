<?php
declare(strict_types=1);

namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Bot-protection CAPTCHA on login, registration, and password-reset forms:
 * WordPress's own (wp-login.php, also behind the custom login URL) and,
 * since 1.1.41, WooCommerce's My Account and checkout forms, each form with
 * its own switch.
 *
 * Three providers, all GDPR-friendly and free-tier-supported:
 *   - Google reCAPTCHA v2 ("I'm not a robot" checkbox)
 *   - Google reCAPTCHA v3 (invisible, score-based)
 *   - Cloudflare Turnstile  (privacy-respecting, no Google dependency)
 *
 * Integration model:
 *   - Settings live under `aswp_captcha_*` options
 *   - The widget is rendered into the WP login/register/lostpassword form
 *     via `login_form` / `register_form` / `lostpassword_form` actions
 *   - wp-login.php login: the token is checked on `authenticate` at
 *     priority 19, before core's password check (20), and a correct password
 *     whose token failed is refused at 20, after core's callback (core
 *     discards an error returned before it). Right and wrong passwords cost
 *     the same and get the same message (see precheck_on_login()).
 *   - WooCommerce login: verified on `woocommerce_process_login_errors`,
 *     before the password is checked; likewise registration and lost
 *     password. A failed challenge says so (see failure_message()).
 *   - Whitelisted IPs always bypass (anti-lockout safety)
 *   - Logged-in admins are exempted on subsequent re-authentication prompts
 *
 * Where this fits in the wider security pipeline:
 *
 *     IP block / WAF rule  ──►  CAPTCHA  ──►  brute-force lockout  ──►  WP authenticate
 *                                ↑
 *                          this module
 *
 *   So a banned IP never sees the captcha; an IP under brute-force lockout
 *   does see it (because the captcha runs *before* lockout - wait, see
 *   priority below: lockout runs at 30, captcha at 20, so captcha is asked
 *   FIRST. The lockout step then short-circuits the request anyway, so this
 *   ordering is fine).
 */
final class Captcha {

    public const OPT_PROVIDER       = 'aswp_captcha_provider';
    public const OPT_SITE_KEY       = 'aswp_captcha_site_key';
    public const OPT_SECRET_KEY     = 'aswp_captcha_secret_key';
    public const OPT_V3_THRESHOLD   = 'aswp_captcha_v3_threshold';
    public const OPT_ON_LOGIN       = 'aswp_captcha_on_login';
    public const OPT_ON_REGISTER    = 'aswp_captcha_on_register';
    public const OPT_ON_LOST_PW     = 'aswp_captcha_on_lostpassword';
    public const OPT_THEME          = 'aswp_captcha_theme';        // light|dark|auto

    // WooCommerce My Account and checkout forms (1.1.41), each with its own switch.
    public const OPT_ON_WC_LOGIN    = 'aswp_captcha_on_wc_login';
    public const OPT_ON_WC_REGISTER = 'aswp_captcha_on_wc_register';
    public const OPT_ON_WC_LOST_PW  = 'aswp_captcha_on_wc_lostpassword';

    /**
     * When the widget last appeared on each WooCommerce form ('login',
     * 'register', 'lostpassword' => Unix time). A theme can override
     * WooCommerce's templates and drop the hook the widget is printed from;
     * demanding a token on a form that never showed the challenge would
     * reject every customer. So a form's CAPTCHA is enforced only while the
     * widget has been seen on it recently, and Login Security shows that
     * measured state rather than the switch.
     */
    private const OPT_WC_SEEN     = 'aswp_captcha_wc_seen';
    private const WC_SEEN_WINDOW  = 7 * 86400;
    private const WC_SEEN_REFRESH = 6 * 3600;

    /** WooCommerce form => its switch. */
    private const WC_FORMS = [
        'login'        => self::OPT_ON_WC_LOGIN,
        'register'     => self::OPT_ON_WC_REGISTER,
        'lostpassword' => self::OPT_ON_WC_LOST_PW,
    ];

    /**
     * Set when a challenge fails in this request, so the generic login error
     * can say so (see LoginProtection::generic_error()). Every challenge is
     * decided before, or regardless of, the password, so the message never
     * confirms one.
     */
    private static bool $failed = false;

    /** wp-login.php login: the token's result from precheck_on_login(), null when not checked. */
    private static ?bool $login_check = null;

    public const PROVIDER_OFF           = 'off';
    public const PROVIDER_RECAPTCHA_V2  = 'recaptcha_v2';
    public const PROVIDER_RECAPTCHA_V3  = 'recaptcha_v3';
    public const PROVIDER_TURNSTILE     = 'turnstile';

    private const VERIFY_ENDPOINTS = [
        self::PROVIDER_RECAPTCHA_V2 => 'https://www.google.com/recaptcha/api/siteverify',
        self::PROVIDER_RECAPTCHA_V3 => 'https://www.google.com/recaptcha/api/siteverify',
        self::PROVIDER_TURNSTILE    => 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
    ];

    /** Submitted-token field name per provider. */
    private const TOKEN_FIELDS = [
        self::PROVIDER_RECAPTCHA_V2 => 'g-recaptcha-response',
        self::PROVIDER_RECAPTCHA_V3 => 'g-recaptcha-response',
        self::PROVIDER_TURNSTILE    => 'cf-turnstile-response',
    ];

    public static function init(): void {
        if ( ! self::is_enabled() ) {
            return;
        }

        // ── Asset loading on the login page ──────────────────────────────
        add_action( 'login_enqueue_scripts', [ self::class, 'enqueue_assets' ] );

        // ── Render the widget on the right forms ─────────────────────────
        if ( get_option( self::OPT_ON_LOGIN, true ) ) {
            add_action( 'login_form',          [ self::class, 'render_widget' ] );
        }
        if ( get_option( self::OPT_ON_REGISTER, true ) ) {
            add_action( 'register_form',       [ self::class, 'render_widget' ] );
        }
        if ( get_option( self::OPT_ON_LOST_PW, true ) ) {
            add_action( 'lostpassword_form',   [ self::class, 'render_widget' ] );
        }

        // ── Verification ─────────────────────────────────────────────────
        if ( get_option( self::OPT_ON_LOGIN, true ) ) {
            // 19 checks the token before core's password check (20); 20
            // (added after core's) refuses a correct password that failed it,
            // and so does the last callback of all: a plugin after 20 (LDAP,
            // SSO) may return a user and would otherwise undo the refusal.
            // A refused login fires wp_login_failed like a wrong password, so
            // both count the same towards LoginProtection's lockout.
            add_filter( 'authenticate',          [ self::class, 'precheck_on_login' ], 19, 3 );
            add_filter( 'authenticate',          [ self::class, 'verify_on_login' ], 20, 3 );
            add_filter( 'authenticate',          [ self::class, 'verify_on_login' ], PHP_INT_MAX, 3 );
        }
        if ( get_option( self::OPT_ON_REGISTER, true ) ) {
            add_filter( 'registration_errors',   [ self::class, 'verify_on_register' ], 10, 1 );
        }

        // ── WooCommerce My Account and checkout forms ────────────────────
        // Verified on WooCommerce's own form-handler filters, which fire only
        // for those forms. The core hooks above skip WooCommerce submissions
        // (no login_init), so a token is never checked twice: providers
        // accept each token once, and a second check would fail every login.
        // Not woocommerce_registration_errors: that one also runs when an
        // account is created at checkout, where no widget is shown.
        if ( get_option( self::OPT_ON_WC_LOGIN, false ) ) {
            add_action( 'woocommerce_login_form',            [ self::class, 'render_wc_login' ] );
            add_filter( 'woocommerce_process_login_errors',  [ self::class, 'verify_wc_login' ], 10, 3 );
        }
        if ( get_option( self::OPT_ON_WC_REGISTER, false ) ) {
            add_action( 'woocommerce_register_form',                [ self::class, 'render_wc_register' ] );
            add_filter( 'woocommerce_process_registration_errors',  [ self::class, 'verify_wc_register' ], 10, 4 );
        }
        if ( get_option( self::OPT_ON_WC_LOST_PW, false ) ) {
            add_action( 'woocommerce_lostpassword_form', [ self::class, 'render_wc_lostpassword' ] );
        }

        // wp-login.php and WooCommerce's lost-password form both fire
        // lostpassword_post; one handler works out which form it was.
        if ( get_option( self::OPT_ON_LOST_PW, true ) || get_option( self::OPT_ON_WC_LOST_PW, false ) ) {
            add_action( 'lostpassword_post',     [ self::class, 'verify_on_lostpassword' ], 10, 1 );
        }
    }

    // ── State & gating ───────────────────────────────────────────────────────

    public static function is_enabled(): bool {
        $provider = (string) get_option( self::OPT_PROVIDER, self::PROVIDER_OFF );
        if ( self::PROVIDER_OFF === $provider ) {
            return false;
        }
        if ( ! in_array( $provider, [ self::PROVIDER_RECAPTCHA_V2, self::PROVIDER_RECAPTCHA_V3, self::PROVIDER_TURNSTILE ], true ) ) {
            return false;
        }
        return '' !== (string) get_option( self::OPT_SITE_KEY, '' )
            && '' !== (string) get_option( self::OPT_SECRET_KEY, '' );
    }

    public static function provider(): string {
        return (string) get_option( self::OPT_PROVIDER, self::PROVIDER_OFF );
    }

    /**
     * Whitelisted IPs and the safe-mode kill switch always bypass -
     * anti-lockout safety net so a misconfigured captcha can't lock the
     * site operator out of their own login.
     */
    private static function should_bypass(): bool {
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) {
            return true;
        }
        if ( ! class_exists( '\\FortressWP\\Whitelist' ) || ! class_exists( '\\FortressWP\\RequestLogger' ) ) {
            return false;
        }
        $ip = \FortressWP\RequestLogger::get_real_ip();
        return \FortressWP\Whitelist::is_allowed( $ip );
    }

    // ── Asset loading ────────────────────────────────────────────────────────

    public static function enqueue_assets(): void {
        $provider = self::provider();
        $site_key = (string) get_option( self::OPT_SITE_KEY, '' );

        if ( self::PROVIDER_OFF === $provider || '' === $site_key ) {
            return;
        }
        // Nothing from the provider for a visitor whose answer would not be
        // checked anyway (see render_widget()).
        if ( self::should_bypass() ) {
            return;
        }

        // CSS layout shim - vertical breathing room around the widget.
        $css = '#login form .g-recaptcha,#login form .cf-turnstile{margin:14px 0;display:flex;justify-content:center}';
        wp_register_style( 'aswp-captcha', false, [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-captcha' );
        wp_add_inline_style( 'aswp-captcha', $css );

        self::enqueue_vendor_script( $provider, $site_key );
    }

    /**
     * Assets for the WooCommerce forms, queued while the form itself is being
     * printed (so they reach the footer), and only on pages that show one.
     */
    private static function enqueue_front_assets(): void {
        static $done = false;
        $provider = self::provider();
        $site_key = (string) get_option( self::OPT_SITE_KEY, '' );
        if ( $done || self::PROVIDER_OFF === $provider || '' === $site_key ) {
            return;
        }
        $done = true;

        wp_register_style( 'aswp-captcha-front', false, [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-captcha-front' );
        wp_add_inline_style( 'aswp-captcha-front', '.aswp-captcha{margin:12px 0}' );

        self::enqueue_vendor_script( $provider, $site_key );
    }

    /** The provider's own script, plus the submit glue reCAPTCHA v3 needs. */
    private static function enqueue_vendor_script( string $provider, string $site_key ): void {
        // The array form of the 5th argument (with 'strategy') exists since
        // WP 6.3; older versions expect the plain $in_footer bool.
        $script_args = version_compare( (string) get_bloginfo( 'version' ), '6.3', '>=' )
            ? [ 'in_footer' => true, 'strategy' => 'defer' ]
            : true;

        switch ( $provider ) {
            case self::PROVIDER_RECAPTCHA_V2:
                wp_enqueue_script(
                    'aswp-captcha-vendor',
                    'https://www.google.com/recaptcha/api.js',
                    [],
                    null, // null version: don't break Google's caching
                    $script_args
                );
                break;

            case self::PROVIDER_RECAPTCHA_V3:
                $url = add_query_arg( 'render', $site_key, 'https://www.google.com/recaptcha/api.js' );
                wp_enqueue_script(
                    'aswp-captcha-vendor',
                    $url,
                    [],
                    null,
                    $script_args
                );
                // Inline glue: hooks the submit of every form that carries the
                // challenge, fetches a fresh v3 token, drops it into the
                // hidden field, then re-submits programmatically.
                wp_add_inline_script( 'aswp-captcha-vendor', self::recaptcha_v3_glue( $site_key ) );
                break;

            case self::PROVIDER_TURNSTILE:
                wp_enqueue_script(
                    'aswp-captcha-vendor',
                    'https://challenges.cloudflare.com/turnstile/v0/api.js',
                    [],
                    null,
                    $script_args
                );
                break;
        }
    }

    private static function recaptcha_v3_glue( string $site_key ): string {
        // 'login' is just a label visible in the reCAPTCHA admin console.
        // Forms are found by the .aswp-captcha element render_widget() prints
        // inside them, so only forms with the challenge switched on are held.
        // form.submit() leaves out the button that was clicked, and
        // WooCommerce handles its login and registration forms only when the
        // button's name ("login", "register") is in the POST: copy it into a
        // hidden field first.
        // The form is held only while a token is being fetched. If Google's
        // script refuses (a wrong site key), fails, or has not answered
        // within 8 seconds, the form is sent without a token and the server
        // decides: it refuses, with the "security check failed" message,
        // unless the visitor is exempt. Until 1.1.43 there was no such path:
        // the submit had already been cancelled, so the button did nothing,
        // for whitelisted visitors and in Safe Mode too.
        $key = esc_js( $site_key );
        return <<<JS
(function () {
    if (typeof grecaptcha === 'undefined' || ! grecaptcha || typeof grecaptcha.ready !== 'function') { return; }
    grecaptcha.ready(function () {
        var forms = document.querySelectorAll('form');
        Array.prototype.forEach.call(forms, function (form) {
            if (! form.querySelector('.aswp-captcha')) { return; }
            // Inject hidden field once.
            if (! form.querySelector('input[name="g-recaptcha-response"]')) {
                var f = document.createElement('input');
                f.type  = 'hidden';
                f.name  = 'g-recaptcha-response';
                f.value = '';
                form.appendChild(f);
            }
            form.addEventListener('submit', function (e) {
                if (form.dataset.aswpCaptchaVerified === '1') { return; }
                e.preventDefault();
                var button = e.submitter || form.querySelector('[type="submit"][name]');
                if (button && button.name && ! form.querySelector('input[data-aswp-submitter]')) {
                    var b = document.createElement('input');
                    b.type  = 'hidden';
                    b.name  = button.name;
                    b.value = button.value || '';
                    b.setAttribute('data-aswp-submitter', '1');
                    form.appendChild(b);
                }
                var sent  = false;
                var timer = null;
                // Called once, with the token or with nothing.
                var send = function (token) {
                    if (sent) { return; }
                    sent = true;
                    if (timer) { clearTimeout(timer); }
                    form.querySelector('input[name="g-recaptcha-response"]').value = typeof token === 'string' ? token : '';
                    form.dataset.aswpCaptchaVerified = '1';
                    // A field named "submit" shadows form.submit on themed forms.
                    if (window.HTMLFormElement && HTMLFormElement.prototype.submit) {
                        HTMLFormElement.prototype.submit.call(form);
                    } else {
                        form.submit();
                    }
                };
                timer = setTimeout(function () { send(''); }, 8000);
                try {
                    grecaptcha.execute('{$key}', { action: 'login' }).then(send, function () { send(''); });
                } catch (err) {
                    send('');
                }
            });
        });
    });
})();
JS;
    }

    // ── Render ───────────────────────────────────────────────────────────────

    public static function render_widget(): void {
        $provider = self::provider();
        $site_key = (string) get_option( self::OPT_SITE_KEY, '' );
        $theme    = (string) get_option( self::OPT_THEME, 'auto' );

        if ( self::PROVIDER_OFF === $provider || '' === $site_key ) {
            return;
        }
        // wp-login.php in Safe Mode, or for a whitelisted visitor: the check
        // is skipped on the server, so the challenge is not shown either.
        // Until 1.1.43 it still was, and a provider script that would not
        // load or run stood between the site owner and the login form that
        // Safe Mode and the whitelist exist to keep open. Only wp-login.php:
        // it is never served from a page cache. A WooCommerce form can sit
        // on a cached page, and a copy cached without the widget would be
        // served to visitors whose token IS demanded, refusing them all.
        if ( self::widget_was_served() && self::should_bypass() ) {
            return;
        }

        $theme_attr = in_array( $theme, [ 'light', 'dark' ], true ) ? $theme : 'auto';

        // The wrapper marks the form as carrying a challenge (the reCAPTCHA
        // v3 glue looks for it) and spaces the widget on themed forms.
        echo '<div class="aswp-captcha">';
        switch ( $provider ) {
            case self::PROVIDER_RECAPTCHA_V2:
                printf(
                    '<div class="g-recaptcha" data-sitekey="%s" data-theme="%s"></div>',
                    esc_attr( $site_key ),
                    esc_attr( 'auto' === $theme_attr ? 'light' : $theme_attr )
                );
                break;

            case self::PROVIDER_RECAPTCHA_V3:
                // No visible widget - JS injects the hidden field.
                // Keep a minimal badge-presence note for legal compliance.
                echo '<p style="font-size:10px;color:#888;margin:6px 0 0;text-align:center">'
                   . esc_html__( 'Protected by reCAPTCHA - Google ', 'atlant-security' )
                   . '<a href="https://policies.google.com/privacy" target="_blank" rel="noopener nofollow">' . esc_html__( 'Privacy', 'atlant-security' ) . '</a> &middot; '
                   . '<a href="https://policies.google.com/terms"   target="_blank" rel="noopener nofollow">' . esc_html__( 'Terms',   'atlant-security' ) . '</a>'
                   . '</p>';
                break;

            case self::PROVIDER_TURNSTILE:
                printf(
                    '<div class="cf-turnstile" data-sitekey="%s" data-theme="%s"></div>',
                    esc_attr( $site_key ),
                    esc_attr( $theme_attr )
                );
                break;
        }
        echo '</div>';
    }

    // ── WooCommerce forms ────────────────────────────────────────────────────

    public static function render_wc_login(): void {
        self::render_wc( 'login' );
    }

    public static function render_wc_register(): void {
        self::render_wc( 'register' );
    }

    public static function render_wc_lostpassword(): void {
        self::render_wc( 'lostpassword' );
    }

    private static function render_wc( string $form ): void {
        self::enqueue_front_assets();
        self::note_wc_render( $form );
        self::render_widget();
    }

    /** Remember that the widget appeared on a WooCommerce form (a write at most every few hours). */
    private static function note_wc_render( string $form ): void {
        $keys = [ $form ];
        if ( 'login' === $form ) {
            // One hook prints the login form on My Account, at checkout and in
            // themes' own login boxes, and one switch covers them all. Where
            // it was seen is recorded so Login Security can show a place the
            // widget never appears (a theme form without the hook), which
            // would refuse its logins while the others are checked.
            $keys[] = 'login@' . self::wc_place();
        }

        $seen    = get_option( self::OPT_WC_SEEN, [] );
        $seen    = is_array( $seen ) ? $seen : [];
        $now     = time();
        $changed = false;
        foreach ( $keys as $key ) {
            if ( isset( $seen[ $key ] ) && $now - (int) $seen[ $key ] < self::WC_SEEN_REFRESH ) {
                continue;
            }
            $seen[ $key ] = $now;
            $changed      = true;
        }
        if ( $changed ) {
            update_option( self::OPT_WC_SEEN, $seen, false );
        }
    }

    private static function wc_place(): string {
        if ( function_exists( 'is_checkout' ) && is_checkout() ) {
            return 'checkout';
        }
        if ( function_exists( 'is_account_page' ) && is_account_page() ) {
            return 'account';
        }
        return 'other';
    }

    /**
     * True while the widget has appeared on that WooCommerce form recently
     * enough to demand a token. Seven days, refreshed whenever the form is
     * printed. A page cache cannot keep the form alive longer than that:
     * WooCommerce's login nonce on a cached copy expires within a day.
     */
    private static function wc_form_seen( string $form ): bool {
        // The login form counts once seen on My Account, its main home.
        // Seen only at checkout or in a theme's own box, it would refuse every
        // My Account login if a theme had dropped the hook there.
        $key  = 'login' === $form ? 'login@account' : $form;
        $seen = get_option( self::OPT_WC_SEEN, [] );
        $last = is_array( $seen ) ? (int) ( $seen[ $key ] ?? 0 ) : 0;
        return $last > 0 && time() - $last <= self::WC_SEEN_WINDOW;
    }

    /**
     * What Login Security shows for each WooCommerce form. For the login form
     * also where it was seen ('account', 'checkout', 'other' => Unix time).
     *
     * @return array<string, array{on: bool, seen: int, enforced: bool, places: array<string, int>}>
     */
    public static function wc_status(): array {
        $seen = get_option( self::OPT_WC_SEEN, [] );
        $seen = is_array( $seen ) ? $seen : [];
        $out  = [];
        foreach ( self::WC_FORMS as $form => $option ) {
            $on           = (bool) get_option( $option, false );
            $out[ $form ] = [
                'on'       => $on,
                'seen'     => (int) ( $seen[ $form ] ?? 0 ),
                'enforced' => $on && self::is_enabled() && self::wc_form_seen( $form ),
                'places'   => [],
            ];
            foreach ( [ 'account', 'checkout', 'other' ] as $place ) {
                $out[ $form ]['places'][ $place ] = (int) ( $seen[ $form . '@' . $place ] ?? 0 );
            }
        }
        return $out;
    }

    /**
     * WooCommerce login (My Account and checkout).
     *
     * @param mixed $validation_error WP_Error from WooCommerce.
     * @param mixed $username
     * @param mixed $password
     * @return mixed
     */
    public static function verify_wc_login( $validation_error, $username = '', $password = '' ) {
        if ( ! $validation_error instanceof \WP_Error || $validation_error->has_errors() ) {
            return $validation_error; // already rejected: do not spend the token
        }
        $username = is_scalar( $username ) ? (string) $username : '';
        $password = is_scalar( $password ) ? (string) $password : '';
        // WooCommerce reports the missing field itself, after this filter.
        if ( '' === $username || '' === $password ) {
            return $validation_error;
        }
        if ( self::should_bypass() || ! self::wc_form_seen( 'login' ) ) {
            return $validation_error;
        }
        // WooCommerce runs this filter before it checks the password, so a
        // failure here says nothing about the password and may be shown.
        if ( ! self::verify_request() ) {
            self::$failed = true;
            self::log_failure( 'wc_login', $username );
            $validation_error->add( 'aswp_captcha_failed', self::message() );
        }
        return $validation_error;
    }

    /**
     * WooCommerce My Account registration.
     *
     * @param mixed $validation_error WP_Error from WooCommerce.
     * @return mixed
     */
    public static function verify_wc_register( $validation_error, $username = '', $password = '', $email = '' ) {
        if ( ! $validation_error instanceof \WP_Error || $validation_error->has_errors() ) {
            return $validation_error;
        }
        if ( self::should_bypass() || ! self::wc_form_seen( 'register' ) ) {
            return $validation_error;
        }
        if ( ! self::verify_request() ) {
            self::$failed = true;
            self::log_failure( 'wc_register', '' );
            $validation_error->add( 'aswp_captcha_failed', self::message() );
        }
        return $validation_error;
    }

    private static function message(): string {
        return __( '<strong>Security check failed.</strong> Please complete the CAPTCHA and try again.', 'atlant-security' );
    }

    /** WooCommerce's lost-password form posts this field; its handler does nothing without it. */
    private static function is_wc_lost_password_post(): bool {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce checks its own nonce; this only tells which form posted
        return self::is_form_post() && isset( $_POST['wc_reset_password'], $_POST['user_login'] );
    }

    /**
     * The message to show when a challenge failed in this request, or ''
     * (see $failed). Only this fixed text: the other errors on the form (an
     * existing username, say) stay behind the generic message.
     */
    public static function failure_message(): string {
        return self::$failed ? self::message() : '';
    }

    // ── Verification entry points ────────────────────────────────────────────

    /**
     * Only wp-login.php (including the custom login URL, which executes the
     * real wp-login.php in place) fires `login_init` and renders our widget.
     * The `authenticate` / `registration_errors` / `lostpassword_post` hooks
     * are global, though: WooCommerce My Account, Ultimate Member, Theme My
     * Login and any theme using wp_login_form() submit through them WITHOUT
     * ever showing the CAPTCHA. Demanding a token there rejected every one of
     * those logins forever. Verify only where the challenge was actually shown.
     * WooCommerce's forms, when switched on, are checked on WooCommerce's own
     * filters instead (verify_wc_login() and the rest).
     */
    private static function widget_was_served(): bool {
        return did_action( 'login_init' ) > 0;
    }

    /**
     * @param \WP_User|\WP_Error|null $user
     * @return \WP_User|\WP_Error|null
     */
    /**
     * wp-login.php login, step 1 (authenticate, priority 19): check the token
     * BEFORE WordPress checks the password. Until 1.1.41 the token was only
     * checked after a correct password (step 2 alone), so a wrong password
     * answered at once while a right one waited for the provider: the delay
     * told a bot which password was right, and it then needed to solve one
     * challenge per account instead of one per guess. Now every attempt with
     * a token costs the same, and the result is kept for step 2.
     *
     * @param mixed $user
     * @param mixed $username
     * @param mixed $password
     * @return mixed $user, unchanged.
     */
    public static function precheck_on_login( $user, $username = '', $password = '' ) {
        // This file declares strict_types, so a typed parameter here would
        // reject even an int/null username from a third-party authenticate
        // call with a fatal. Normalise instead.
        $username = is_scalar( $username ) ? (string) $username : '';
        $password = is_scalar( $password ) ? (string) $password : '';
        // Don't check password-less probes: they fail anyway, and checking
        // would spend the token.
        if ( '' === $username || '' === $password || null !== self::$login_check ) {
            return $user;
        }
        if ( self::should_bypass() ) {
            return $user;
        }
        // Skip non-form contexts (XML-RPC, REST, app passwords, programmatic).
        if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
            return $user;
        }
        if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            return $user;
        }
        if ( ! self::is_form_post() || ! self::widget_was_served() ) {
            return $user;
        }

        self::$login_check = self::verify_request();
        if ( ! self::$login_check ) {
            // Decided before the password, so saying so confirms nothing:
            // right and wrong passwords get the same message.
            self::$failed = true;
            self::log_failure( 'login', $username );
        }
        return $user;
    }

    /**
     * wp-login.php login, step 2 (authenticate, priority 20, after core's own
     * password check at the same priority): refuse a correct password whose
     * token failed in step 1. It cannot refuse earlier: core's password check
     * discards an error returned before it.
     *
     * @param mixed $user
     * @return mixed
     */
    public static function verify_on_login( $user, $username = '', $password = '' ) {
        if ( false !== self::$login_check ) {
            return $user; // passed, or not applicable
        }
        // The token failed, so the answer is the CAPTCHA error whatever the
        // password was. 1.1.41 left an existing error in place, which kept
        // the message the same but not the response: for "incorrect_password"
        // wp-login.php refills the username field and shakes the form, and it
        // does neither for any other error code. A bot could read that
        // difference and test passwords without solving a challenge.
        if ( is_wp_error( $user ) && 'aswp_captcha_failed' === $user->get_error_code() ) {
            return $user;
        }
        return new \WP_Error( 'aswp_captcha_failed', self::message() );
    }

    /**
     * @param \WP_Error $errors
     * @return \WP_Error
     */
    public static function verify_on_register( \WP_Error $errors ): \WP_Error {
        if ( self::should_bypass() || ! self::widget_was_served() ) {
            return $errors;
        }
        if ( ! self::verify_request() ) {
            self::$failed = true;
            self::log_failure( 'register', '' );
            $errors->add( 'aswp_captcha_failed', self::message() );
        }
        return $errors;
    }

    public static function verify_on_lostpassword( $errors = null ): void {
        if ( self::should_bypass() ) {
            return;
        }
        // wp-login.php and WooCommerce's My Account form both fire this
        // action; each is checked only under its own switch, and only where
        // the widget was shown (see widget_was_served(), wc_form_seen()).
        // Any other form (a theme's own) never showed it and is left alone.
        if ( self::widget_was_served() ) {
            if ( ! get_option( self::OPT_ON_LOST_PW, true ) ) {
                return;
            }
            $context = 'lostpassword';
        } elseif ( self::is_wc_lost_password_post() ) {
            if ( ! get_option( self::OPT_ON_WC_LOST_PW, false ) || ! self::wc_form_seen( 'lostpassword' ) ) {
                return;
            }
            $context = 'wc_lostpassword';
        } else {
            return;
        }

        if ( self::verify_request() ) {
            return;
        }
        // Checked whether or not the account exists, so saying so is safe.
        self::$failed = true;
        self::log_failure( $context, '' );

        if ( $errors instanceof \WP_Error ) {
            $errors->add( 'aswp_captcha_failed', self::message() );
            return;
        }
        // Older WP versions invoke this action without an errors arg -
        // bail out hard so the password-reset email is NOT sent.
        wp_die(
            esc_html__( 'Security check failed. Please complete the CAPTCHA and try again.', 'atlant-security' ),
            esc_html__( 'CAPTCHA required', 'atlant-security' ),
            [ 'response' => 403, 'back_link' => true ]
        );
    }

    // ── Core verification ────────────────────────────────────────────────────

    private static function verify_request(): bool {
        $provider = self::provider();
        if ( self::PROVIDER_OFF === $provider ) {
            return true;
        }
        if ( ! isset( self::TOKEN_FIELDS[ $provider ] ) ) {
            return false;
        }
        $field = self::TOKEN_FIELDS[ $provider ];
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WP login form has no nonce by design; captcha + brute-force lockout are the controls
        $token = isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : '';
        if ( '' === $token || strlen( $token ) > 4096 ) {
            return false;
        }

        return self::verify_token( $provider, $token );
    }

    private static function verify_token( string $provider, string $token ): bool {
        $secret = (string) get_option( self::OPT_SECRET_KEY, '' );
        if ( '' === $secret ) {
            return false;
        }

        $endpoint = self::VERIFY_ENDPOINTS[ $provider ] ?? '';
        if ( '' === $endpoint ) {
            return false;
        }

        $remote_ip = class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '';

        $response = wp_remote_post( $endpoint, [
            'timeout'   => 5,
            'sslverify' => true,
            'body'      => [
                'secret'   => $secret,
                'response' => $token,
                'remoteip' => $remote_ip,
            ],
        ] );

        if ( is_wp_error( $response ) ) {
            // Network failure: fail-CLOSED. We'd rather block a legitimate
            // user (who can retry) than admit a bot.
            return false;
        }

        $code = (int) wp_remote_retrieve_response_code( $response );
        if ( $code < 200 || $code >= 300 ) {
            return false;
        }

        $data = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $data ) || empty( $data['success'] ) ) {
            return false;
        }

        // For reCAPTCHA v3, also enforce a minimum score.
        if ( self::PROVIDER_RECAPTCHA_V3 === $provider ) {
            $threshold = (float) get_option( self::OPT_V3_THRESHOLD, 0.5 );
            $score     = isset( $data['score'] ) ? (float) $data['score'] : 0.0;
            if ( $score < $threshold ) {
                self::record_low_score( $score );
                return false;
            }
        }

        return true;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static function is_form_post(): bool {
        if ( ! isset( $_SERVER['REQUEST_METHOD'] ) ) {
            return false;
        }
        $method = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
        return 'POST' === $method;
    }

    private static function record_low_score( float $score ): void {
        global $wpdb;
        $ip = class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security event, not cacheable
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'captcha_low_score',
                'severity'    => 'low',
                'ip'          => $ip,
                'url'         => wp_login_url(),
                'method'      => 'POST',
                'rule_id'     => 'recaptcha_v3',
                'description' => sprintf( 'reCAPTCHA v3 score %0.2f below threshold', $score ),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    private static function log_failure( string $context, string $username ): void {
        global $wpdb;
        $ip = class_exists( '\\FortressWP\\RequestLogger' ) ? \FortressWP\RequestLogger::get_real_ip() : '';
        // WooCommerce forms post to their own page (My Account, checkout).
        $url = wp_login_url();
        if ( str_starts_with( $context, 'wc_' ) ) {
            $uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- path only, escaped where shown
            $url = sanitize_text_field( (string) wp_parse_url( $uri, PHP_URL_PATH ) );
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security event, not cacheable
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'captcha_failed',
                'severity'    => 'medium',
                'ip'          => $ip,
                'url'         => $url,
                'method'      => 'POST',
                'rule_id'     => 'captcha_' . self::provider() . '_' . $context,
                'description' => sprintf( 'CAPTCHA failed (context: %s, user: %s)', $context, $username ?: '-' ),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }
}

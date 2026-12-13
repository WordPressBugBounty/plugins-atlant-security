<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Password Policy & Passphrase Generator
 *
 * Enforces configurable password complexity rules on:
 *   - Profile password changes and "Add New User" in wp-admin
 *   - Password resets (wp-login.php and WooCommerce)
 *   - New user registration (wp-login.php forms with a password field,
 *     WooCommerce My Account) and WooCommerce "Account details"
 *   - The REST API users endpoints
 * Not covered: an account created at WooCommerce checkout, and passwords set
 * by other plugins' own forms or in code.
 *
 * Also provides a passphrase generator (AJAX + admin UI + profile page button).
 */
class PasswordPolicy {

    public static function init(): void {
        if ( ! get_option( 'aswp_password_policy_enabled', false ) ) {
            // Even when policy enforcement is off, register the passphrase AJAX
            // so the admin generator tool still works.
            add_action( 'wp_ajax_aswp_generate_passphrase', [ __CLASS__, 'ajax_generate_passphrase' ] );
            return;
        }

        // ── Password validation hooks ───────────────────────────────────────
        add_action( 'user_profile_update_errors', [ __CLASS__, 'validate_profile_password' ], 10, 3 );
        add_action( 'validate_password_reset',    [ __CLASS__, 'validate_reset_password' ], 10, 2 );
        add_filter( 'registration_errors',        [ __CLASS__, 'validate_registration_password' ], 10, 3 );

        // Until 1.1.43 the three hooks above were the whole policy, and each
        // read only $_POST['pass1']: a password chosen through the REST API
        // or on a WooCommerce form was never checked.
        // REST API (users/me, users/<id>, creating a user). After the
        // permission check, before the password is saved.
        add_filter( 'rest_dispatch_request',      [ __CLASS__, 'validate_rest_password' ], 10, 4 );
        // WooCommerce: My Account registration with a password field, and
        // "Account details". These hooks exist only in WooCommerce, so
        // nothing runs without it. Its password reset fires
        // validate_password_reset, handled above. 20: after the CAPTCHA.
        add_filter( 'woocommerce_process_registration_errors', [ __CLASS__, 'validate_wc_registration_password' ], 20, 4 );
        add_action( 'woocommerce_save_account_details_errors', [ __CLASS__, 'validate_wc_account_password' ], 10, 2 );

        // ── Passphrase AJAX ─────────────────────────────────────────────────
        add_action( 'wp_ajax_aswp_generate_passphrase', [ __CLASS__, 'ajax_generate_passphrase' ] );

        // ── Inject passphrase helper on user profile page ───────────────────
        add_action( 'show_user_profile', [ __CLASS__, 'inject_profile_helper' ], 99 );
        add_action( 'edit_user_profile', [ __CLASS__, 'inject_profile_helper' ], 99 );
    }

    // ════════════════════════════════════════════════════════════════════════
    // PASSWORD VALIDATION
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Add the policy's complaints about a password to a form's errors.
     * An empty password is never judged: it means "not changing it", or one
     * that WordPress or WooCommerce will generate.
     *
     * @param mixed $errors   The form's WP_Error.
     * @param mixed $password The password as typed (unslashed).
     */
    private static function add_policy_errors( $errors, $password ): void {
        if ( ! $errors instanceof \WP_Error || ! is_string( $password ) || '' === $password ) {
            return;
        }
        $result = self::check_password( $password );
        foreach ( $result['errors'] as $err ) {
            $errors->add( 'aswp_password_policy', $err );
        }
    }

    /**
     * The password WordPress (edit_user()) or WooCommerce ("Account details")
     * is about to save: both put it in $user->user_pass, still slashed, only
     * when one was typed.
     *
     * @param mixed $user
     */
    private static function password_on( $user ): string {
        if ( is_object( $user ) && isset( $user->user_pass ) && is_string( $user->user_pass ) ) {
            return (string) wp_unslash( $user->user_pass );
        }
        return '';
    }

    /**
     * Validate the password on the wp-admin profile and user screens.
     *
     * Until 1.1.43 this returned at once for a new user, so "Add New User"
     * accepted any password.
     */
    public static function validate_profile_password( $errors, $update = false, $user = null ): void {
        $password = self::password_on( $user );
        // A plugin that fires this hook without the user object: as before.
        if ( '' === $password && $update && ! empty( $_POST['pass1'] ) && is_string( $_POST['pass1'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by WP core before this hook fires
            $password = wp_unslash( $_POST['pass1'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- passwords must not be sanitized
        }
        self::add_policy_errors( $errors, $password );
    }

    /**
     * Validate the password on reset: wp-login.php "Set New Password" posts
     * it as pass1, WooCommerce's reset form (which fires the same hook) as
     * password_1. Until 1.1.43 only pass1 was read, so a reset through
     * WooCommerce accepted any password.
     */
    public static function validate_reset_password( $errors, $user = null ): void {
        // phpcs:disable WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the reset key (core) or nonce (WooCommerce) is checked before this hook fires; passwords must not be sanitized
        // Both are judged when both are sent. WooCommerce saves password_1
        // and core saves pass1, whatever else the request holds: judging
        // only one of them let any password through by adding the other
        // form's field to the request.
        // (password_1 only on WooCommerce's form: a field of that name on
        // some other form is not a password being set here.)
        $fields = isset( $_POST['wc_reset_password'] ) ? [ 'pass1', 'password_1' ] : [ 'pass1' ];
        foreach ( $fields as $field ) {
            if ( ! empty( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) ) {
                self::add_policy_errors( $errors, wp_unslash( $_POST[ $field ] ) );
            }
        }
        // phpcs:enable
    }

    /**
     * WooCommerce My Account registration, when the customer chooses the
     * password. WooCommerce passes '' when it will generate one.
     *
     * @param mixed $errors WP_Error from WooCommerce.
     * @return mixed
     */
    public static function validate_wc_registration_password( $errors, $username = '', $password = '', $email = '' ) {
        if ( is_string( $password ) ) {
            self::add_policy_errors( $errors, wp_unslash( $password ) );
        }
        return $errors;
    }

    /**
     * WooCommerce My Account > Account details: $user->user_pass is set only
     * when a new password is being saved.
     *
     * @param mixed $errors WP_Error from WooCommerce.
     * @param mixed $user
     */
    public static function validate_wc_account_password( $errors, $user = null ): void {
        self::add_policy_errors( $errors, self::password_on( $user ) );
    }

    /**
     * REST API: refuse a users request whose new password breaks the policy.
     *
     * Runs on rest_dispatch_request, after the permission check and in place
     * of the endpoint. rest_pre_insert_user cannot refuse a request: the
     * users endpoints use what it returns without checking it for an error.
     *
     * @param mixed $result  Null unless another plugin already answered.
     * @param mixed $request WP_REST_Request.
     * @param mixed $route
     * @param mixed $handler The matched endpoint.
     * @return mixed
     */
    public static function validate_rest_password( $result, $request = null, $route = '', $handler = null ) {
        if ( null !== $result || ! $request instanceof \WP_REST_Request || ! class_exists( '\WP_REST_Users_Controller' ) ) {
            return $result;
        }
        $callback = is_array( $handler ) ? ( $handler['callback'] ?? null ) : null;
        if ( ! is_array( $callback ) || ! isset( $callback[0] ) || ! $callback[0] instanceof \WP_REST_Users_Controller ) {
            return $result;
        }
        if ( ! in_array( $request->get_method(), [ 'POST', 'PUT', 'PATCH' ], true ) ) {
            return $result;
        }
        $password = $request->get_param( 'password' );
        if ( ! is_string( $password ) || '' === $password ) {
            return $result;
        }
        $check = self::check_password( $password );
        if ( $check['valid'] ) {
            return $result;
        }
        return new \WP_Error( 'aswp_password_policy', implode( ' ', $check['errors'] ), [ 'status' => 400 ] );
    }

    /**
     * Validate password on new user registration.
     */
    public static function validate_registration_password( $errors, $sanitized_user_login = '', $user_email = '' ) {
        if ( ! $errors instanceof \WP_Error ) return $errors;
        if ( empty( $_POST['pass1'] ) ) return $errors; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verified by WP core before this hook fires

        $password = wp_unslash( $_POST['pass1'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- passwords must not be sanitized
        $result   = self::check_password( $password );

        if ( ! $result['valid'] ) {
            foreach ( $result['errors'] as $err ) {
                $errors->add( 'aswp_password_policy', $err );
            }
        }

        return $errors;
    }

    /**
     * Core password strength checker.
     *
     * @param  string $password  The plaintext password to validate.
     * @return array{valid: bool, errors: string[]}
     */
    /** From this length on, a password with three kinds of character needs no fourth (see check_password()). */
    private const LONG_MIXED_LENGTH = 16;

    public static function check_password( string $password ): array {
        $errors = [];

        // ── Length ───────────────────────────────────────────────────────────
        $min = self::min_length();
        // Characters, not bytes (mbstring is not guaranteed on minimal PHP builds).
        if ( function_exists( 'mb_strlen' ) ) {
            $length = mb_strlen( $password );
        } else {
            $chars  = preg_match_all( '/./us', $password );
            $length = $chars ? (int) $chars : strlen( $password );
        }
        if ( $length < $min ) {
            $errors[] = sprintf(
                /* translators: %d: minimum password length (e.g. 12) */
                __( 'Password must be at least %d characters long.', 'atlant-security' ),
                $min
            );
        }

        // ── Uppercase ───────────────────────────────────────────────────────
        // (but first:) a long password that mixes three of the four kinds of
        // character passes the four "must contain" rules. WordPress's own
        // suggested passwords are such passwords, and one in eleven of the
        // 16-character ones (one in 37 of the 24-character ones on Add New
        // User) has no digit: the form then refused the password WordPress
        // had just proposed. Length and the common-password list still apply.
        $kinds = (int) (bool) preg_match( '/[A-Z]/', $password ) + (int) (bool) preg_match( '/[a-z]/', $password )
               + (int) (bool) preg_match( '/[0-9]/', $password ) + (int) (bool) preg_match( '/[^A-Za-z0-9]/', $password );
        if ( $length >= self::LONG_MIXED_LENGTH && $kinds >= 3 ) {
            if ( get_option( 'aswp_password_block_common', true ) && self::is_common_password( $password ) ) {
                $errors[] = __( 'This password appears in a list of commonly breached passwords. Please choose a different one.', 'atlant-security' );
            }
            return [
                'valid'  => empty( $errors ),
                'errors' => $errors,
            ];
        }
        if ( get_option( 'aswp_password_require_upper', true ) && ! preg_match( '/[A-Z]/', $password ) ) {
            $errors[] = __( 'Password must contain at least one uppercase letter (A-Z).', 'atlant-security' );
        }

        // ── Lowercase ───────────────────────────────────────────────────────
        if ( get_option( 'aswp_password_require_lower', true ) && ! preg_match( '/[a-z]/', $password ) ) {
            $errors[] = __( 'Password must contain at least one lowercase letter (a-z).', 'atlant-security' );
        }

        // ── Number ──────────────────────────────────────────────────────────
        if ( get_option( 'aswp_password_require_number', true ) && ! preg_match( '/[0-9]/', $password ) ) {
            $errors[] = __( 'Password must contain at least one number (0-9).', 'atlant-security' );
        }

        // ── Special character ───────────────────────────────────────────────
        if ( get_option( 'aswp_password_require_special', false ) && ! preg_match( '/[^A-Za-z0-9]/', $password ) ) {
            $errors[] = __( 'Password must contain at least one special character (!@#$%^&* etc.).', 'atlant-security' );
        }

        // ── Breached password check ─────────────────────────────────────────
        if ( get_option( 'aswp_password_block_common', true ) && self::is_common_password( $password ) ) {
            $errors[] = __( 'This password appears in a list of commonly breached passwords. Please choose a different one.', 'atlant-security' );
        }

        return [
            'valid'  => empty( $errors ),
            'errors' => $errors,
        ];
    }

    /**
     * Check if the password is in the bundled list of commonly breached passwords (about 1,500 entries).
     */
    private static function is_common_password( string $password ): bool {
        static $list = null;
        if ( $list === null ) {
            $file = ASWP_DIR . 'includes/data/common-passwords.php';
            $list = file_exists( $file ) ? require $file : [];
        }
        return in_array( strtolower( $password ), $list, true );
    }

    // ════════════════════════════════════════════════════════════════════════
    // PASSPHRASE GENERATOR
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Generate a passphrase from the EFF-inspired word list.
     *
     * @param  int    $word_count  Number of words (3-8).
     * @param  string $separator   Word separator character.
     * @return array{passphrase: string, entropy: float, words: int}
     */
    public static function generate_passphrase( int $word_count = 4, string $separator = '-' ): array {
        $word_count = max( 3, min( 8, $word_count ) );

        $words = self::get_word_list();
        $total = count( $words );

        // While the policy is enforced the passphrase is built to pass it.
        // Until 1.1.43 it was lower-case words only, so with the default
        // rules (a capital letter and a number) "Suggest Passphrase" on the
        // profile page filled in a password the same page then refused.
        $enforced = (bool) get_option( 'aswp_password_policy_enabled', false );
        $upper    = $enforced && get_option( 'aswp_password_require_upper', true );
        $number   = $enforced && get_option( 'aswp_password_require_number', true );
        $special  = $enforced && get_option( 'aswp_password_require_special', false );
        $min      = $enforced ? self::min_length() : 0;

        if ( $total === 0 ) {
            // Fallback: generate random alphanumeric string
            $length = max( 20, $min );
            $pass   = wp_generate_password( $length, (bool) $special );
            for ( $try = 0; $enforced && $try < 20 && ! self::check_password( $pass )['valid']; $try++ ) {
                $pass = wp_generate_password( $length, (bool) $special );
            }
            return [
                'passphrase' => $pass,
                'entropy'    => $length * log( 36, 2 ),
                'words'      => 0,
            ];
        }

        // More than one try only if a phrase is refused all the same (it
        // could, in theory, match the common-password list).
        for ( $try = 0; $try < 5; $try++ ) {
            $selected = [];
            for ( $i = 0; $i < $word_count; $i++ ) {
                $selected[] = $words[ random_int( 0, $total - 1 ) ];
            }
            // Two random digits, as one more "word" at the end.
            $digits = $number ? (string) random_int( 10, 99 ) : '';
            // Short words can fall under the minimum length: add words.
            while ( count( $selected ) < 64
                && strlen( implode( $separator, array_merge( $selected, '' === $digits ? [] : [ $digits ] ) ) ) < $min ) {
                $selected[] = $words[ random_int( 0, $total - 1 ) ];
            }
            $parts = $upper ? array_map( 'ucfirst', $selected ) : $selected;
            if ( '' !== $digits ) {
                $parts[] = $digits;
            }
            $phrase = implode( $separator, $parts );
            // The separator normally is the special character.
            if ( $special && ! preg_match( '/[^A-Za-z0-9]/', $phrase ) ) {
                $phrase .= '!';
            }
            if ( ! $enforced || self::check_password( $phrase )['valid'] ) {
                break;
            }
        }

        // Entropy = words * log2(list_size), plus the two digits. Capital
        // first letters are a fixed pattern and add nothing.
        $entropy = count( $selected ) * log( $total, 2 ) + ( '' !== $digits ? log( 90, 2 ) : 0 );

        return [
            'passphrase' => $phrase,
            'entropy'    => round( $entropy, 1 ),
            'words'      => count( $selected ),
        ];
    }

    /** The minimum length in force, kept between 8 and 128. */
    private static function min_length(): int {
        return max( 8, min( 128, \FortressWP\SettingsSpec::int( 'aswp_password_min_length' ) ) );
    }

    /**
     * Load the word list (cached in memory for the request).
     */
    private static function get_word_list(): array {
        static $words = null;
        if ( $words === null ) {
            $file  = ASWP_DIR . 'includes/data/wordlist.php';
            $words = file_exists( $file ) ? require $file : [];
        }
        return $words;
    }

    // ════════════════════════════════════════════════════════════════════════
    // AJAX ENDPOINTS
    // ════════════════════════════════════════════════════════════════════════

    /**
     * AJAX: Generate a passphrase.
     */
    public static function ajax_generate_passphrase(): void {
        check_ajax_referer( 'aswp_nonce', 'nonce' );
        if ( ! is_user_logged_in() ) {
            wp_send_json_error( [ 'message' => 'Not authenticated.' ], 403 );
        }

        $words     = isset( $_POST['words'] )     ? (int) $_POST['words']                                 : 4;
        $separator = isset( $_POST['separator'] )  ? sanitize_text_field( wp_unslash( $_POST['separator'] ) ) : '-';

        // Restrict separator to safe characters
        $allowed_seps = [ '-', '.', '_', ' ' ];
        if ( ! in_array( $separator, $allowed_seps, true ) ) {
            $separator = '-';
        }

        $result = self::generate_passphrase( $words, $separator );

        wp_send_json_success( $result );
    }

    // ════════════════════════════════════════════════════════════════════════
    // USER PROFILE INTEGRATION
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Inject passphrase helper and requirements checklist on the user profile page.
     * Enqueues an external JS file with config passed via wp_localize_script().
     */
    public static function inject_profile_helper( \WP_User $user ): void {
        wp_enqueue_script(
            'aswp-password-profile',
            ASWP_URL . 'includes/assets/js/password-profile.js',
            [],
            ASWP_VERSION,
            true
        );
        wp_localize_script( 'aswp-password-profile', 'aswpPasswordCfg', [
            'minLength'      => (int) get_option( 'aswp_password_min_length', 12 ),
            'requireUpper'   => (bool) get_option( 'aswp_password_require_upper', true ),
            'requireLower'   => (bool) get_option( 'aswp_password_require_lower', true ),
            'requireNumber'  => (bool) get_option( 'aswp_password_require_number', true ),
            'requireSpecial' => (bool) get_option( 'aswp_password_require_special', false ),
            'blockCommon'    => (bool) get_option( 'aswp_password_block_common', true ),
            'nonce'          => wp_create_nonce( 'aswp_nonce' ),
            'ajaxUrl'        => admin_url( 'admin-ajax.php' ),
        ] );
    }

    // ════════════════════════════════════════════════════════════════════════
    // ADMIN HELPERS
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Get current policy configuration for the admin view.
     */
    public static function get_policy_summary(): array {
        $enabled = (bool) get_option( 'aswp_password_policy_enabled', false );
        $rules   = [];

        if ( $enabled ) {
            $rules[] = sprintf( 'Min %d characters', (int) get_option( 'aswp_password_min_length', 12 ) );
            if ( get_option( 'aswp_password_require_upper', true ) )   $rules[] = 'Uppercase';
            if ( get_option( 'aswp_password_require_lower', true ) )   $rules[] = 'Lowercase';
            if ( get_option( 'aswp_password_require_number', true ) )  $rules[] = 'Number';
            if ( get_option( 'aswp_password_require_special', false ) ) $rules[] = 'Special char';
            if ( get_option( 'aswp_password_block_common', true ) )    $rules[] = 'Breach check';
        }

        return [
            'enabled' => $enabled,
            'rules'   => $rules,
        ];
    }
}

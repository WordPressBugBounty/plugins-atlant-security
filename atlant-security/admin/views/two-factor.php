<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$enabled        = (bool) get_option( 'aswp_twofa_enabled', false );
$required_roles = get_option( 'aswp_twofa_required_roles', 'administrator' );
if ( is_string( $required_roles ) ) {
    $required_roles = array_filter( array_map( 'trim', explode( ',', $required_roles ) ) );
}
$all_roles = wp_roles()->get_names();

// Count users with 2FA enabled
global $wpdb;
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
$users_with_2fa = (int) $wpdb->get_var(
    "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key = 'aswp_2fa_enabled' AND meta_value = '1'"
);
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
$total_admins = (int) $wpdb->get_var(
    $wpdb->prepare(
        "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value LIKE %s",
        $wpdb->prefix . 'capabilities',
        '%administrator%'
    )
);
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x1f510;</span>
            <div>
                <h1 class="aswp-page-title">Two-Factor Authentication</h1>
                <p class="aswp-page-sub">Require a second factor (TOTP or email code) to log in</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">

        <!-- MAIN COLUMN -->
        <div class="aswp-col-main">

        <div id="settings-saved-notice" class="aswp-notice aswp-notice--success" style="display:none;">Settings saved.</div>

        <!-- ── MASTER TOGGLE ─────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Two-Factor Settings</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Two-Factor Authentication</strong>
                        <p class="aswp-desc">When enabled, users in the required roles must verify a second factor after entering their password</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_twofa_enabled" class="aswp-setting-input" value="1"
                               <?php checked( $enabled ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Email code as a backup for authenticator app users</strong>
                        <p class="aswp-desc">Adds "Email me a code instead" to the login code page of users who use an authenticator app, for when they lose their phone. The code goes to the email address of their account, and can also be used on their profile page to set up a new phone. This makes the mailbox enough to replace the phone, so whoever can read a user's email (and can therefore also reset their password) can log in as them. Codes go only to an address the user approved: after an account's email address changes, the user must approve the new one on their profile page with a code from their app or a recovery code, so a stolen logged-in session cannot move the codes to another inbox. Leave it off when that matters more than lost phones; recovery codes work either way.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_twofa_email_backup" class="aswp-setting-input" value="1"
                               <?php checked( (bool) get_option( 'aswp_twofa_email_backup', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── REQUIRED ROLES ────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Required Roles</h2></div>
            <div class="aswp-form-body">
                <p class="aswp-desc" style="margin-bottom:12px">Select which user roles are required to set up 2FA. A user in one of these roles who has not set it up yet can still log in with their password: they are sent to their profile page to set it up, and cannot open any other admin page until they have.</p>
                <?php foreach ( $all_roles as $role_slug => $role_name ) : ?>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong><?php echo esc_html( $role_name ); ?></strong>
                        <p class="aswp-desc"><code><?php echo esc_html( $role_slug ); ?></code></p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox"
                               class="aswp-2fa-role-checkbox"
                               value="<?php echo esc_attr( $role_slug ); ?>"
                               <?php checked( in_array( $role_slug, $required_roles, true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <?php endforeach; ?>
                <!-- Hidden input that collects checked roles -->
                <input type="hidden" name="aswp_twofa_required_roles" class="aswp-setting-input" id="aswp-2fa-roles-value"
                       value="<?php echo esc_attr( implode( ',', $required_roles ) ); ?>" />
            </div>
        </div>

        <!-- ── METHODS INFO ──────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Supported Methods</h2></div>
            <div class="aswp-form-body">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
                    <div style="padding:14px;background:var(--c-surface-off);border-radius:var(--r-md)">
                        <strong style="font-size:.9rem">TOTP (Authenticator App)</strong>
                        <p class="aswp-desc" style="margin-top:6px">Time-based one-time passwords via Google Authenticator, Authy, 1Password, or any TOTP app. 30-second code rotation.</p>
                    </div>
                    <div style="padding:14px;background:var(--c-surface-off);border-radius:var(--r-md)">
                        <strong style="font-size:.9rem">Email OTP</strong>
                        <p class="aswp-desc" style="margin-top:6px">A 6-digit code is emailed to the user. Valid for 10 minutes. Simpler setup but requires reliable email delivery.</p>
                    </div>
                </div>
                <div class="aswp-notice aswp-notice--info" style="margin-top:14px">
                    Users configure their 2FA method in their WordPress profile page (Users &rarr; Profile). 10 recovery codes are generated during setup for emergency access; the login code page has a "Use a recovery code" link. An administrator can also reset another user's 2FA from that user's profile page.
                </div>
            </div>
        </div>

        <!-- ── SAVE ──────────────────────────────────────────────────────── -->
        <div style="padding:4px 0 24px">
            <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="width:100%;padding:12px 24px;font-size:.95rem">Save 2FA Settings</button>
        </div>

        </div><!-- /col-main -->

        <!-- SIDEBAR -->
        <div class="aswp-col-side">

            <!-- ── STATS ─────────────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">2FA Adoption</h2></div>
                <div class="aswp-form-body" style="text-align:center">
                    <div style="font-size:2rem;font-weight:700;color:var(--c-primary,#1847F0)"><?php echo esc_html( $users_with_2fa ); ?></div>
                    <p class="aswp-desc">Users with 2FA enabled</p>
                    <?php if ( $total_admins > 0 ) : ?>
                    <div style="margin-top:10px;font-size:.82rem;color:var(--c-text-3)">
                        <?php echo esc_html( $total_admins ); ?> administrator<?php echo $total_admins > 1 ? 's' : ''; ?> total
                    </div>
                    <?php endif; ?>
                </div>
            </div>

            <!-- ── SECURITY NOTE ─────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Why 2FA?</h2></div>
                <div class="aswp-form-body">
                    <p class="aswp-desc">Even if an attacker discovers a password through brute force, phishing, or credential stuffing, they still need the second factor to log in.</p>
                    <ul class="aswp-desc" style="padding-left:18px;list-style:disc;margin-top:8px">
                        <li>Blocks 99.9% of automated account compromise</li>
                        <li>Required for compliance (PCI DSS, SOC 2)</li>
                        <li>Recovery codes prevent permanent lockout</li>
                    </ul>
                </div>
            </div>

        </div><!-- /col-side -->

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

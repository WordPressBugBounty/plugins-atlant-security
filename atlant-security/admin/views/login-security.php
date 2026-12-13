<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$slug_enabled  = (bool) get_option( 'aswp_custom_login_enabled', false );
$current_slug  = get_option( 'aswp_custom_login_slug', '' );
if ( ! $current_slug ) {
    $current_slug = \FortressWP\modules\CustomLoginURL::generate_slug();
    update_option( 'aswp_custom_login_slug', $current_slug );
}
// With plain permalinks the address is /?slug (CustomLoginURL::login_url_for()).
// Plain or /index.php/ permalinks: the address is /?slug.
$plain_links   = '' === (string) get_option( 'permalink_structure', '' )
    || str_starts_with( (string) get_option( 'permalink_structure', '' ), '/index.php' );
$login_url     = class_exists( '\FortressWP\modules\CustomLoginURL' )
    ? \FortressWP\modules\CustomLoginURL::login_url_for( (string) $current_slug )
    : home_url( '/' . $current_slug . '/' );
$block_wpadmin = (bool) get_option( 'aswp_custom_login_block_wpadmin', true );
global $wpdb;
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🔐</span>
            <div>
                <h1 class="aswp-page-title">Login Security</h1>
                <p class="aswp-page-sub">Custom login URL, brute-force protection, and attempt monitoring</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid">
    <div class="aswp-col-main">

    <!-- ══ CUSTOM LOGIN URL ══════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">🔗 Custom Login URL</h2>
            <span class="aswp-badge <?php echo $slug_enabled ? 'aswp-badge--green' : 'aswp-badge--gray'; ?>" id="clurl-status-badge">
                <?php echo $slug_enabled ? 'Active' : 'Disabled'; ?>
            </span>
        </div>
        <div class="aswp-form-body">

            <?php if ( $slug_enabled ) : ?>
            <div class="aswp-login-url-display">
                <div class="aswp-login-url-display__label">Your secret login URL</div>
                <div class="aswp-login-url-display__url">
                    <a href="<?php echo esc_url( $login_url ); ?>" target="_blank" id="clurl-link" class="aswp-login-url-link">
                        <?php echo esc_html( $login_url ); ?>
                    </a>
                    <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-copy-login-url">📋 Copy</button>
                </div>
                <p class="aswp-desc" style="margin-top:6px">
                    Bookmark this URL. Direct access to <code>/wp-login.php</code>
                    <?php echo $block_wpadmin ? 'and <code>/wp-admin/</code>' : ''; ?>
                    returns a 404 for anyone not on the <a href="<?php echo esc_url( admin_url('admin.php?page=aswp-security-whitelist') ); ?>">IP Whitelist</a>.
                </p>
            </div>
            <?php else : ?>
            <div class="aswp-notice aswp-notice--info">
                Custom login URL is <strong>disabled</strong>. Enable it to hide <code>/wp-login.php</code> from attackers - bots can't brute-force a URL they can't find.
            </div>
            <?php endif; ?>

            <div class="aswp-clurl-form">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Custom Login URL</strong>
                        <p class="aswp-desc">Hides <code>/wp-login.php</code> - replaces it with your secret slug</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" id="clurl-enabled" <?php checked( $slug_enabled ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>

                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Block <code>/wp-admin/</code> for non-logged-in visitors</strong>
                        <p class="aswp-desc">Returns 404 instead of redirecting to login (prevents slug discovery via redirect)</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" id="clurl-block-wpadmin" <?php checked( $block_wpadmin ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>

                <div class="aswp-form-row">
                    <label class="aswp-label" for="clurl-slug">Login Slug</label>
                    <div class="aswp-slug-input-wrap">
                        <span class="aswp-slug-prefix"><?php echo esc_html( trailingslashit( home_url() ) . ( $plain_links ? '?' : '' ) ); ?></span>
                        <input type="text" id="clurl-slug" class="aswp-input aswp-slug-input"
                               value="<?php echo esc_attr( $current_slug ); ?>"
                               placeholder="my-secret-login"
                               autocomplete="off" spellcheck="false" />
                        <?php if ( ! $plain_links ) : ?><span class="aswp-slug-suffix">/</span><?php endif; ?>
                    </div>
                    <p class="aswp-desc">Letters, numbers, and hyphens only. Avoid obvious words like "login" or "admin".</p>
                </div>

                <div class="aswp-clurl-actions">
                    <button class="aswp-btn aswp-btn--primary" id="btn-save-login-url">💾 Save</button>
                    <button class="aswp-btn aswp-btn--ghost" id="btn-regenerate-slug">🔀 Generate New Slug</button>
                </div>
                <div id="clurl-result" class="aswp-form-result" style="display:none;"></div>

                <div id="clurl-recovery" class="aswp-notice aswp-notice--info" style="display:none; margin-top:12px;">
                    <strong>Emergency recovery link</strong>
                    <p class="aswp-desc">This link opens the normal login page even if you have lost the address above. It is shown only this once: copy it now and keep it with your passwords.</p>
                    <p><code id="clurl-recovery-url" style="word-break:break-all;"></code></p>
                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-copy-recovery-url">Copy link</button>
                </div>
                <p class="aswp-desc" id="clurl-recovery-new" style="margin-top:10px;<?php echo $slug_enabled ? '' : ' display:none;'; ?>">
                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-new-recovery-url">Create a new recovery link</button>
                    A recovery link lets you reach the login page if you lose the custom address. Creating a new one makes the previous link stop working.
                </p>
            </div>

            <?php
            $aswp_my_ip     = \FortressWP\Whitelist::my_ip();
            $aswp_my_ip_wl  = \FortressWP\Whitelist::is_allowed( $aswp_my_ip );
            ?>
            <div class="aswp-clurl-safety" id="aswp-clurl-safety" data-my-ip-whitelisted="<?php echo $aswp_my_ip_wl ? '1' : '0'; ?>">
                <strong>&#9888; Before enabling:</strong>
                <ol class="aswp-safety-list">
                    <li>
                        Whitelist your own IP (<code><?php echo esc_html( $aswp_my_ip ); ?></code>) - whitelisted IPs always reach <code>/wp-login.php</code> directly.
                        <?php if ( $aswp_my_ip_wl ) : ?>
                            <span class="aswp-badge aswp-badge--green">Done</span>
                        <?php else : ?>
                            <span class="aswp-badge aswp-badge--orange">Not whitelisted</span>
                            <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--primary" id="btn-clurl-whitelist-me">Whitelist my IP</button>
                        <?php endif; ?>
                    </li>
                    <li>Bookmark the URL shown above <em>before</em> saving, and store the slug in your password manager.</li>
                </ol>
            </div>
            <?php require __DIR__ . '/_lockout-help.php'; ?>

        </div>
    </div>

    <!-- ══ CAPTCHA / BOT PROTECTION ═══════════════════════════════════════════ -->
    <?php
    $captcha_provider  = (string) get_option( 'aswp_captcha_provider', 'off' );
    $captcha_site_key  = (string) get_option( 'aswp_captcha_site_key', '' );
    $captcha_has_secret= '' !== (string) get_option( 'aswp_captcha_secret_key', '' );
    $captcha_threshold = (float)  get_option( 'aswp_captcha_v3_threshold', 0.5 );
    $captcha_on_login  = (bool)   get_option( 'aswp_captcha_on_login', true );
    $captcha_on_reg    = (bool)   get_option( 'aswp_captcha_on_register', true );
    $captcha_on_lostpw = (bool)   get_option( 'aswp_captcha_on_lostpassword', true );
    $captcha_theme     = (string) get_option( 'aswp_captcha_theme', 'auto' );
    $captcha_active    = 'off' !== $captcha_provider && '' !== $captcha_site_key && $captcha_has_secret;
    ?>
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">🤖 Bot Protection (CAPTCHA)</h2>
            <span class="aswp-badge <?php echo $captcha_active ? 'aswp-badge--green' : 'aswp-badge--gray'; ?>">
                <?php echo $captcha_active ? 'Active' : 'Off'; ?>
            </span>
        </div>
        <div class="aswp-form-body">

            <p class="aswp-desc" style="margin:0 0 14px">
                Adds a CAPTCHA challenge to <code>/wp-login.php</code>, the registration form, and the lost-password form, and to WooCommerce's login, registration and lost-password forms if you switch them on. Stops automated brute-force tools and credential-stuffing scripts from signing in. Whitelisted IPs always bypass - you can't accidentally lock yourself out.
            </p>

            <!-- Provider picker -->
            <div class="aswp-form-row">
                <label class="aswp-label">Provider</label>
                <select name="aswp_captcha_provider" class="aswp-input aswp-setting-input" id="aswp-captcha-provider" style="max-width:320px">
                    <option value="off"           <?php selected( $captcha_provider, 'off' ); ?>>Off - no CAPTCHA</option>
                    <option value="recaptcha_v2"  <?php selected( $captcha_provider, 'recaptcha_v2' ); ?>>Google reCAPTCHA v2 ("I'm not a robot")</option>
                    <option value="recaptcha_v3"  <?php selected( $captcha_provider, 'recaptcha_v3' ); ?>>Google reCAPTCHA v3 (invisible, score-based)</option>
                    <option value="turnstile"     <?php selected( $captcha_provider, 'turnstile' ); ?>>Cloudflare Turnstile (privacy-friendly)</option>
                </select>
                <p class="aswp-desc" style="margin-top:6px">
                    <strong>Cloudflare Turnstile</strong> is recommended for most sites - no Google dependency, no PII shipped to a third party, and a generous free tier.<br>
                    <strong>reCAPTCHA v3</strong> is invisible (no user friction) but uses a score-threshold and ships a Google badge.<br>
                    <strong>reCAPTCHA v2</strong> is the classic "I'm not a robot" checkbox - most familiar to users.
                </p>
            </div>

            <!-- Provider quick-start links -->
            <div class="aswp-notice aswp-notice--info" style="margin:0 0 14px">
                <strong>Where to get keys (free):</strong><br>
                • Google reCAPTCHA: <a href="https://www.google.com/recaptcha/admin/create" target="_blank" rel="noopener">google.com/recaptcha/admin/create</a><br>
                • Cloudflare Turnstile: <a href="https://dash.cloudflare.com/?to=/:account/turnstile" target="_blank" rel="noopener">dash.cloudflare.com/?to=/:account/turnstile</a>
            </div>

            <!-- Site key -->
            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_captcha_site_key">Site key</label>
                <input type="text"
                       id="aswp_captcha_site_key"
                       name="aswp_captcha_site_key"
                       value="<?php echo esc_attr( $captcha_site_key ); ?>"
                       class="aswp-input aswp-setting-input"
                       style="font-family:ui-monospace,Menlo,Consolas,monospace;width:480px;max-width:100%"
                       placeholder="6Lc... or 0x4A..." />
                <p class="aswp-desc">Public key - embedded in the page HTML. Safe to expose.</p>
            </div>

            <!-- Secret key -->
            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_captcha_secret_key">Secret key</label>
                <input type="password"
                       id="aswp_captcha_secret_key"
                       name="aswp_captcha_secret_key"
                       value=""
                       class="aswp-input aswp-setting-input"
                       autocomplete="new-password"
                       style="font-family:ui-monospace,Menlo,Consolas,monospace;width:480px;max-width:100%"
                       placeholder="<?php echo $captcha_has_secret ? '•••••••• (set - leave blank to keep)' : 'paste your provider secret'; ?>" />
                <p class="aswp-desc">Server-side secret - never sent to the browser. Used only to verify tokens with the provider.</p>
            </div>

            <!-- v3 threshold (only relevant for recaptcha_v3) -->
            <div class="aswp-form-row" id="aswp-captcha-v3-row" <?php echo 'recaptcha_v3' !== $captcha_provider ? 'style="display:none"' : ''; ?>>
                <label class="aswp-label" for="aswp_captcha_v3_threshold">v3 score threshold</label>
                <input type="number"
                       id="aswp_captcha_v3_threshold"
                       name="aswp_captcha_v3_threshold"
                       value="<?php echo esc_attr( (string) $captcha_threshold ); ?>"
                       step="0.05" min="0" max="1"
                       class="aswp-input aswp-input--sm aswp-setting-input" />
                <p class="aswp-desc">Range 0.0 to 1.0. Submissions scoring below this fail. Default 0.5; raise to 0.7 if you see bots slipping through.</p>
            </div>

            <!-- Theme -->
            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_captcha_theme">Widget theme</label>
                <select name="aswp_captcha_theme" id="aswp_captcha_theme" class="aswp-input aswp-setting-input" style="max-width:200px">
                    <option value="auto"  <?php selected( $captcha_theme, 'auto' ); ?>>Auto (light)</option>
                    <option value="light" <?php selected( $captcha_theme, 'light' ); ?>>Light</option>
                    <option value="dark"  <?php selected( $captcha_theme, 'dark' ); ?>>Dark</option>
                </select>
            </div>

            <!-- Where to show -->
            <p class="aswp-desc" style="margin:14px 0 4px"><strong>WordPress forms</strong> - wp-login.php, and your custom login URL if you use one.</p>
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on Login form</strong>
                    <p class="aswp-desc">A bot cannot sign in without passing it, even with the right password. Recommended - biggest attack surface.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_login" class="aswp-setting-input" <?php checked( $captcha_on_login ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on Registration form</strong>
                    <p class="aswp-desc">Stops automated account creation. Only relevant if your site allows public registration.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_register" class="aswp-setting-input" <?php checked( $captcha_on_reg ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on Lost Password form</strong>
                    <p class="aswp-desc">Prevents bots from triggering bulk password-reset emails (used for username harvesting + email-flood DoS).</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_lostpassword" class="aswp-setting-input" <?php checked( $captcha_on_lostpw ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <?php
            // WooCommerce forms. The status under each switch is measured: the
            // CAPTCHA is demanded only once its widget has been printed on that
            // form (a theme can override WooCommerce's templates), see
            // Captcha::wc_status().
            $aswp_wc_active = class_exists( 'WooCommerce' );
            $aswp_wc_status = class_exists( '\FortressWP\modules\Captcha' ) ? \FortressWP\modules\Captcha::wc_status() : [];
            $aswp_wc_note   = static function ( string $form ) use ( $aswp_wc_status, $captcha_active ): void {
                $st = $aswp_wc_status[ $form ] ?? [ 'on' => false, 'seen' => 0, 'enforced' => false ];
                if ( empty( $st['on'] ) || ! $captcha_active ) {
                    return;
                }
                echo '<div class="aswp-desc" style="margin-top:6px">';
                if ( 'login' === $form ) {
                    // One switch covers every place the login form appears; it
                    // is checked once seen on My Account (Captcha::wc_form_seen()).
                    $places = $st['places'] ?? [];
                    $labels = [ 'account' => 'on My Account', 'checkout' => 'at checkout', 'other' => 'on other pages' ];
                    $parts  = [];
                    foreach ( $labels as $place => $label ) {
                        if ( ! empty( $places[ $place ] ) ) {
                            $parts[] = $label . ' ' . esc_html( human_time_diff( (int) $places[ $place ], time() ) ) . ' ago';
                        }
                    }
                    if ( ! empty( $st['enforced'] ) ) {
                        echo '<span class="aswp-badge aswp-badge--green">Active</span> Seen ' . implode( ', ', $parts ) . '.';
                        if ( empty( $places['checkout'] ) && 'yes' === get_option( 'woocommerce_enable_checkout_login_reminder', 'no' ) ) {
                            echo ' Not seen yet at checkout: open it while logged out to check. If it never appears there, the checkout login form lacks WooCommerce\'s hook, and logins on it are refused while this switch is on.';
                        }
                    } else {
                        echo '<span class="aswp-badge aswp-badge--orange">Waiting</span> '
                            . ( $parts ? 'Seen ' . implode( ', ', $parts ) . ', but not on My Account in the last 7 days.' : 'Not seen on the form yet.' )
                            . ' Logins are checked once it appears on My Account: open My Account while logged out (a private window will do). If it never appears there, your theme has replaced WooCommerce\'s login form without its hooks.';
                    }
                } elseif ( ! empty( $st['enforced'] ) ) {
                    echo '<span class="aswp-badge aswp-badge--green">Active</span> Seen on the form ' . esc_html( human_time_diff( (int) $st['seen'], time() ) ) . ' ago.';
                } else {
                    echo '<span class="aswp-badge aswp-badge--orange">Waiting</span> '
                        . ( $st['seen'] ? 'Not seen on the form in the last 7 days.' : 'Not seen on the form yet.' )
                        . ' It is checked once it appears there: open the page while logged out (a private window will do). If it never appears, your theme has replaced WooCommerce\'s form without its hooks.';
                }
                echo '</div>';
            };
            ?>
            <p class="aswp-desc" style="margin:18px 0 4px"><strong>WooCommerce forms</strong><?php echo $aswp_wc_active ? '' : ' - WooCommerce is not active on this site; these apply once it is.'; ?></p>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on WooCommerce login</strong>
                    <p class="aswp-desc">The login form on My Account and the "Returning customer?" login at checkout.</p>
                    <?php $aswp_wc_note( 'login' ); ?>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_wc_login" class="aswp-setting-input" <?php checked( (bool) get_option( 'aswp_captcha_on_wc_login', false ) ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on WooCommerce registration</strong>
                    <p class="aswp-desc">The registration form on My Account. Accounts created while placing an order are not affected.</p>
                    <?php $aswp_wc_note( 'register' ); ?>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_wc_register" class="aswp-setting-input" <?php checked( (bool) get_option( 'aswp_captcha_on_wc_register', false ) ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Show on WooCommerce lost password</strong>
                    <p class="aswp-desc">The My Account form that emails a password-reset link, so bots cannot flood your customers with reset emails.</p>
                    <?php $aswp_wc_note( 'lostpassword' ); ?>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_captcha_on_wc_lostpassword" class="aswp-setting-input" <?php checked( (bool) get_option( 'aswp_captcha_on_wc_lostpassword', false ) ); ?> value="1" />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="margin-top:6px">💾 Save CAPTCHA Settings</button>

            <p class="aswp-desc" style="margin-top:14px">
                <strong>Safety net:</strong> whitelisted IPs never see the CAPTCHA, and if a misconfigured one locks you out, Safe Mode (see "If you get locked out" above) switches it off along with every other block.
            </p>
        </div>
    </div>

    <script>
    // Show/hide v3 threshold row when provider changes.
    (function () {
        var sel = document.getElementById('aswp-captcha-provider');
        var row = document.getElementById('aswp-captcha-v3-row');
        if (sel && row) {
            sel.addEventListener('change', function () {
                row.style.display = (this.value === 'recaptcha_v3') ? '' : 'none';
            });
        }
    })();
    </script>

    <!-- ══ BRUTE FORCE SETTINGS ═══════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">🛡️ Brute Force Settings</h2></div>
        <div class="aswp-form-body">
            <div class="aswp-form-row">
                <label class="aswp-label">Max attempts before lockout</label>
                <input type="number" name="aswp_login_max_attempts" value="<?php echo esc_attr( get_option('aswp_login_max_attempts',5) ); ?>" min="1" max="20" class="aswp-input aswp-input--sm aswp-setting-input" />
            </div>
            <div class="aswp-form-row">
                <label class="aswp-label">Lockout 1 duration</label>
                <input type="number" name="aswp_login_lockout_1" value="<?php echo esc_attr( get_option('aswp_login_lockout_1',300) ); ?>" class="aswp-input aswp-input--sm aswp-setting-input" />
                <span class="aswp-desc">seconds &mdash; after <?php echo esc_html( get_option( 'aswp_login_max_attempts', 5 ) ); ?> fails</span>
            </div>
            <div class="aswp-form-row">
                <label class="aswp-label">Lockout 2 duration</label>
                <input type="number" name="aswp_login_lockout_2" value="<?php echo esc_attr( get_option('aswp_login_lockout_2',1800) ); ?>" class="aswp-input aswp-input--sm aswp-setting-input" />
                <span class="aswp-desc">seconds</span>
            </div>
            <div class="aswp-form-row">
                <label class="aswp-label">Lockout 3 duration</label>
                <input type="number" name="aswp_login_lockout_3" value="<?php echo esc_attr( get_option('aswp_login_lockout_3',86400) ); ?>" class="aswp-input aswp-input--sm aswp-setting-input" />
                <span class="aswp-desc">seconds</span>
            </div>
            <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="margin-top:8px">💾 Save Brute Force Settings</button>
            <div id="settings-saved-notice" class="aswp-form-result" style="display:none;"></div>
        </div>
    </div>

    <!-- ══ BRUTE FORCE ATTEMPTS ══════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Brute Force Attempt Monitor</h2>
            <div class="aswp-panel__actions" style="display:flex;align-items:center;gap:8px">
                <span class="aswp-badge aswp-badge--gray">
                    <?php // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache ?>
                    <?php echo (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_login_attempts" ); ?> IPs tracked
                </span>
                <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-clear-lockouts" title="Lift every lockout and reset every failure count">Clear all lockouts</button>
            </div>
        </div>
        <p class="aswp-desc" style="padding:10px 18px 0">
            A locked-out colleague? <strong>Unlock</strong> lifts the lockout and resets that IP's count. Whitelisting also works, but exempts the IP from the firewall, rate limits and the block list permanently; use it only for addresses you trust.
        </p>
        <?php
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $attempts = $wpdb->get_results(
            "SELECT ip, attempt_count, last_attempt, locked_until
               FROM {$wpdb->prefix}aswp_login_attempts
              ORDER BY attempt_count DESC, last_attempt DESC
              LIMIT 100"
        );
        ?>
        <div class="aswp-table-wrapper">
            <table class="aswp-table">
                <thead>
                    <tr><th>IP Address</th><th>Attempts</th><th>Last Attempt</th><th>Lockout Status</th><th>Actions</th></tr>
                </thead>
                <tbody>
                    <?php if ( empty( $attempts ) ) : ?>
                        <tr><td colspan="5" class="aswp-empty-cell">No login attempts recorded yet. 🎉</td></tr>
                    <?php else : foreach ( $attempts as $a ) :
                        $is_locked = $a->locked_until && \FortressWP\Time::to_ts( $a->locked_until ) > time();
                        $sev       = $a->attempt_count >= 20 ? 'aswp-badge--red' : ( $a->attempt_count >= 5 ? 'aswp-badge--orange' : 'aswp-badge--gray' );
                        // IPv6 is counted per /64 network since 1.1.43. Details, Block
                        // and Whitelist work on single addresses, so they are not
                        // offered for a network row; Unlock is.
                        $is_net    = str_ends_with( (string) $a->ip, '/64' );
                    ?>
                        <tr class="<?php echo $is_locked ? 'aswp-row--blocked' : ''; ?>">
                            <td>
                                <code class="aswp-ip-code"><?php echo esc_html( $a->ip ); ?></code>
                                <?php if ( ! $is_net ) : ?>
                                <button type="button" class="aswp-btn-link aswp-ip-detail-btn" data-ip="<?php echo esc_attr( $a->ip ); ?>" title="IP details" aria-label="<?php echo esc_attr( 'Details for ' . $a->ip ); ?>">🔍</button>
                                <?php endif; ?>
                            </td>
                            <td><span class="aswp-badge <?php echo esc_attr( $sev ); ?>"><?php echo esc_html( $a->attempt_count ); ?></span></td>
                            <td class="aswp-date-text"><?php echo esc_html( \FortressWP\Time::display( $a->last_attempt, 'M j, H:i:s' ) ); ?></td>
                            <td>
                                <?php if ( $is_locked ) : ?>
                                    <span class="aswp-badge aswp-badge--red">🔒 Until <?php echo esc_html( \FortressWP\Time::display( $a->locked_until, 'H:i' ) ); ?></span>
                                <?php else : ?>
                                    <span class="aswp-badge aswp-badge--green">Free</span>
                                <?php endif; ?>
                            </td>
                            <td class="aswp-actions-cell">
                                <button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-unlock-ip-btn" data-ip="<?php echo esc_attr( $a->ip ); ?>" title="<?php echo $is_locked ? 'Lift the lockout and reset the count' : 'Reset the failed-attempt count'; ?>"><?php echo $is_locked ? '&#128275; Unlock' : '&#8634; Reset'; ?></button>
                                <?php if ( ! $is_net ) : ?>
                                <button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-block-ip-btn" data-ip="<?php echo esc_attr( $a->ip ); ?>">&#128683; Block</button>
                                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-whitelist-ip-quick-btn" data-ip="<?php echo esc_attr( $a->ip ); ?>">&#9989; Whitelist</button>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Stats (24h)</h2></div>
            <div style="padding:20px;display:flex;gap:16px;justify-content:space-around;text-align:center;">
                <?php
                // Compute cutoff in PHP-land using wp_date() for consistency
                // with the rest of the plugin (CLAUDE.md: never mix WP-local
                // and MySQL-server time arithmetic). Previous DATE_SUB approach
                // mixed WP-local strings with MySQL date math - when the two
                // server timezones drift the count was wrong.
                $now_wp     = current_time( 'mysql' );
                $cutoff_24h = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
                $fails   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_events WHERE event_type='login_failed' AND created_at >= %s", $cutoff_24h ) );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
                $locked  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_login_attempts WHERE locked_until > %s", $now_wp ) );
                ?>
                <div><div style="font-size:2rem;font-weight:800;color:#c0392b"><?php echo esc_html( $fails ); ?></div><div style="font-size:.72rem;color:#718096;text-transform:uppercase">Failed Logins</div></div>
                <div><div style="font-size:2rem;font-weight:800;color:#e67e22"><?php echo esc_html( $locked ); ?></div><div style="font-size:.72rem;color:#718096;text-transform:uppercase">IPs Locked</div></div>
            </div>
        </div>
    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->
<?php require_once __DIR__ . '/_modals.php'; ?>


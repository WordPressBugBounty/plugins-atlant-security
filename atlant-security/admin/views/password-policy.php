<?php defined( 'ABSPATH' ) || exit; // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function ?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🔑</span>
            <div>
                <h1 class="aswp-page-title">Password Policy</h1>
                <p class="aswp-page-sub">Enforce strong password requirements and generate secure passphrases for your users</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <!-- ══ ENFORCEMENT TOGGLE ════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Password Policy Enforcement</h2>
            <?php if ( get_option( 'aswp_password_policy_enabled', false ) ) : ?>
                <span class="aswp-badge aswp-badge--green">Active</span>
            <?php else : ?>
                <span class="aswp-badge aswp-badge--gray">Inactive</span>
            <?php endif; ?>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Password Policy</strong>
                    <p class="aswp-desc">When enabled, password complexity rules are enforced on all password changes, resets, and new registrations across the site. A passphrase helper is also injected on user profile pages.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_policy_enabled"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_policy_enabled', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

        </div>
    </div>

    <!-- ══ PASSWORD REQUIREMENTS ═════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Password Requirements</h2>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row">
                <label class="aswp-label">Minimum Password Length</label>
                <input type="number"
                       name="aswp_password_min_length"
                       class="aswp-input aswp-input--sm aswp-setting-input"
                       value="<?php echo esc_attr( get_option( 'aswp_password_min_length', 12 ) ); ?>"
                       min="8" max="128" />
                <p class="aswp-desc">Minimum number of characters required. NIST recommends at least 8; we default to 12 for stronger protection. Maximum: 128. A password of 16 or more characters that mixes three of the four kinds of character (upper case, lower case, digits, others) passes the four "must contain" rules below: WordPress's own suggested passwords are of that kind, and some have no digit.</p>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Require Uppercase Letter (A-Z)</strong>
                    <p class="aswp-desc">Password must contain at least one uppercase letter.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_require_upper"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_require_upper', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Require Lowercase Letter (a-z)</strong>
                    <p class="aswp-desc">Password must contain at least one lowercase letter.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_require_lower"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_require_lower', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Require Number (0-9)</strong>
                    <p class="aswp-desc">Password must contain at least one digit.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_require_number"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_require_number', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Require Special Character</strong>
                    <p class="aswp-desc">Password must contain at least one special character (!@#$%^&amp;* etc.). Disabled by default per NIST 800-63B guidance, which favors length over complexity.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_require_special"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_require_special', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Block Commonly Breached Passwords</strong>
                    <p class="aswp-desc">Rejects passwords found in a built-in list of about 1,500 of the most commonly breached passwords (e.g. "password", "123456", "qwerty"). No external API calls are made.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_password_block_common"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_password_block_common', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-notice aswp-notice--info">
                Password policy is enforced where a person chooses a password: <strong>Profile edits</strong> and <strong>Add New User</strong>, <strong>Password resets</strong> (wp-login.php and WooCommerce), <strong>New user registrations</strong> (including WooCommerce My Account), WooCommerce <strong>Account details</strong>, and the <strong>REST API</strong>. It does not apply to an account created during WooCommerce checkout, or to passwords that WordPress or WooCommerce generate. When enabled, a live requirements checklist and passphrase generator button are shown on user profile pages.
            </div>

        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <!-- ══ PASSPHRASE GENERATOR ══════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Passphrase Generator</h2>
            </div>
            <div class="aswp-form-body">
                <p class="aswp-desc" style="margin-bottom:12px">Generate a strong, memorable passphrase using random dictionary words. Passphrases are easier to remember than random character strings while providing equivalent or better entropy. While the policy is enforced, the passphrase is made to pass it: capital letters, a number, or extra words are added as your rules require.</p>

                <div class="aswp-form-row">
                    <label class="aswp-label">Word Count</label>
                    <input type="number" id="aswp-pp-words" name="aswp_passphrase_words" class="aswp-input aswp-input--sm aswp-setting-input" value="<?php echo esc_attr( get_option( 'aswp_passphrase_words', 4 ) ); ?>" min="3" max="8" />
                </div>

                <div class="aswp-form-row">
                    <label class="aswp-label">Separator</label>
                    <select id="aswp-pp-separator" name="aswp_passphrase_separator" class="aswp-input aswp-setting-input">
                        <?php $sep = get_option( 'aswp_passphrase_separator', '-' ); ?>
                        <option value="-" <?php selected( $sep, '-' ); ?>>Hyphen (-)</option>
                        <option value="." <?php selected( $sep, '.' ); ?>>Dot (.)</option>
                        <option value="_" <?php selected( $sep, '_' ); ?>>Underscore (_)</option>
                        <option value=" " <?php selected( $sep, ' ' ); ?>>Space</option>
                    </select>
                </div>

                <button type="button" id="aswp-generate-passphrase" class="aswp-btn aswp-btn--primary aswp-btn--full" style="margin-top:8px">
                    🎲 Generate Passphrase
                </button>

                <div id="aswp-passphrase-output" style="display:none; margin-top:12px;">
                    <div style="display:flex; align-items:center; gap:8px;">
                        <input type="text" id="aswp-passphrase-value" class="aswp-input" readonly style="font-family:monospace; font-size:14px; letter-spacing:.02em; flex:1;" />
                        <button type="button" id="aswp-copy-passphrase" class="aswp-btn aswp-btn--secondary" title="Copy to clipboard">📋</button>
                    </div>
                    <p id="aswp-passphrase-entropy" class="aswp-desc" style="margin-top:6px; font-size:.8rem;"></p>
                </div>
            </div>
        </div>

        <!-- ══ SAVE SETTINGS ═════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Save Settings</h2></div>
            <div class="aswp-form-body">
                <button class="aswp-btn aswp-btn--primary aswp-btn--full aswp-save-settings-btn">💾 Save Password Policy</button>
                <div id="settings-saved-notice" class="aswp-form-result" style="display:none; margin-top:10px;"></div>
            </div>
        </div>

        <!-- ══ CURRENT POLICY SUMMARY ════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Active Policy</h2></div>
            <div class="aswp-form-body">
                <?php $summary = \FortressWP\modules\PasswordPolicy::get_policy_summary(); ?>
                <?php if ( $summary['enabled'] ) : ?>
                    <p style="color:#00a32a; font-weight:600; margin-bottom:8px;">Policy is enforced</p>
                    <ul style="margin:0; padding-left:18px; font-size:.85rem; color:#4a5568;">
                        <?php foreach ( $summary['rules'] as $rule ) : ?>
                            <li><?php echo esc_html( $rule ); ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php else : ?>
                    <p style="color:var(--c-text-3);">Password policy is not currently enforced. Users can set any password.</p>
                <?php endif; ?>
            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

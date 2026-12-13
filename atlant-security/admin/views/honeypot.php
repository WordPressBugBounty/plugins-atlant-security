<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\Honeypot;

$enabled    = (bool) get_option( 'aswp_honeypot_enabled', false );
$trap_url   = Honeypot::get_trap_url();
$stats      = Honeypot::get_stats();
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x1f36f;</span>
            <div>
                <h1 class="aswp-page-title">Honeypot Traps</h1>
                <p class="aswp-page-sub">Deploy invisible traps that catch automated attacks and malicious bots</p>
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
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Honeypot Protection</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Honeypot Module</strong>
                        <p class="aswp-desc">Activate all honeypot traps. Individual traps can be toggled below.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_honeypot_enabled" class="aswp-setting-input" value="1"
                               <?php checked( $enabled ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── HIDDEN LINK TRAP ──────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Hidden Link Trap</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Inject Hidden Link</strong>
                        <p class="aswp-desc">Adds an invisible link to your site footer. Only bots that crawl page source will follow it. Any visitor that does is immediately blocked.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_honeypot_link_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_honeypot_link_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <?php if ( $trap_url ) : ?>
                <div class="aswp-form-row">
                    <label class="aswp-label">Current Trap URL</label>
                    <code style="font-size:.82rem;color:#718096;word-break:break-all"><?php echo esc_html( $trap_url ); ?></code>
                </div>
                <?php endif; ?>
            </div>
        </div>

        <!-- ── FAKE LOGIN DECOY ──────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Fake Login Page</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Fake Login Decoy</strong>
                        <p class="aswp-desc">Creates a fake login page at a custom URL. Bots and attackers that attempt to log in are immediately blocked.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_honeypot_fake_login" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_honeypot_fake_login', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row">
                    <label class="aswp-label">Fake Login Slug</label>
                    <input type="text"
                           name="aswp_honeypot_fake_login_slug"
                           value="<?php echo esc_attr( class_exists( '\FortressWP\SettingsSpec' ) ? \FortressWP\SettingsSpec::slug( get_option( 'aswp_honeypot_fake_login_slug', 'wp-login-secure' ) ) : get_option( 'aswp_honeypot_fake_login_slug', 'wp-login-secure' ) ); ?>"
                           class="aswp-input aswp-input--sm aswp-setting-input"
                           placeholder="wp-login-secure" />
                    <p class="aswp-desc">The fake login page will be accessible at <code><?php echo esc_html( home_url( '/' ) ); ?><strong>your-slug</strong></code>. Letters, digits and hyphens only. It cannot be empty and cannot be the address of a real page: anyone who opens it is blocked.</p>
                </div>
            </div>
        </div>

        <!-- ── FORM HONEYPOTS ────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Form Honeypots</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Comment Form Honeypot</strong>
                        <p class="aswp-desc">Adds a hidden field to comment forms. Bots that fill it are blocked, and comments submitted in under 3 seconds are flagged.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_honeypot_comments" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_honeypot_comments', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Contact Form 7 Honeypot</strong>
                        <p class="aswp-desc">Inject a honeypot field into Contact Form 7 forms automatically</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_honeypot_forms" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_honeypot_forms', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── SAVE ──────────────────────────────────────────────────────── -->
        <div style="padding:4px 0 24px">
            <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="width:100%;padding:12px 24px;font-size:.95rem">Save Honeypot Settings</button>
        </div>

        </div><!-- /col-main -->

        <!-- SIDEBAR -->
        <div class="aswp-col-side">

            <!-- ── STATS ─────────────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Trap Statistics</h2></div>
                <div class="aswp-form-body">
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;text-align:center">
                        <div>
                            <div style="font-size:1.5rem;font-weight:700;color:var(--c-danger,#c0392b)"><?php echo esc_html( number_format( (int) ( $stats['total'] ?? 0 ) ) ); ?></div>
                            <div style="font-size:.75rem;color:var(--c-text-3)">Total Caught</div>
                        </div>
                        <div>
                            <div style="font-size:1.5rem;font-weight:700;color:var(--c-warning,#e67e22)"><?php echo esc_html( number_format( (int) ( $stats['today'] ?? 0 ) ) ); ?></div>
                            <div style="font-size:.75rem;color:var(--c-text-3)">Today</div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- ── HOW IT WORKS ──────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">How It Works</h2></div>
                <div class="aswp-form-body">
                    <ul class="aswp-desc" style="padding-left:18px;list-style:disc;margin:0">
                        <li>Honeypots are traps invisible to real users</li>
                        <li>Only automated bots interact with them</li>
                        <li>Any IP that triggers a trap is instantly blocked</li>
                        <li>Whitelisted IPs are never blocked</li>
                    </ul>
                    <div class="aswp-notice aswp-notice--info" style="margin-top:12px">
                        <strong>Safe bots are protected:</strong> Googlebot, Bingbot, DuckDuckBot, social media previews, uptime monitors, and AI crawlers you've marked as "allowed" in AI Crawler settings are automatically exempted. They see a 404 instead of getting banned.
                    </div>
                    <div class="aswp-notice aswp-notice--info" style="margin-top:8px">
                        The trap addresses are not listed in <code>robots.txt</code>, because that file is public and would show attackers where the traps are. A browser that reaches a trap because another website embedded or linked it gets a plain 404 and is not blocked.
                    </div>
                </div>
            </div>

        </div><!-- /col-side -->

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

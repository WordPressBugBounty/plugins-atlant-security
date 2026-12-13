<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$db_info    = \FortressWP\GeoIP::db_info();
$enabled    = (bool) get_option( 'aswp_geoip_enabled', false );
$has_key    = ! empty( get_option( 'aswp_maxmind_license_key', '' ) );
$auto       = (bool) get_option( 'aswp_geoip_auto_update', true );
$last_up    = get_option( 'aswp_geoip_last_updated', '' );
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🌍</span>
            <div>
                <h1 class="aswp-page-title">GeoIP Database</h1>
                <p class="aswp-page-sub">Resolve visitor IP addresses to country codes using a local MaxMind GeoLite2 database</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <!-- ══ DATABASE STATUS ══════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Database Status</h2>
            <?php if ( $db_info['exists'] && $enabled ) : ?>
                <span class="aswp-badge aswp-badge--green">Active</span>
            <?php elseif ( $db_info['exists'] ) : ?>
                <span class="aswp-badge aswp-badge--yellow">Installed (disabled)</span>
            <?php else : ?>
                <span class="aswp-badge aswp-badge--gray">No Database</span>
            <?php endif; ?>
        </div>
        <div class="aswp-form-body">

            <?php if ( $db_info['exists'] ) : ?>
            <table class="aswp-info-table" style="width:100%;font-size:.9rem;margin-bottom:16px">
                <tr>
                    <td style="padding:6px 0;color:#64748b;width:140px">Database Type</td>
                    <td style="padding:6px 0;font-weight:600"><?php echo esc_html( $db_info['type'] ); ?></td>
                </tr>
                <tr>
                    <td style="padding:6px 0;color:#64748b">File Size</td>
                    <td style="padding:6px 0;font-weight:600"><?php echo esc_html( $db_info['size_h'] ); ?></td>
                </tr>
                <tr>
                    <td style="padding:6px 0;color:#64748b">Build Date</td>
                    <td style="padding:6px 0;font-weight:600"><?php echo esc_html( $db_info['build'] ?: 'Unknown' ); ?></td>
                </tr>
                <tr>
                    <td style="padding:6px 0;color:#64748b">Last Downloaded</td>
                    <td style="padding:6px 0;font-weight:600"><?php echo esc_html( $last_up ?: 'Never' ); ?></td>
                </tr>
                <tr>
                    <td style="padding:6px 0;color:#64748b">File Modified</td>
                    <td style="padding:6px 0;font-weight:600"><?php echo esc_html( $db_info['modified'] ); ?></td>
                </tr>
            </table>
            <?php else : ?>
            <div class="aswp-notice aswp-notice--warn" style="margin-bottom:16px">
                No GeoIP database installed. Enter your MaxMind license key in the <strong>Configuration</strong> section below - the <strong>Download Database</strong> button activates as soon as a key is entered. Clicking it saves the key and downloads the database automatically.
            </div>
            <?php endif; ?>

            <div style="display:flex;gap:10px;flex-wrap:wrap">
                <button type="button" id="aswp-download-geoip" class="aswp-btn aswp-btn--primary" <?php echo $has_key ? '' : 'disabled'; ?>>
                    <?php echo $db_info['exists'] ? '🔄 Update Database' : '⬇️ Download Database'; ?>
                </button>
            </div>
            <div id="aswp-geoip-download-result" class="aswp-form-result" style="display:none;margin-top:12px"></div>

        </div>
    </div>

    <!-- ══ CONFIGURATION ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Configuration</h2>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable GeoIP Lookups</strong>
                    <p class="aswp-desc">When enabled, every visitor's IP is resolved to a country code using the local MaxMind database. Country flags appear in the Visitor Log and Dashboard.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_geoip_enabled"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( $enabled ); ?>
                           <?php echo $db_info['exists'] ? '' : 'disabled'; ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">MaxMind License Key</label>
                <div style="display:flex;gap:8px;align-items:center">
                    <input type="password"
                           id="aswp-maxmind-key"
                           name="aswp_maxmind_license_key"
                           class="aswp-input aswp-setting-input"
                           value="<?php echo esc_attr( get_option( 'aswp_maxmind_license_key', '' ) ); ?>"
                           placeholder="Enter your MaxMind license key"
                           autocomplete="off"
                           style="flex:1" />
                    <button type="button" id="aswp-toggle-key-vis" class="aswp-btn aswp-btn--secondary" title="Show/Hide key" style="padding:8px 12px">👁️</button>
                </div>
                <p class="aswp-desc">
                    Free license key from MaxMind.
                    <a href="https://www.maxmind.com/en/geolite2/signup" target="_blank" rel="noopener">Create a free MaxMind account</a>,
                    sign in to your account portal, open <strong>Manage License Keys</strong> in the <strong>Account</strong> menu,
                    click <strong>Generate new license key</strong>, give it a name and click <strong>Confirm</strong>.
                    Copy the key straight away: MaxMind shows it only once.
                </p>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Auto-Update Weekly</strong>
                    <p class="aswp-desc">Automatically download the latest GeoLite2 database once per week via WordPress cron. MaxMind updates their database every Tuesday.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_geoip_auto_update"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( $auto ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-notice aswp-notice--info">
                GeoLite2 is a free product by MaxMind, available under the
                <a href="https://www.maxmind.com/en/geolite2/eula" target="_blank" rel="noopener">GeoLite2 End User License Agreement</a>.
                This product includes GeoLite2 data created by MaxMind.
            </div>

        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <!-- ══ TEST LOOKUP ══════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Test Lookup</h2>
            </div>
            <div class="aswp-form-body">
                <p class="aswp-desc" style="margin-bottom:12px">Enter an IP address to test the GeoIP database lookup.</p>

                <div class="aswp-form-row">
                    <input type="text"
                           id="aswp-geoip-test-ip"
                           class="aswp-input"
                           placeholder="e.g. 8.8.8.8"
                           <?php echo $db_info['exists'] ? '' : 'disabled'; ?> />
                </div>

                <button type="button" id="aswp-geoip-test-btn" class="aswp-btn aswp-btn--primary aswp-btn--full"
                        <?php echo $db_info['exists'] ? '' : 'disabled'; ?>>
                    🔍 Lookup
                </button>

                <div id="aswp-geoip-test-result" style="display:none;margin-top:12px;padding:14px 16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;text-align:center">
                    <span id="aswp-geoip-test-flag" style="font-size:2rem;display:block;margin-bottom:4px"></span>
                    <strong id="aswp-geoip-test-code" style="font-size:1.1rem"></strong>
                </div>
            </div>
        </div>

        <!-- ══ SAVE SETTINGS ════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Save Settings</h2></div>
            <div class="aswp-form-body">
                <button class="aswp-btn aswp-btn--primary aswp-btn--full" id="btn-save-geoip-settings">💾 Save GeoIP Settings</button>
                <div id="geoip-settings-result" class="aswp-form-result" style="display:none;margin-top:10px"></div>
            </div>
        </div>

        <!-- ══ HOW IT WORKS ═════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">How It Works</h2></div>
            <div class="aswp-form-body">
                <ul style="margin:0;padding-left:18px;font-size:.85rem;color:#4a5568">
                    <li>Database is stored locally - <strong>no external API calls</strong> per request</li>
                    <li>Lookups run in microseconds via binary tree search</li>
                    <li>Reader is lazy-loaded: zero overhead if logging is disabled</li>
                    <li>Country flags appear automatically in the Visitor Log and Dashboard</li>
                    <li>Supports both IPv4 and IPv6 addresses</li>
                </ul>
            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

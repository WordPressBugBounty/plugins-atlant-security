<?php
defined( 'ABSPATH' ) || exit;

// Helper: render a toggle row. Options described in the HardeningCatalog
// take their text from there, so every page says the same thing; a
// catalogue warning becomes a confirm before the toggle can be switched on.
function aswp_toggle( string $opt, string $label, string $desc ): void {
    $val  = get_option( $opt, false );
    $warn = '';
    if ( class_exists( '\FortressWP\HardeningCatalog' ) && isset( \FortressWP\HardeningCatalog::options()[ $opt ] ) ) {
        $meta  = \FortressWP\HardeningCatalog::get( $opt );
        $label = $meta['label'];
        $desc  = $meta['desc'];
        $warn  = \FortressWP\HardeningCatalog::warning( $opt );
    }
    ?>
    <div class="aswp-form-row aswp-form-row--toggle">
        <div>
            <strong><?php echo esc_html( $label ); ?></strong>
            <p class="aswp-desc"><?php echo esc_html( $desc ); ?></p>
        </div>
        <label class="aswp-toggle">
            <input type="checkbox"
                   name="<?php echo esc_attr( $opt ); ?>"
                   class="aswp-setting-input"
                   value="1"
                   <?php if ( '' !== $warn ) : ?>data-confirm="<?php echo esc_attr( $warn ); ?>"<?php endif; ?>
                   <?php checked( $val, true ); ?> />
            <span class="aswp-toggle__slider"></span>
        </label>
    </div>
    <?php
}

// Helper: render a number input row
function aswp_number( string $opt, string $label, string $desc, int $default, int $min = 1, int $max = 99999 ): void {
    ?>
    <div class="aswp-form-row">
        <label class="aswp-label"><?php echo esc_html( $label ); ?></label>
        <input type="number"
               name="<?php echo esc_attr( $opt ); ?>"
               value="<?php echo esc_attr( get_option( $opt, $default ) ); ?>"
               min="<?php echo esc_attr( $min ); ?>"
               max="<?php echo esc_attr( $max ); ?>"
               class="aswp-input aswp-input--sm aswp-setting-input" />
        <?php if ( $desc ) : ?>
            <p class="aswp-desc"><?php echo esc_html( $desc ); ?></p>
        <?php endif; ?>
    </div>
    <?php
}
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x2699;&#xfe0f;</span>
            <div>
                <h1 class="aswp-page-title">Settings</h1>
                <p class="aswp-page-sub">Global configuration for Atlant Security</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content" style="max-width:720px">

    <div id="settings-saved-notice" class="aswp-notice aswp-notice--success" style="display:none;">Settings saved successfully.</div>

    <!-- ── WAF ────────────────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Firewall (WAF)</h2></div>
        <div class="aswp-form-body">
            <?php aswp_toggle( 'aswp_waf_enabled', 'Enable WAF', 'Inspect incoming requests and block malicious patterns' ); ?>
            <div class="aswp-form-row">
                <label class="aswp-label">WAF Mode</label>
                <?php
                // Every mode the WAF page offers must be listed here too. A
                // mode missing from this list made the browser pre-select the
                // first option, so saving Settings silently switched Tarpit
                // sites to Block.
                $aswp_waf_mode = (string) get_option( 'aswp_waf_mode', 'log' );
                ?>
                <select name="aswp_waf_mode" class="aswp-input aswp-input--sm aswp-setting-input">
                    <option value="block"  <?php selected( $aswp_waf_mode, 'block' ); ?>>Block - immediately reject with an HTTP error</option>
                    <option value="log"    <?php selected( $aswp_waf_mode, 'log' ); ?>>Log Only - record matches without blocking</option>
                    <option value="tarpit" <?php selected( $aswp_waf_mode, 'tarpit' ); ?>>Tarpit - slow response to waste the attacker's time</option>
                </select>
                <p class="aswp-desc">Log Only records what WOULD be blocked and blocks nothing; use it for the first days on a site with unusual traffic, then switch to Block or Tarpit. The same setting is on the WAF page.</p>
            </div>
        </div>
    </div>

    <!-- ── VISITOR LOGGING ────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Visitor Logging</h2></div>
        <div class="aswp-form-body">
            <?php aswp_toggle( 'aswp_log_enabled', 'Enable Visitor Logging', 'Log all requests to your site' ); ?>
            <?php aswp_toggle( 'aswp_log_exclude_assets', 'Exclude Static Assets', 'Skip logging CSS, JS, image, and font requests' ); ?>
            <?php aswp_toggle( 'aswp_log_exclude_bots', 'Exclude Search Engine Crawlers', 'Skip logging requests from Googlebot, Bingbot, DuckDuckBot, Yandex, Baidu and Apple crawlers. Matching is by user agent, so a scanner pretending to be Googlebot is skipped too; keep this off while investigating an attack. Blocked IPs are still blocked' ); ?>
            <?php aswp_number( 'aswp_log_retention_days', 'Log Retention (days)', 'How many days to keep visitor log entries before automatic cleanup', 30, 1, 365 ); ?>
        </div>
    </div>

    <!-- ── LOGIN SECURITY ─────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Login Security</h2></div>
        <div class="aswp-form-body">
            <?php aswp_number( 'aswp_login_max_attempts', 'Max Login Attempts', 'Number of failed attempts before lockout', 5, 1, 20 ); ?>
            <?php aswp_number( 'aswp_login_lockout_1', 'Lockout 1 Duration (seconds)', 'First lockout: applied after reaching max attempts', 300, 30, 86400 ); ?>
            <?php aswp_number( 'aswp_login_lockout_2', 'Lockout 2 Duration (seconds)', 'Second lockout: applied if the user fails again after the first lockout expires', 1800, 60, 604800 ); ?>
            <?php aswp_number( 'aswp_login_lockout_3', 'Lockout 3 Duration (seconds)', 'Third lockout: applied after repeated violations (escalated)', 86400, 300, 2592000 ); ?>
        </div>
    </div>

    <!-- ── WORDPRESS HARDENING ────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">WordPress Hardening</h2></div>
        <div class="aswp-form-body">
            <?php aswp_toggle( 'aswp_block_xmlrpc',       'Disable XML-RPC',               'Refuse logins and pingbacks over XML-RPC (used for password guessing and traffic amplification)' ); ?>
            <?php aswp_toggle( 'aswp_hide_wp_version',    'Hide WordPress Version',         'Remove version from meta tags, feeds, and scripts' ); ?>
            <?php aswp_toggle( 'aswp_block_rest_users',   'Block REST API User Endpoint',   'Prevent user enumeration via /wp-json/wp/v2/users' ); ?>
            <?php aswp_toggle( 'aswp_block_author_enum',  'Block Author ID Scans',          'Send ?author=N probes to the home page instead of letting WordPress redirect them to the author archive' ); ?>
            <?php aswp_toggle( 'aswp_mask_author_slug',   'Hide Usernames in Author URLs',  'Rebuild author archive URLs from each user\'s display name, so /author/... no longer spells out the login. Archives keep working. Requires a display name different from the username' ); ?>
            <?php aswp_toggle( 'aswp_disable_file_editor','Disable Theme & Plugin Editor',  'Prevent file editing from wp-admin (sets DISALLOW_FILE_EDIT)' ); ?>
            <?php aswp_toggle( 'aswp_block_php_uploads',  'Block PHP in Uploads',           'Prevent PHP execution inside wp-content/uploads' ); ?>
            <p class="aswp-desc" style="margin:-6px 0 12px">Whether the uploads rule actually works on this server is verified on the <a href="<?php echo esc_url( admin_url( 'admin.php?page=aswp-security-hardening' ) ); ?>">Hardening</a> page.</p>
            <?php aswp_toggle( 'aswp_force_ssl_admin',    'Force SSL for Admin',            'Redirect the login page and wp-admin to HTTPS. Takes effect after you have opened wp-admin once with https:// in the address, which shows HTTPS works on this site.' ); ?>
        </div>
    </div>

    <!-- ── AUTO-UPDATES ──────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Auto-Updates</h2></div>
        <div class="aswp-form-body">
            <?php aswp_toggle( 'aswp_auto_update_plugins', 'Auto-Update Plugins', 'Automatically install plugin updates when available - keeps security patches applied promptly' ); ?>
            <?php aswp_toggle( 'aswp_auto_update_themes',  'Auto-Update Themes',  'Automatically install theme updates when available - prevents known vulnerabilities from lingering' ); ?>
        </div>
    </div>

    <!-- ── TRUSTED CLOUD PROVIDERS ─────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Trusted Cloud Providers</h2></div>
        <div class="aswp-form-body">
            <p class="aswp-desc" style="margin:0 0 12px">Cloudflare in front of the site, and search-engine crawlers that are let through the WAF, rate limiter and IP block list. A crawler is trusted only when the request comes from an address the company publishes for its own crawlers and also identifies as one; a server rented in Google Cloud or Azure is not. The address lists are built into the plugin, and each one is refreshed weekly while its switch is on.</p>
            <?php aswp_toggle( 'aswp_cloudflare_integration', 'Site is behind Cloudflare',   'Switch on when Cloudflare is in front of this site. The plugin then reads each visitor\'s address from Cloudflare\'s CF-Connecting-IP header, on requests that arrive from a Cloudflare address only, and refreshes Cloudflare\'s address list every week. With the switch on, a request from this server\'s own address is no longer trusted automatically. With it off, every visitor who comes through Cloudflare has the address of a Cloudflare server, so rate limits and lockouts hit those visitors together. Leave it off on a site that is not behind Cloudflare.' ); ?>
            <?php
            // What this page load shows about Cloudflare, and what to do
            // about it (1.1.44): nothing when the request carries no sign
            // of Cloudflare.
            if ( is_callable( [ '\FortressWP\Admin\Admin', 'cloudflare_box' ] ) ) {
                echo \FortressWP\Admin\Admin::cloudflare_box(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built from escaped parts and passed through wp_kses() there
            }
            ?>
            <?php aswp_toggle( 'aswp_google_integration',     'Trust Google\'s crawlers',     'Googlebot, AdsBot, Google\'s other crawlers and FeedFetcher, from the address lists Google publishes for them' ); ?>
            <?php aswp_toggle( 'aswp_microsoft_integration',  'Trust Bing\'s crawler',        'Bingbot and Microsoft\'s other search crawlers, from the address list Bing publishes' ); ?>
        </div>
    </div>

    <!-- ── REVERSE-PROXY HANDLING ────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Reverse-Proxy / Load-Balancer</h2></div>
        <div class="aswp-form-body">
            <p class="aswp-desc" style="margin:0 0 12px">
                If your site sits behind a reverse proxy or load balancer (Nginx in front of Apache, HAProxy, AWS ALB, Varnish) that passes the real visitor IP via <code>X-Forwarded-For</code>, list every proxy IP address or range here - one per line or comma-separated. For a proxy on the same server as WordPress that is <code>127.0.0.1</code>. The plugin walks the header from right to left, skipping the listed proxies, and uses the first address that is not a proxy as the visitor's. <strong>List only proxies of your own that set that header themselves</strong>: every address listed here is allowed to say who the visitor is, so listing anything else lets its users pass themselves off as any visitor. Leave blank if no proxy is in front of the site. With anything listed here, a request from the server's own address is no longer trusted automatically. Behind Cloudflare, leave this blank and use "Site is behind Cloudflare" above; if a load balancer of your own stands between Cloudflare and the server, list the load balancer and Cloudflare's address ranges here instead.
            </p>
            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_trust_proxy_ips">Trusted Proxy IPs</label>
                <textarea id="aswp_trust_proxy_ips"
                          name="aswp_trust_proxy_ips"
                          class="aswp-input aswp-setting-input"
                          rows="4"
                          placeholder="10.0.0.1&#10;10.0.0.2"
                          style="width:100%;font-family:monospace;font-size:.85rem"><?php echo esc_textarea( (string) get_option( 'aswp_trust_proxy_ips', '' ) ); ?></textarea>
                <p class="aswp-desc">Newline or comma-separated: addresses, or ranges such as <code>10.0.0.0/24</code>. An entry that is not an address or a range is ignored. Empty = no <code>X-Forwarded-For</code> header is believed.</p>
            </div>
        </div>
    </div>

    <!-- ── NOTIFICATIONS ──────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Notifications</h2></div>
        <div class="aswp-form-body">
            <div class="aswp-form-row">
                <label class="aswp-label">Alert Email</label>
                <input type="email"
                       name="aswp_notify_email"
                       value="<?php echo esc_attr( get_option( 'aswp_notify_email', get_option( 'admin_email' ) ) ); ?>"
                       class="aswp-input aswp-setting-input"
                       placeholder="admin@example.com" />
                <p class="aswp-desc">Security alerts and the daily digest are sent to this address</p>
            </div>
        </div>
    </div>

    <!-- ── DATA MANAGEMENT ────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Data Management</h2></div>
        <div class="aswp-form-body">
            <?php aswp_toggle( 'aswp_delete_data_on_uninstall', 'Delete Data on Uninstall', 'When enabled, deleting the plugin will permanently remove all settings, visitor logs, blocked IPs, and database tables. Keep this OFF if you update by deleting and reinstalling.' ); ?>
            <p class="aswp-desc" style="color:var(--c-red-text, #c0392b);margin-top:-8px;"><strong>Warning:</strong> Only enable this if you truly want to remove all plugin data when deleting.</p>
        </div>
    </div>

    <!-- ── SAVE ───────────────────────────────────────────────────────────── -->
    <div style="padding:4px 0 24px">
        <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="width:100%;padding:12px 24px;font-size:.95rem">Save Settings</button>
    </div>

    </div><!-- /.aswp-page-content -->

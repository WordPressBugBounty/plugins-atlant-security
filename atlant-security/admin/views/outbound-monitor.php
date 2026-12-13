<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\OutboundMonitor;

$allowlist = OutboundMonitor::get_allowlist();
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">📡</span>
            <div>
                <h1 class="aswp-page-title">Outbound HTTP Monitor</h1>
                <p class="aswp-page-sub">SSRF prevention and outbound request tracking</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <!-- ══ MONITOR SETTINGS ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Monitor Settings</h2>
            <span class="aswp-badge <?php echo get_option( 'aswp_outbound_monitor_enabled', true ) ? 'aswp-badge--green' : 'aswp-badge--gray'; ?>">
                <?php echo get_option( 'aswp_outbound_monitor_enabled', true ) ? 'Active' : 'Disabled'; ?>
            </span>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Outbound Monitoring</strong>
                    <p class="aswp-desc">Intercepts all outbound HTTP requests made via the WordPress HTTP API and logs or blocks them based on your rules.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_outbound_monitor_enabled"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_outbound_monitor_enabled', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Mode</label>
                <select name="aswp_outbound_mode" class="aswp-input aswp-setting-input">
                    <option value="log" <?php selected( get_option( 'aswp_outbound_mode', 'log' ), 'log' ); ?>>Log Only</option>
                    <option value="enforce" <?php selected( get_option( 'aswp_outbound_mode', 'log' ), 'enforce' ); ?>>Enforce (Block unauthorized)</option>
                </select>
                <p class="aswp-desc"><strong>Log Only</strong> records every outbound request and does not enforce the domain allowlist: a request to a domain that is not on the list is recorded and sent. <strong>Enforce</strong> blocks requests to domains that are not on the allowlist. The block on private and internal addresses (the switch below) works in both modes.</p>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Block Private/Internal IPs</strong>
                    <p class="aswp-desc">Blocks outbound requests that resolve to private IP ranges (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and the cloud metadata endpoint (169.254.169.254), including redirects that lead there. This works in Log Only mode as well as in Enforce mode. If your site uses a service on the local network (a search server, a cache purge address), add it to the Domain Allowlist below with its port, for example <code>search.internal:9200</code> or <code>10.0.0.5:6379</code>, and save: a service listed that way is not blocked.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_outbound_block_private"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_outbound_block_private', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-notice aswp-notice--warn">
                <strong>Caution:</strong> Enforce mode may break plugins that make outbound requests to domains not on the allowlist. Enable in Log Only mode first to review all outbound traffic before switching to Enforce.
            </div>

        </div>
    </div>

    <!-- ══ DOMAIN ALLOWLIST ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Domain Allowlist</h2>
            <span class="aswp-badge aswp-badge--blue"><?php echo count( $allowlist ); ?> domains</span>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row">
                <label class="aswp-label">Allowed Domains</label>
                <textarea id="outbound-allowlist"
                          class="aswp-input aswp-setting-input"
                          rows="12"
                          placeholder="api.wordpress.org&#10;*.example.com"
                          style="font-family:monospace; font-size:.85rem;"><?php echo esc_textarea( implode( "\n", $allowlist ) ); ?></textarea>
                <p class="aswp-desc">One domain per line. Domains use <code>fnmatch</code> patterns. Use <code>*.example.com</code> for wildcard subdomains. Your site domain is always allowed automatically.</p>
                <p class="aswp-desc">To allow a service on the local network, add it with its port, for example <code>search.internal:9200</code> or <code>10.0.0.5:6379</code>. Only an entry written as <code>host:port</code> lifts the block on private addresses, and only for that host and that port: a name without a port, a pattern such as <code>*.internal</code> or a bare IP address does not. Link-local and cloud metadata addresses (169.254.x.x) stay blocked whatever is listed.</p>
            </div>

            <div style="margin-top:8px;">
                <button class="aswp-btn aswp-btn--primary" id="btn-save-allowlist">Save Allowlist</button>
                <div id="allowlist-result" class="aswp-form-result" style="display:none; margin-top:10px;"></div>
            </div>

        </div>
    </div>

    <!-- ══ RECENT OUTBOUND REQUESTS ════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Recent Outbound Requests</h2>
        </div>
        <div class="aswp-table-wrapper">
            <table class="aswp-table" id="outbound-log-table">
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>URL</th>
                        <th>Method</th>
                        <th>Caller</th>
                        <th>Status</th>
                        <th>Time</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td colspan="6" class="aswp-empty-cell">Loading...</td>
                    </tr>
                </tbody>
            </table>
        </div>
        <p class="aswp-desc" style="padding:0 16px 16px;">Showing last 50 requests. Full log available via AJAX.</p>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">SSRF Protection</h2></div>
            <div class="aswp-form-body">
                <p class="aswp-desc" style="margin-bottom:10px;">
                    <strong>Server-Side Request Forgery (SSRF)</strong> is an attack where a malicious plugin or theme forces your server to make HTTP requests to internal or restricted endpoints.
                </p>
                <p class="aswp-desc" style="margin-bottom:8px;">In both modes the outbound monitor blocks requests to:</p>
                <ul style="margin:0 0 0 16px; padding:0; font-size:.82rem; color:#4a5568; line-height:1.6;">
                    <li>Private IP ranges (10.x, 172.16.x, 192.168.x)</li>
                    <li>Localhost and loopback (127.0.0.1, ::1)</li>
                    <li>Cloud metadata endpoints (169.254.169.254)</li>
                    <li>Link-local addresses (169.254.x.x)</li>
                </ul>
                <p class="aswp-desc" style="margin:8px 0 0;">In Enforce mode it also blocks external domains that are not on the allowlist. Your own site, WordPress.org, the services this plugin itself uses and the local services you listed with their port are always allowed. Safe Mode (<code>ASWP_SAFE_MODE</code> in wp-config.php) switches all blocking off.</p>
            </div>
        </div>

        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Quick Stats</h2></div>
            <div style="padding:20px; display:flex; gap:16px; justify-content:space-around; text-align:center;">
                <div>
                    <div style="font-size:2rem; font-weight:800; color:#2d3748;" id="outbound-stat-total">--</div>
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase;">Total Requests</div>
                </div>
                <div>
                    <div style="font-size:2rem; font-weight:800; color:#c0392b;" id="outbound-stat-blocked">--</div>
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase;">Blocked</div>
                </div>
            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

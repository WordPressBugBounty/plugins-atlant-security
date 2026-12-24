<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;
$my_ip    = \FortressWP\Whitelist::my_ip();
$wl_items = \FortressWP\Whitelist::get_all();
$is_my_ip_whitelisted = false;
foreach ( $wl_items as $w ) {
    if ( ! empty( $w->covers_me ) ) { $is_my_ip_whitelisted = true; break; }
}
?>

    <!-- PAGE HEADER -->
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">✅</span>
            <div>
                <h1 class="aswp-page-title">IP Whitelist</h1>
                <p class="aswp-page-sub">Whitelisted IPs bypass <strong>all</strong> security checks - WAF, rate limiting, brute-force lockouts, and IP blocks.</p>
            </div>
        </div>
    </div>

    <!-- CONTENT AREA -->
    <div class="aswp-page-content">

    <!-- MY IP BANNER -->
    <div class="aswp-my-ip-banner <?php echo $is_my_ip_whitelisted ? 'aswp-my-ip-banner--safe' : 'aswp-my-ip-banner--warn'; ?>">
        <div class="aswp-my-ip-banner__left">
            <span class="aswp-my-ip-banner__icon"><?php echo $is_my_ip_whitelisted ? '✅' : '⚠️'; ?></span>
            <div>
                <strong>Your current IP:</strong>
                <code class="aswp-ip-code"><?php echo esc_html( $my_ip ); ?></code>
                <?php if ( $is_my_ip_whitelisted ) : ?>
                    <span class="aswp-badge aswp-badge--green" style="margin-left:8px">Whitelisted - you will never be locked out</span>
                <?php else : ?>
                    <span class="aswp-badge aswp-badge--orange" style="margin-left:8px">Not whitelisted - you could be locked out by security rules</span>
                <?php endif; ?>
            </div>
        </div>
        <?php if ( ! $is_my_ip_whitelisted ) : ?>
            <button class="aswp-btn aswp-btn--primary" id="btn-whitelist-my-ip">
                ✅ Whitelist My IP Now
            </button>
        <?php else : ?>
            <span class="aswp-text-safe">🔒 You're protected from lockouts</span>
        <?php endif; ?>
    </div>

    <div class="aswp-main-grid aswp-main-grid--70-30">

        <!-- WHITELIST TABLE -->
        <div class="aswp-col-main">
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">
                        Whitelisted IPs
                        <span class="aswp-badge aswp-badge--green" id="wl-count-badge"><?php echo count( $wl_items ); ?></span>
                    </h2>
                    <div class="aswp-panel__actions">
                        <input type="text" id="wl-search" class="aswp-search-input" placeholder="Filter by IP or label…" style="width:200px" />
                    </div>
                </div>

                <div class="aswp-table-wrapper">
                    <table class="aswp-table" id="whitelist-table">
                        <thead>
                            <tr>
                                <th>IP Address / Range</th>
                                <th>Label / Note</th>
                                <th>Added</th>
                                <th>Added By</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody id="whitelist-tbody">
                            <?php if ( empty( $wl_items ) ) : ?>
                                <tr id="wl-empty-row">
                                    <td colspan="5" class="aswp-empty-cell">
                                        No whitelisted IPs yet. Add your admin IP above to prevent lockouts.
                                    </td>
                                </tr>
                            <?php else : ?>
                                <?php foreach ( $wl_items as $w ) :
                                    $added_by = $w->created_by ? get_userdata( $w->created_by ) : null;
                                    $is_me    = ! empty( $w->covers_me ); // the address, or a range that holds it
                                ?>
                                    <tr class="wl-row" data-ip="<?php echo esc_attr( $w->value ); ?>" data-label="<?php echo esc_attr( strtolower( $w->label ) ); ?>">
                                        <td>
                                            <code class="aswp-ip-code"><?php echo esc_html( $w->value ); ?></code>
                                            <?php if ( $is_me ) : ?>
                                                <span class="aswp-badge aswp-badge--blue" style="margin-left:6px">You</span>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <span class="wl-label-text" data-id="<?php echo esc_attr( $w->id ); ?>">
                                                <?php echo $w->label ? esc_html( $w->label ) : '<em style="color:var(--c-text-3)">No label</em>'; ?>
                                            </span>
                                        </td>
                                        <td class="aswp-date-text"><?php echo esc_html( \FortressWP\Time::display( $w->created_at, 'M j, Y H:i' ) ); ?></td>
                                        <td><?php echo $added_by ? esc_html( $added_by->display_name ) : '<em style="color:var(--c-text-3)">System</em>'; ?></td>
                                        <td>
                                            <?php if ( $is_me ) : ?>
                                                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-remove-wl-btn" data-id="<?php echo esc_attr( $w->id ); ?>" data-ip="<?php echo esc_attr( $w->value ); ?>" data-me="1" style="border-color:#c0392b;color:#c0392b">
                                                    ⚠ Remove (locks you out!)
                                                </button>
                                            <?php else : ?>
                                                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-remove-wl-btn" data-id="<?php echo esc_attr( $w->id ); ?>" data-ip="<?php echo esc_attr( $w->value ); ?>">
                                                    ✕ Remove
                                                </button>
                                            <?php endif; ?>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <!-- What whitelist bypass means -->
                <div class="aswp-wl-info-bar">
                    <span class="aswp-wl-info-item">✅ Bypasses WAF rules</span>
                    <span class="aswp-wl-info-item">✅ Bypasses rate limiting</span>
                    <span class="aswp-wl-info-item">✅ Bypasses brute-force lockout</span>
                    <span class="aswp-wl-info-item">✅ Bypasses IP block list</span>
                    <span class="aswp-wl-info-item">✅ Bypasses bot detection</span>
                </div>
                <div style="padding:0 18px 14px">
                    <?php require __DIR__ . '/_lockout-help.php'; ?>
                </div>
            </div>
        </div>

        <!-- SIDEBAR: Add IP Form -->
        <div class="aswp-col-side">

            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Add IP to Whitelist</h2>
                </div>
                <div class="aswp-form-body">

                    <!-- Quick: my IP -->
                    <div class="aswp-my-ip-quick">
                        <p class="aswp-label">Your IP</p>
                        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
                            <code class="aswp-ip-code"><?php echo esc_html( $my_ip ); ?></code>
                            <button class="aswp-btn aswp-btn--sm aswp-btn--primary" id="btn-quick-whitelist-my-ip"
                                <?php echo $is_my_ip_whitelisted ? 'disabled' : ''; ?>>
                                <?php echo $is_my_ip_whitelisted ? '✅ Already safe' : '+ Add mine'; ?>
                            </button>
                        </div>
                        <p class="aswp-desc">Always add your own IP first to prevent accidental lockouts.</p>
                    </div>

                    <hr class="aswp-divider" />

                    <!-- Manual add -->
                    <div class="aswp-form-row">
                        <label class="aswp-label">IP Address or Range <span style="color:#c0392b">*</span></label>
                        <input type="text" id="wl-add-ip" class="aswp-input" placeholder="e.g. 203.0.113.42 or 203.0.113.0/24" autocomplete="off" />
                        <p class="aswp-desc">A range (CIDR, IPv4 or IPv6, such as 203.0.113.0/24 or 2001:db8::/48) exempts every address in it. A cloud provider's, CDN's, VPN's or AI platform's range is shared by all its users: anyone who sends requests through that service skips the firewall and login protection too. The widest allowed is /8 for IPv4 and /32 for IPv6.</p>
                    </div>
                    <div class="aswp-form-row">
                        <label class="aswp-label">Label / Note</label>
                        <input type="text" id="wl-add-label" class="aswp-input" placeholder="e.g. Office IP, Monitoring server…" />
                    </div>

                    <button class="aswp-btn aswp-btn--primary aswp-btn--full" id="btn-add-to-whitelist">
                        ✅ Add to Whitelist
                    </button>
                    <div id="wl-add-result" class="aswp-form-result" style="display:none;"></div>
                </div>
            </div>

            <!-- Common use cases -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">When to Whitelist</h2>
                </div>
                <div class="aswp-form-body" style="padding:12px 20px;">
                    <ul class="aswp-wl-tips">
                        <li>🏢 <strong>Your office IP</strong> - prevent admin lockouts</li>
                        <li>🔍 <strong>SEO crawlers</strong> - Screaming Frog, Ahrefs</li>
                        <li>📈 <strong>Uptime monitors</strong> - UptimeRobot, Pingdom</li>
                        <li>🚀 <strong>Deployment servers</strong> - CI/CD pipelines</li>
                        <li>💳 <strong>Payment gateways</strong> - IPs calling your webhooks</li>
                        <li>🔒 <strong>Security scanners</strong> - your own pen-test tool</li>
                    </ul>
                    <div class="aswp-notice aswp-notice--info" style="margin-top:12px;font-size:.8rem;">
                        ⚠️ Only whitelist IPs you fully trust. Whitelisted IPs have <strong>zero</strong> security restrictions.
                    </div>
                </div>
            </div>

        </div>
    </div>

    </div><!-- /.aswp-page-content -->

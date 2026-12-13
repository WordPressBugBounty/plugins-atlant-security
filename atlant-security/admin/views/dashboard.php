<?php defined( 'ABSPATH' ) || exit; ?>

    <!-- ── PAGE HEADER ────────────────────────────────────────────────── -->
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🛡️</span>
            <div>
                <h1 class="aswp-page-title">Security Dashboard</h1>
                <p class="aswp-page-sub">Real-time protection overview for <?php echo esc_html( get_bloginfo('name') ); ?></p>
            </div>
        </div>
        <div class="aswp-page-header__right">
            <span class="aswp-live-badge" id="aswp-live-badge">
                <span class="aswp-pulse"></span> LIVE
            </span>
            <span class="aswp-last-updated">Updated: <span id="aswp-last-update-time">-</span></span>
        </div>
    </div>

    <!-- ── CONTENT AREA ──────────────────────────────────────────────── -->
    <div class="aswp-page-content">

    <?php if ( isset( $_GET['setup'] ) && 'complete' === $_GET['setup'] ) : // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display-only acknowledgement after the wizard ?>
    <div class="aswp-notice aswp-notice--success" style="margin-bottom:16px">
        <strong>Setup complete.</strong> The strip below shows what is protecting the site right now; each item links to its settings.
    </div>
    <?php elseif ( ! get_option( 'aswp_setup_complete' ) && ! get_user_meta( get_current_user_id(), 'aswp_dismiss_setup_notice', true ) ) : ?>
    <div class="aswp-notice aswp-notice--info" id="aswp-setup-nudge" style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap">
        <span>New here? The <a href="<?php echo esc_url( admin_url( 'admin.php?page=aswp-security-setup' ) ); ?>"><strong>Setup Wizard</strong></a> walks through the recommended settings in about two minutes - including whitelisting your own IP so you can never lock yourself out.</span>
        <button type="button" class="aswp-btn aswp-btn--ghost aswp-btn--sm" id="aswp-dismiss-setup-nudge">Dismiss</button>
    </div>
    <?php endif; ?>

    <!-- ── PROTECTION STATUS ──────────────────────────────────────────── -->
    <?php
    // What is actually switched on. A fresh install runs the WAF in Log
    // Only mode, and this screen used to show traffic charts and nothing
    // that said "nothing is being blocked".
    global $wpdb;
    $aswp_waf_on    = (bool) get_option( 'aswp_waf_enabled', true );
    $aswp_waf_mode  = (string) get_option( 'aswp_waf_mode', 'log' );
    $aswp_twofa     = (bool) get_option( 'aswp_twofa_enabled', false );
    $aswp_roles_raw = get_option( 'aswp_twofa_required_roles', 'administrator' );
    $aswp_roles     = is_array( $aswp_roles_raw ) ? $aswp_roles_raw : array_filter( array_map( 'trim', explode( ',', (string) $aswp_roles_raw ) ) );
    $aswp_hdr_on    = (bool) get_option( 'aswp_headers_enabled', true );
    $aswp_hdr_grade = $aswp_hdr_on && class_exists( '\FortressWP\modules\SecurityHeaders' ) ? \FortressWP\modules\SecurityHeaders::compute_grade() : '';
    $aswp_audit_run = (string) get_option( 'aswp_vulnaudit_last_run', '' );
    $aswp_audit_sum = (array) get_option( 'aswp_vulnaudit_summary', [] );
    $aswp_audit_grd = (string) ( $aswp_audit_sum['grade'] ?? '' );
    $aswp_geoip_db  = class_exists( '\FortressWP\GeoIP' ) && \FortressWP\GeoIP::db_exists();
    $aswp_ug        = class_exists( '\FortressWP\modules\UploadsGuard' ) ? \FortressWP\modules\UploadsGuard::cached_status() : null;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- live count for display
    $aswp_locked_now = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_login_attempts WHERE locked_until > %s", current_time( 'mysql' ) ) );

    $aswp_items = [];
    $aswp_items[] = [
        'label' => 'Firewall',
        'state' => ! $aswp_waf_on ? 'off' : ( 'log' === $aswp_waf_mode ? 'warn' : 'on' ),
        'value' => ! $aswp_waf_on ? 'Off' : ( 'log' === $aswp_waf_mode ? 'Log only: blocks nothing' : ( 'tarpit' === $aswp_waf_mode ? 'Tarpit' : 'Blocking' ) ),
        'url'   => admin_url( 'admin.php?page=aswp-security-waf' ),
        'action' => $aswp_waf_on && 'log' === $aswp_waf_mode
            ? '<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-toggle-setting" data-option="aswp_waf_mode" data-value="block" data-reload="1" data-confirm="' . esc_attr( "Switch the firewall to Block mode?\n\nRequests that match a rule are rejected instead of only recorded. Check the WAF page's Top Triggered list first: if a rule has been matching your own forms or plugins, those would start failing. Whitelisted IPs are never blocked, and Safe Mode (ASWP_SAFE_MODE in wp-config.php) pauses everything if you get stuck." ) . '">Switch to Block</button>'
            : '',
    ];
    $aswp_items[] = [
        'label' => 'Login lockouts',
        'state' => 'on',
        'value' => $aswp_locked_now ? $aswp_locked_now . ' IP' . ( 1 === $aswp_locked_now ? '' : 's' ) . ' locked out now' : 'Active, nobody locked out',
        'url'   => admin_url( 'admin.php?page=aswp-security-login' ),
    ];
    $aswp_items[] = [
        'label' => 'Two-factor',
        'state' => $aswp_twofa ? 'on' : 'warn',
        'value' => $aswp_twofa ? 'Required for ' . implode( ', ', $aswp_roles ) : 'Optional for everyone',
        'url'   => admin_url( 'admin.php?page=aswp-security-2fa' ),
    ];
    $aswp_items[] = [
        'label' => 'Rate limits',
        'state' => get_option( 'aswp_rate_limit_enabled', true ) ? 'on' : 'off',
        'value' => get_option( 'aswp_rate_limit_enabled', true ) ? 'Active' : 'Off',
        'url'   => admin_url( 'admin.php?page=aswp-security-waf#aswp-rate-limits' ),
    ];
    $aswp_items[] = [
        'label' => 'Visitor log',
        'state' => get_option( 'aswp_log_enabled', true ) ? 'on' : 'off',
        'value' => get_option( 'aswp_log_enabled', true ) ? 'Recording, ' . (int) get_option( 'aswp_log_retention_days', 30 ) . '-day retention' : 'Off: nothing below is being recorded',
        'url'   => admin_url( 'admin.php?page=aswp-security-settings' ),
    ];
    $aswp_items[] = [
        'label' => 'Security headers',
        'state' => ! $aswp_hdr_on ? 'off' : ( in_array( $aswp_hdr_grade, [ 'A', 'B' ], true ) ? 'on' : 'warn' ),
        'value' => $aswp_hdr_on ? 'Grade ' . $aswp_hdr_grade : 'Off',
        'url'   => admin_url( 'admin.php?page=aswp-security-headers' ),
    ];
    $aswp_items[] = [
        'label' => 'Vulnerability audit',
        'state' => '' !== $aswp_audit_run && in_array( $aswp_audit_grd, [ 'A', 'B' ], true ) ? 'on' : 'warn',
        'value' => '' !== $aswp_audit_run
            ? 'Grade ' . ( '' !== $aswp_audit_grd ? $aswp_audit_grd : '-' ) . ', run ' . human_time_diff( \FortressWP\Time::to_ts( $aswp_audit_run ), time() ) . ' ago'
            : 'Never run',
        'url'   => admin_url( 'admin.php?page=aswp-security-vuln-audit' ),
    ];
    $aswp_items[] = [
        'label' => 'PHP in uploads',
        'state' => null === $aswp_ug ? 'warn' : ( 'protected' === $aswp_ug['verdict'] ? 'on' : ( 'unverified' === $aswp_ug['verdict'] ? 'warn' : 'off' ) ),
        'value' => null === $aswp_ug ? 'Not yet verified' : ( 'protected' === $aswp_ug['verdict'] ? 'Blocked, verified' : ( 'unverified' === $aswp_ug['verdict'] ? 'Rules in place, unverified' : 'Executes' ) ),
        'url'   => admin_url( 'admin.php?page=aswp-security-hardening' ),
    ];
    $aswp_items[] = [
        'label' => 'GeoIP',
        'state' => $aswp_geoip_db ? 'on' : 'off',
        'value' => $aswp_geoip_db ? 'Database installed' : 'No database: countries are blank',
        'url'   => admin_url( 'admin.php?page=aswp-security-geoip' ),
    ];
    ?>
    <div class="aswp-status-strip" id="aswp-status-strip">
        <?php foreach ( $aswp_items as $aswp_item ) : ?>
            <div class="aswp-status-item aswp-status-item--<?php echo esc_attr( $aswp_item['state'] ); ?>">
                <a class="aswp-status-item__link" href="<?php echo esc_url( $aswp_item['url'] ); ?>">
                    <span class="aswp-status-item__dot"></span>
                    <span class="aswp-status-item__text">
                        <span class="aswp-status-item__label"><?php echo esc_html( $aswp_item['label'] ); ?></span>
                        <span class="aswp-status-item__value"><?php echo esc_html( $aswp_item['value'] ); ?></span>
                    </span>
                </a>
                <?php if ( ! empty( $aswp_item['action'] ) ) : ?>
                    <?php echo wp_kses( $aswp_item['action'], [ 'button' => [ 'type' => [], 'class' => [], 'data-option' => [], 'data-value' => [], 'data-reload' => [], 'data-confirm' => [] ] ] ); ?>
                <?php endif; ?>
            </div>
        <?php endforeach; ?>
    </div>

    <!-- ── STAT CARDS ─────────────────────────────────────────────────── -->
    <div class="aswp-stat-cards" id="aswp-stat-cards">
        <div class="aswp-stat-card aswp-stat-card--green">
            <div class="aswp-stat-card__icon">👁️</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number" id="stat-live-now">-</div>
                <div class="aswp-stat-card__label">Online Now</div>
                <div class="aswp-stat-card__sub">last 5 minutes</div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--blue">
            <div class="aswp-stat-card__icon">📊</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number" id="stat-total-24h">-</div>
                <div class="aswp-stat-card__label">Requests (24h)</div>
                <div class="aswp-stat-card__sub" id="stat-unique-ips">- unique IPs</div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--orange">
            <div class="aswp-stat-card__icon">🤖</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number" id="stat-bots-24h">-</div>
                <div class="aswp-stat-card__label">Bots (24h)</div>
                <div class="aswp-stat-card__sub" id="stat-bot-pct">-% of traffic</div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--red">
            <div class="aswp-stat-card__icon">🚫</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number" id="stat-blocked-24h">-</div>
                <div class="aswp-stat-card__label">Blocked (24h)</div>
                <div class="aswp-stat-card__sub" id="stat-total-blocked">- IPs on block list</div>
            </div>
        </div>
    </div>

    <!-- ── MAIN GRID ──────────────────────────────────────────────────── -->
    <div class="aswp-main-grid">

        <!-- LEFT COLUMN -->
        <div class="aswp-col-main">

            <!-- LIVE VISITORS TABLE -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">
                        <span class="aswp-pulse aswp-pulse--sm"></span>
                        Live Visitors
                        <span class="aswp-badge aswp-badge--green" id="live-count-badge">0</span>
                    </h2>
                    <div class="aswp-panel__actions">
                        <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-refresh-live">↻ Refresh</button>
                    </div>
                </div>
                <div class="aswp-table-wrapper">
                    <table class="aswp-table aswp-table--live" id="live-visitors-table">
                        <thead>
                            <tr>
                                <th class="col-ip">IP</th>
                                <th class="col-country"></th>
                                <th class="col-ua">Browser</th>
                                <th class="col-page">Page</th>
                                <th class="col-lastseen">Seen</th>
                                <th class="col-type">Type</th>
                                <th class="col-actions">Actions</th>
                            </tr>
                        </thead>
                        <tbody id="live-visitors-tbody">
                            <tr class="aswp-loading-row">
                                <td colspan="7" class="aswp-loading-cell">
                                    <div class="aswp-spinner"></div> Loading live visitors…
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- TRAFFIC CHART -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Traffic - Last 24 Hours</h2>
                    <div class="aswp-panel__actions">
                        <select id="chart-metric" class="aswp-select-sm">
                            <option value="total">All Traffic</option>
                            <option value="bots">Bots Only</option>
                            <option value="blocked">Blocked Only</option>
                        </select>
                    </div>
                </div>
                <div class="aswp-chart-wrap">
                    <canvas id="traffic-chart" height="120"></canvas>
                </div>
            </div>

        </div>

        <!-- RIGHT COLUMN -->
        <div class="aswp-col-side">

            <!-- TOP IPs -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Top IPs (24h)</h2>
                    <a href="<?php echo esc_url( admin_url( 'admin.php?page=aswp-security-visitor-log' ) ); ?>" class="aswp-link-sm">View all →</a>
                </div>
                <div id="top-ips-list" class="aswp-ip-list">
                    <div class="aswp-skeleton-list"></div>
                </div>
            </div>

            <!-- TOP PAGES -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Top Pages (24h)</h2>
                </div>
                <div id="top-pages-list" class="aswp-page-list">
                    <div class="aswp-skeleton-list"></div>
                </div>
            </div>

            <!-- BROWSER BREAKDOWN -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Browsers / Bots</h2>
                </div>
                <canvas id="browser-chart" height="160" style="padding:12px"></canvas>
            </div>

        </div>
    </div>

    </div><!-- /.aswp-page-content -->

<?php require_once __DIR__ . '/_modals.php'; ?>

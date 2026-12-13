<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$waf_enabled  = (bool) get_option( 'aswp_waf_enabled', true );
$waf_mode     = get_option( 'aswp_waf_mode', 'log' );
$autoblock    = (bool) get_option( 'aswp_waf_autoblock', true );
$block_dur    = (int) get_option( 'aswp_auto_block_duration', 3600 );
$resp_code    = (int) get_option( 'aswp_block_response_code', 403 );
$wl_logged_in = (bool) get_option( 'aswp_waf_whitelist_logged_in', false );
$disabled     = (array) get_option( 'aswp_waf_disabled_rules', [] );

// Get all rules + recent stats
$rules = \FortressWP\modules\WAF::get_rules();
$top   = \FortressWP\modules\WAF::get_top_triggered_rules( 20 );

// Index top triggered by rule_id for easy lookup
$hits_by_rule = [];
foreach ( $top as $row ) {
    $hits_by_rule[ $row->rule_id ] = $row;
}

// Group rules by category
$cats = [
    'sqli'    => [ 'label' => 'SQL Injection',             'icon' => '💉', 'rules' => [] ],
    'xss'     => [ 'label' => 'Cross-Site Scripting (XSS)','icon' => '🔓', 'rules' => [] ],
    'lfi'     => [ 'label' => 'File Inclusion / Traversal', 'icon' => '📂', 'rules' => [] ],
    'rce'     => [ 'label' => 'Remote Code Execution',     'icon' => '💀', 'rules' => [] ],
    'deser'   => [ 'label' => 'Object Injection',          'icon' => '🧬', 'rules' => [] ],
    'ssrf'    => [ 'label' => 'SSRF',                      'icon' => '🌐', 'rules' => [] ],
    'wp'      => [ 'label' => 'WordPress-Specific',        'icon' => '🔧', 'rules' => [] ],
    'scanner' => [ 'label' => 'Scanner Detection',         'icon' => '🔍', 'rules' => [] ],
];
foreach ( $rules as $rule ) {
    $cat = $rule['cat'] ?? 'wp';
    if ( isset( $cats[ $cat ] ) ) {
        $cats[ $cat ]['rules'][] = $rule;
    }
}

// Count stats
$total_rules   = count( $rules );
$enabled_rules = $total_rules - count( $disabled );
$total_blocks  = 0;
$total_logged  = 0; // matches in Log Only mode: let through, not blocked
foreach ( $top as $row ) {
    $total_blocks += (int) $row->blocked;
    $total_logged += (int) $row->hits - (int) $row->blocked;
}

// Severity helpers
if ( ! function_exists( 'aswp_sev_badge' ) ) {
    function aswp_sev_badge( int $sev ): string {
        if ( $sev >= 9 ) return '<span class="aswp-badge aswp-badge--red">CRITICAL</span>';
        if ( $sev >= 7 ) return '<span class="aswp-badge aswp-badge--orange">HIGH</span>';
        if ( $sev >= 5 ) return '<span class="aswp-badge aswp-badge--blue">MEDIUM</span>';
        return '<span class="aswp-badge aswp-badge--gray">LOW</span>';
    }
}
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🛡️</span>
            <div>
                <h1 class="aswp-page-title">Web Application Firewall</h1>
                <p class="aswp-page-sub">Inspect, filter, and block malicious requests before they reach WordPress</p>
            </div>
        </div>
        <div class="aswp-page-header__right">
            <?php if ( $waf_enabled ) : ?>
                <span class="aswp-badge aswp-badge--green" style="font-size:11px;padding:4px 12px">WAF Active</span>
            <?php else : ?>
                <span class="aswp-badge aswp-badge--gray" style="font-size:11px;padding:4px 12px">WAF Disabled</span>
            <?php endif; ?>
            <span class="aswp-badge aswp-badge--blue" style="font-size:11px;padding:4px 12px">
                Mode: <?php echo esc_html( ucfirst( $waf_mode ) ); ?>
            </span>
        </div>
    </div>

    <!-- ── STAT CARDS ─────────────────────────────────────────────────────── -->
    <div class="aswp-stat-cards">
        <div class="aswp-stat-card aswp-stat-card--blue">
            <div class="aswp-stat-card__icon">🛡️</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number"><?php echo esc_html( $total_rules ); ?></div>
                <div class="aswp-stat-card__label">Total Rules</div>
                <div class="aswp-stat-card__sub">8 categories</div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--green">
            <div class="aswp-stat-card__icon">✅</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number"><?php echo esc_html( $enabled_rules ); ?></div>
                <div class="aswp-stat-card__label">Enabled Rules</div>
                <div class="aswp-stat-card__sub"><?php echo $total_rules === $enabled_rules ? esc_html( 'all active' ) : esc_html( count( $disabled ) . ' disabled' ); ?></div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--red">
            <div class="aswp-stat-card__icon">🚫</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number"><?php echo esc_html( number_format_i18n( $total_blocks ) ); ?></div>
                <div class="aswp-stat-card__label">Blocks (7 days)</div>
                <div class="aswp-stat-card__sub"><?php echo esc_html( $total_logged > 0 ? sprintf( '+ %s matched in Log Only', number_format_i18n( $total_logged ) ) : 'requests stopped by a rule' ); ?></div>
            </div>
        </div>
        <div class="aswp-stat-card aswp-stat-card--orange">
            <div class="aswp-stat-card__icon">⚡</div>
            <div class="aswp-stat-card__data">
                <div class="aswp-stat-card__number"><?php echo esc_html( ucfirst( $waf_mode ) ); ?></div>
                <div class="aswp-stat-card__label">Response Mode</div>
                <div class="aswp-stat-card__sub"><?php echo esc_html( $waf_mode === 'block' ? 'rejecting threats' : 'monitoring only' ); ?></div>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <!-- ══ CONFIGURATION ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Configuration</h2>
        </div>
        <div class="aswp-form-body">
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable WAF</strong>
                    <p class="aswp-desc">Inspect incoming requests and match malicious patterns. Logged-in administrators always bypass WAF on admin pages. Runs at WordPress init with priority 0.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_waf_enabled"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( $waf_enabled ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Response Mode</label>
                <select name="aswp_waf_mode" class="aswp-input aswp-setting-input" style="max-width:360px">
                    <option value="block"  <?php selected( $waf_mode, 'block' ); ?>>Block - Immediately reject with HTTP error</option>
                    <option value="log"    <?php selected( $waf_mode, 'log' ); ?>>Log Only - Record matches without blocking</option>
                    <option value="tarpit" <?php selected( $waf_mode, 'tarpit' ); ?>>Tarpit - Slow response to waste attacker time</option>
                </select>
                <p class="aswp-desc">Use "Log Only" when first enabling the WAF to identify false positives before enforcing blocks.</p>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Block Response Code</label>
                <select name="aswp_block_response_code" class="aswp-input aswp-setting-input" style="max-width:360px">
                    <option value="403" <?php selected( $resp_code, 403 ); ?>>403 Forbidden (standard)</option>
                    <option value="406" <?php selected( $resp_code, 406 ); ?>>406 Not Acceptable</option>
                    <option value="444" <?php selected( $resp_code, 444 ); ?>>444 No Response (drop connection)</option>
                    <option value="503" <?php selected( $resp_code, 503 ); ?>>503 Service Unavailable</option>
                </select>
                <p class="aswp-desc">HTTP status code returned when a request is blocked. 403 is the standard choice.</p>
            </div>
        </div>
    </div>

    <!-- ══ AUTO-BLOCKING ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Auto-Blocking</h2>
        </div>
        <div class="aswp-form-body">
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Auto-Block Attackers</strong>
                    <p class="aswp-desc">Automatically block IP addresses that trigger high-severity rules (severity 8+). Blocked IPs are added to the block list.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_waf_autoblock"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( $autoblock ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Auto-Block Duration (seconds)</label>
                <input type="number"
                       name="aswp_auto_block_duration"
                       class="aswp-input aswp-setting-input"
                       value="<?php echo esc_attr( $block_dur ); ?>"
                       min="60"
                       max="2592000"
                       style="max-width:200px" />
                <p class="aswp-desc">
                    How long auto-blocked IPs stay banned.
                    Common values: 3600 (1h), 86400 (24h), 604800 (7d).
                    Current: <strong><?php
                    if ( $block_dur >= 86400 ) echo esc_html( round( $block_dur / 86400, 1 ) . ' day(s)' );
                    elseif ( $block_dur >= 3600 ) echo esc_html( round( $block_dur / 3600, 1 ) . ' hour(s)' );
                    else echo esc_html( $block_dur . ' seconds' );
                    ?></strong>
                </p>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Whitelist Logged-In Users</strong>
                    <p class="aswp-desc">Skip WAF inspection for all logged-in users during AJAX requests. Admin users on safe content-editing paths are always whitelisted.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_waf_whitelist_logged_in"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( $wl_logged_in ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>
        </div>
    </div>

    <!-- ══ RATE LIMITS ══════════════════════════════════════════════════ -->
    <?php
    // The limiter has run with these numbers since 1.0 without a single
    // control in the UI; crawlers hitting feeds or sitemaps got a 429 and the
    // admin had no switch, no numbers and no record (the events were logged
    // in a table no page showed).
    $aswp_rl_on       = (bool) get_option( 'aswp_rate_limit_enabled', true );
    $aswp_rl_defaults = class_exists( '\FortressWP\modules\RateLimiter' ) ? \FortressWP\modules\RateLimiter::get_defaults() : [];
    $aswp_rl_labels   = [
        'frontend'     => [ 'Front-end page views',      'Every GET outside wp-admin, per visitor IP. Admin pages and admin-ajax are never limited.' ],
        'login'        => [ 'Login form submissions',    'POSTs to wp-login.php by visitors who are not logged in. Password guessing is handled by the lockout ladder; this only caps the raw submission rate.' ],
        'search'       => [ 'Site search',               'Requests with ?s= - search is the most expensive page on most sites.' ],
        'feed'         => [ 'RSS / Atom feeds',          'Feed readers and aggregators poll these; raise it if a service you want keeps getting 429s.' ],
        'sitemap'      => [ 'XML sitemaps',              'Search engines read the index and then every part of it; the limit only stops a runaway client.' ],
        'rest'         => [ 'REST API, logged in',       'The block editor and admin screens use this heavily; keep it generous.' ],
        'rest_unauth'  => [ 'REST API, not logged in',   'Public /wp-json/ calls from headless front ends, apps and scrapers.' ],
        'woo_checkout' => [ 'WooCommerce order placement', 'Only the order POST is counted (card-testing defence); page loads and cart refreshes are not.' ],
        'xmlrpc'       => [ 'XML-RPC',                   'Jetpack and the mobile apps need a few per minute; brute-force tools need hundreds.' ],
    ];
    global $wpdb;
    $aswp_rl_cutoff = wp_date( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- 24h counts for display
    $aswp_rl_hits = $wpdb->get_results( $wpdb->prepare(
        "SELECT rule_id, COUNT(*) AS hits FROM {$wpdb->prefix}aswp_events WHERE event_type = 'rate_limited' AND created_at >= %s GROUP BY rule_id",
        $aswp_rl_cutoff
    ), OBJECT_K );
    $aswp_rl_total = 0;
    foreach ( (array) $aswp_rl_hits as $aswp_rl_row ) { $aswp_rl_total += (int) $aswp_rl_row->hits; }
    ?>
    <div class="aswp-panel" id="aswp-rate-limits">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Rate Limits</h2>
            <span class="aswp-badge <?php echo $aswp_rl_total ? 'aswp-badge--orange' : 'aswp-badge--gray'; ?>"><?php echo esc_html( number_format_i18n( $aswp_rl_total ) . ( 1 === $aswp_rl_total ? ' request' : ' requests' ) ); ?> throttled in 24h</span>
        </div>
        <div class="aswp-form-body">
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable rate limiting</strong>
                    <p class="aswp-desc">Counts requests per visitor IP in a sliding window and answers HTTP 429 ("Too Many Requests", with a Retry-After header) above the limit. Whitelisted IPs are never limited. Throttled requests appear in the Visitor Log with status 429.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_rate_limit_enabled" class="aswp-setting-input" value="1" <?php checked( $aswp_rl_on ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>
            <div class="aswp-table-wrapper" style="margin-top:8px">
                <table class="aswp-table aswp-table--compact">
                    <thead><tr><th>Request type</th><th style="width:110px">Max requests</th><th style="width:120px">Per (seconds)</th><th style="width:90px">429s (24h)</th></tr></thead>
                    <tbody>
                    <?php foreach ( $aswp_rl_defaults as $aswp_cat => [ $aswp_def_max, $aswp_def_win ] ) :
                        // What the limiter applies, not the raw option: a stored
                        // value it replaces (the old 5-per-hour sitemap limit)
                        // would otherwise be shown while another is in force.
                        $aswp_eff = is_callable( [ '\FortressWP\modules\RateLimiter', 'effective_limits' ] ) ? \FortressWP\modules\RateLimiter::effective_limits( $aswp_cat ) : null;
                        $aswp_max = is_array( $aswp_eff ) ? (int) $aswp_eff[0] : ( (int) get_option( "aswp_rate_{$aswp_cat}_max", 0 ) ?: $aswp_def_max );
                        $aswp_win = is_array( $aswp_eff ) ? (int) $aswp_eff[1] : ( (int) get_option( "aswp_rate_{$aswp_cat}_window", 0 ) ?: $aswp_def_win );
                        $aswp_n   = isset( $aswp_rl_hits[ 'ratelimit_' . $aswp_cat ] ) ? (int) $aswp_rl_hits[ 'ratelimit_' . $aswp_cat ]->hits : 0;
                        [ $aswp_lbl, $aswp_help ] = $aswp_rl_labels[ $aswp_cat ] ?? [ $aswp_cat, '' ];
                    ?>
                        <tr>
                            <td><strong><?php echo esc_html( $aswp_lbl ); ?></strong><br><small class="aswp-text-muted"><?php echo esc_html( $aswp_help ); ?></small></td>
                            <td><input type="number" min="1" max="100000" name="aswp_rate_<?php echo esc_attr( $aswp_cat ); ?>_max" class="aswp-input aswp-input--sm aswp-setting-input aswp-rl-input" data-default="<?php echo esc_attr( $aswp_def_max ); ?>" value="<?php echo esc_attr( $aswp_max ); ?>" style="width:90px" /></td>
                            <td><input type="number" min="1" max="86400" name="aswp_rate_<?php echo esc_attr( $aswp_cat ); ?>_window" class="aswp-input aswp-input--sm aswp-setting-input aswp-rl-input" data-default="<?php echo esc_attr( $aswp_def_win ); ?>" value="<?php echo esc_attr( $aswp_win ); ?>" style="width:90px" /></td>
                            <td><span class="aswp-badge <?php echo $aswp_n ? 'aswp-badge--orange' : 'aswp-badge--gray'; ?>"><?php echo esc_html( number_format_i18n( $aswp_n ) ); ?></span></td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <p class="aswp-desc" style="margin-top:10px">
                Saved with the WAF settings below. <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-rl-defaults">Reset to defaults</button>
                If a service you rely on is being throttled, whitelist its IP or raise the matching limit; the 429 column tells you which one.
            </p>
        </div>
    </div>

    <!-- ══ RULE SET ═════════════════════════════════════════════════════ -->
    <div class="aswp-panel" id="waf-rules-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Rule Set - <?php echo esc_html( $total_rules ); ?> Rules</h2>
            <div class="aswp-panel__actions">
                <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-waf-expand-all">Expand All</button>
                <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-waf-collapse-all">Collapse All</button>
            </div>
        </div>
        <div style="padding:0">
            <?php foreach ( $cats as $cat_id => $cat ) :
                if ( empty( $cat['rules'] ) ) continue;
                $cat_count    = count( $cat['rules'] );
                $cat_disabled = 0;
                foreach ( $cat['rules'] as $r ) {
                    if ( in_array( $r['id'], $disabled, true ) ) $cat_disabled++;
                }
            ?>
            <div class="aswp-waf-category" data-cat="<?php echo esc_attr( $cat_id ); ?>">
                <button type="button" class="aswp-waf-category__header" aria-expanded="false">
                    <span class="aswp-waf-category__icon"><?php echo esc_html( $cat['icon'] ); ?></span>
                    <span class="aswp-waf-category__label"><?php echo esc_html( $cat['label'] ); ?></span>
                    <span class="aswp-badge aswp-badge--gray"><?php echo esc_html( $cat_count ); ?> rules</span>
                    <?php if ( $cat_disabled > 0 ) : ?>
                        <span class="aswp-badge aswp-badge--orange"><?php echo esc_html( $cat_disabled ); ?> disabled</span>
                    <?php endif; ?>
                    <span class="aswp-waf-category__chevron">&#8250;</span>
                </button>
                <div class="aswp-waf-category__body" style="display:none">
                    <table class="aswp-table aswp-waf-rules-table">
                        <thead>
                            <tr>
                                <th style="width:50px">On</th>
                                <th>Rule</th>
                                <th style="width:80px">Severity</th>
                                <th style="width:90px">Inspects</th>
                                <th style="width:100px">Hits (7d)</th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ( $cat['rules'] as $rule ) :
                            $is_disabled = in_array( $rule['id'], $disabled, true );
                            $hit_info    = $hits_by_rule[ $rule['id'] ] ?? null;
                            $fields_str  = implode( ', ', $rule['fields'] );
                        ?>
                            <tr class="<?php echo esc_attr( $is_disabled ? 'aswp-waf-rule--disabled' : '' ); ?>">
                                <td>
                                    <label class="aswp-toggle" style="margin:0">
                                        <input type="checkbox"
                                               class="aswp-waf-rule-toggle"
                                               data-rule="<?php echo esc_attr( $rule['id'] ); ?>"
                                               <?php checked( ! $is_disabled ); ?> />
                                        <span class="aswp-toggle__slider"></span>
                                    </label>
                                </td>
                                <td>
                                    <div style="font-weight:600;color:var(--c-text);font-size:12.5px;margin-bottom:2px"><?php echo esc_html( $rule['name'] ); ?></div>
                                    <code style="font-size:10.5px;color:var(--c-text-4);font-family:var(--mono)"><?php echo esc_html( $rule['id'] ); ?></code>
                                </td>
                                <td><?php echo aswp_sev_badge( $rule['sev'] ); // phpcs:ignore WordPress.Security.EscapeOutput -- returns hardcoded HTML badges ?></td>
                                <td><span style="font-size:11px;color:var(--c-text-3);font-family:var(--mono)"><?php echo esc_html( $fields_str ); ?></span></td>
                                <td>
                                    <?php if ( $hit_info ) : ?>
                                        <span style="font-weight:600;color:var(--c-red-text);font-variant-numeric:tabular-nums"><?php echo esc_html( number_format( (int) $hit_info->hits ) ); ?></span>
                                        <br><span style="font-size:10px;color:var(--c-text-4)">last: <?php echo esc_html( human_time_diff( \FortressWP\Time::to_ts( $hit_info->last_hit ) ) ); ?> ago</span>
                                    <?php else : ?>
                                        <span style="color:var(--c-text-4)">0</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
            <?php endforeach; ?>
        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <!-- ══ SAVE SETTINGS ════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Save Settings</h2></div>
            <div class="aswp-form-body">
                <button class="aswp-btn aswp-btn--primary aswp-btn--full" id="btn-save-waf-settings">💾 Save WAF Settings</button>
                <div id="waf-settings-result" class="aswp-form-result" style="display:none;margin-top:10px"></div>
            </div>
        </div>

        <!-- ══ TOP TRIGGERED RULES ══════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Top Triggered (7d)</h2>
            </div>
            <div style="padding:0">
                <?php if ( empty( $top ) ) : ?>
                    <div class="aswp-empty-panel">No WAF triggers in the last 7 days.</div>
                <?php else : ?>
                    <?php foreach ( array_slice( $top, 0, 8 ) as $row ) :
                        $rule_name = $row->rule_id;
                        foreach ( $rules as $r ) {
                            if ( $r['id'] === $row->rule_id ) { $rule_name = $r['name']; break; }
                        }
                    ?>
                    <div class="aswp-ip-list__item">
                        <div style="flex:1;min-width:0">
                            <div style="font-size:12px;font-weight:600;color:var(--c-text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap"><?php echo esc_html( $rule_name ); ?></div>
                            <?php $aswp_logged_only = (int) $row->hits - (int) $row->blocked; ?>
                            <div style="font-size:10.5px;color:var(--c-text-4);font-family:var(--mono)"><?php echo esc_html( human_time_diff( \FortressWP\Time::to_ts( $row->last_hit ) ) . ' ago' . ( $aswp_logged_only > 0 ? ' · ' . number_format_i18n( $aswp_logged_only ) . ' log only' : '' ) ); ?></div>
                        </div>
                        <span class="aswp-ip-list__count" style="color:var(--c-red-text);font-weight:700"><?php echo esc_html( number_format( (int) $row->hits ) ); ?></span>
                    </div>
                    <?php endforeach; ?>
                <?php endif; ?>
            </div>
        </div>

        <!-- ══ HOW IT WORKS ═════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">How It Works</h2></div>
            <div class="aswp-form-body">
                <ul style="margin:0;padding-left:18px;font-size:.85rem;color:var(--c-text-3);line-height:1.65">
                    <li>WAF hooks into <code>init</code> at priority <strong>0</strong> - before the page renders and before other plugins handle the request (WordPress core and plugin files are already loaded at this point)</li>
                    <li>All request fields are <strong>double-decoded</strong> to catch encoding bypasses</li>
                    <li><strong>Logged-in admins</strong> bypass WAF on all admin pages - no self-lockout risk</li>
                    <li>Whitelisted IPs are automatically skipped</li>
                    <li>High-severity matches (8+) trigger <strong>auto-blocking</strong> when enabled</li>
                    <li>Starts in <strong>Log Only</strong> mode - switch to Block after reviewing for false positives</li>
                    <li>Individual rules can be toggled without affecting the rest</li>
                </ul>
            </div>
        </div>

        <!-- ══ INSPECTED FIELDS ═════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Inspected Fields</h2></div>
            <div class="aswp-form-body">
                <table style="width:100%;font-size:12px;border-collapse:collapse">
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3);width:70px"><code>get</code></td>
                        <td style="padding:6px 0">GET query parameters</td>
                    </tr>
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>post</code></td>
                        <td style="padding:6px 0">POST form data + JSON body</td>
                    </tr>
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>cookie</code></td>
                        <td style="padding:6px 0">All cookies</td>
                    </tr>
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>path</code></td>
                        <td style="padding:6px 0">URL path (before query string)</td>
                    </tr>
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>ua</code></td>
                        <td style="padding:6px 0">User-Agent header</td>
                    </tr>
                    <tr style="border-bottom:1px solid var(--c-border)">
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>referer</code></td>
                        <td style="padding:6px 0">Referer header</td>
                    </tr>
                    <tr>
                        <td style="padding:6px 0;color:var(--c-text-3)"><code>body</code></td>
                        <td style="padding:6px 0">Raw request body (first 8KB)</td>
                    </tr>
                </table>
            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

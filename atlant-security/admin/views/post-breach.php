<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\PostBreach;

$lockdown_active    = (bool) get_option( 'aswp_lockdown_active' );
// Ends a forced reset that has no flagged account left. On a multisite network
// the last user may have set the new password on another site, which cannot
// see this site's option.
PostBreach::settle_reset();
$force_reset_active = (bool) get_option( 'aswp_force_pw_reset_active' );
// A reset started before 1.1.43 (the option holds 1, newer ones hold 2) still
// lets users set the new password with the old one, on their profile page.
$force_reset_legacy = $force_reset_active && 2 !== (int) get_option( 'aswp_force_pw_reset_active' );
// On a multisite network some actions are for network administrators only.
$network_only_note  = 'Only a network administrator (super admin) can run this on a multisite network.';
$actions            = PostBreach::get_action_definitions();
$plugins_backed_up = (bool) get_option( 'aswp_disabled_plugins_backup' );
$keys_rotated_at   = get_option( 'aswp_keys_rotated_at', null );
$last_report       = get_option( 'aswp_last_report', [] );
$admin_count       = count( get_users( [ 'role' => 'administrator', 'fields' => 'ID' ] ) );

global $wpdb;
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
$waf_blocks  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_blocked_ips" );
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
$blocked_ips = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}aswp_blocked_ips WHERE permanent = 1 OR blocked_until IS NULL OR blocked_until > %s", current_time( 'mysql' ) ) );
?>

    <!-- ── THREAT STATUS STRIP ─────────────────────────────────────────── -->
    <div class="aw-breach-threat-strip <?php echo $lockdown_active ? 'aw-breach-threat-strip--critical' : 'aw-breach-threat-strip--clear'; ?>">
        <div class="aw-breach-threat-strip__left">
            <?php if ( $lockdown_active ) : ?>
                <span class="aswp-pulse" style="background:#fff"></span>
                <span>⚠ SITE LOCKDOWN ACTIVE - Visitor access blocked</span>
                <?php
                // Always-visible disable control. Previously the only "Lift
                // Lockdown" button lived inside the Critical Actions grid
                // section, which is skipped entirely when its action list is
                // empty - and because "Activate Lockdown" (the sole critical
                // action) is hidden while lockdown is active, that section
                // collapsed and the unlock button disappeared, leaving NO way
                // to disable lockdown from the plugin. This button is rendered
                // independently of the grid so it can never vanish. It is
                // wired to the existing #btn-unlock-site JS handler.
                ?>
                <button type="button" id="btn-unlock-site"
                        class="aswp-btn aswp-btn--sm aswp-btn--success"
                        style="margin-left:14px">
                    ✓ Lift Lockdown Now
                </button>
            <?php else : ?>
                <span class="aswp-pulse"></span>
                <span>System operational - No active lockdown</span>
            <?php endif; ?>
        </div>
        <div class="aw-breach-threat-strip__right">
            <div class="aw-breach-strip-stat">
                <span style="opacity:.7">Admins:</span>
                <strong><?php echo esc_html( $admin_count ); ?></strong>
            </div>
            <div class="aw-breach-strip-stat">
                <span style="opacity:.7">Blocked IPs:</span>
                <strong><?php echo esc_html( $blocked_ips ); ?></strong>
            </div>
            <?php if ( $keys_rotated_at ) : ?>
            <div class="aw-breach-strip-stat">
                <span style="opacity:.7">Keys Rotated:</span>
                <strong><?php echo esc_html( \FortressWP\Time::ago( $keys_rotated_at ) ); ?></strong>
            </div>
            <?php endif; ?>
        </div>
    </div>

    <?php if ( $force_reset_active ) : ?>
    <!-- ── FORCED PASSWORD RESET STATUS ─────────────────────────────────── -->
    <?php
    // Always-visible off-switch for "Force Password Reset for All Users".
    // The flag otherwise only self-clears when the last flagged user resets,
    // so a single abandoned account could pin every admin to profile.php with
    // no way to call it off. Wired to the #btn-clear-force-reset handler.
    ?>
    <div class="aw-breach-threat-strip aw-breach-threat-strip--critical" style="margin-top:10px">
        <div class="aw-breach-threat-strip__left">
            <span class="aswp-pulse" style="background:#fff"></span>
            <span>⚠ FORCED PASSWORD RESET ACTIVE - all users must set a new password</span>
            <button type="button" id="btn-clear-force-reset"
                    class="aswp-btn aswp-btn--sm aswp-btn--success"
                    style="margin-left:14px">
                ✓ Cancel Forced Reset
            </button>
        </div>
    </div>
    <?php if ( $force_reset_legacy && ! PostBreach::runs_on_main_site() ) : ?>
    <div class="aswp-notice aswp-notice--warn" style="margin-top:10px">
        This reset works the older way: users are sent to their profile page after logging in and set the new password there. The stricter reset, through the emailed link only, is not used here because on this network the plugin is not active on the main site, which is where WordPress handles password-reset links. Activate the plugin for the whole network or on the main site and run "Force Reset for All Users" again to get it.
    </div>
    <?php elseif ( $force_reset_legacy ) : ?>
    <div class="aswp-notice aswp-notice--warn" style="margin-top:10px">
        This reset was started before version 1.1.43 and works as it did then: users are sent to their profile page after logging in and can set the new password with the old one. Run "Force Reset for All Users" below again for the stricter reset, in which the old password no longer opens the account and the new one is set through the emailed reset link.
    </div>
    <?php endif; ?>
    <?php endif; ?>

    <!-- ── HERO ───────────────────────────────────────────────────────── -->
    <div class="aw-breach-hero">
        <div class="aw-breach-hero__inner">
            <div>
                <h1 class="aw-breach-hero__title">Post-Breach Command Center</h1>
                <p class="aw-breach-hero__sub">
                    Structured incident response toolkit. Execute containment, cleanup, and recovery actions below.
                    Every action is logged to the audit trail.
                </p>
                <div class="aw-breach-hero__pills">
                    <span class="aw-breach-hero-pill aw-breach-hero-pill--blue">
                        <span>🛡️</span> <?php echo esc_html( $admin_count ); ?> Admin <?php echo $admin_count === 1 ? 'Account' : 'Accounts'; ?>
                    </span>
                    <span class="aw-breach-hero-pill aw-breach-hero-pill--<?php echo $blocked_ips > 0 ? 'red' : 'green'; ?>">
                        <span>🚫</span> <?php echo esc_html( $blocked_ips ); ?> Blocked IPs
                    </span>
                    <?php if ( $keys_rotated_at ) : ?>
                    <span class="aw-breach-hero-pill aw-breach-hero-pill--green">
                        <span>🔑</span> Keys Rotated
                    </span>
                    <?php else : ?>
                    <span class="aw-breach-hero-pill aw-breach-hero-pill--amber">
                        <span>🔑</span> Keys Not Rotated
                    </span>
                    <?php endif; ?>
                    <?php if ( $lockdown_active ) : ?>
                    <span class="aw-breach-hero-pill aw-breach-hero-pill--red">
                        <span class="aswp-pulse aswp-pulse--sm" style="background:var(--aw-red-l)"></span>
                        Lockdown Active
                    </span>
                    <?php endif; ?>
                </div>
            </div>

        </div>
    </div>

    <!-- ── CONTENT AREA ────────────────────────────────────────────────── -->
    <div class="aswp-page-content">

    <!-- ── RESPONSE ORDER GUIDE ────────────────────────────────────────── -->
    <div>
        <div class="aswp-breach-guide">
            <div class="aswp-breach-guide__title">📋 Recommended Response Order</div>
            <div class="aswp-breach-guide__steps">
                <?php
                $steps = [
                    'Audit Admins', 'Terminate Sessions', 'Rotate Keys', 'Lockdown Site',
                    'Reinstall Files', 'Force Password Reset', 'Generate Report'
                ];
                foreach ( $steps as $i => $step ) : ?>
                    <div class="aswp-breach-step" id="guide-step-<?php echo esc_attr( $i + 1 ); ?>">
                        <span class="aswp-breach-step__num"><?php echo esc_html( $i + 1 ); ?></span>
                        <span><?php echo esc_html( $step ); ?></span>
                    </div>
                    <?php if ( $i < count($steps)-1 ) : ?>
                        <span class="aswp-breach-step__arrow">›</span>
                    <?php endif;
                endforeach; ?>
            </div>
        </div>
    </div>

    <!-- ── GLOBAL RESULT BANNER ────────────────────────────────────────── -->
    <div id="breach-result-banner" class="aswp-breach-result" style="display:none; margin-top: 16px;" role="status"></div>

    <?php
    // ── QUARANTINED FILES ───────────────────────────────────────────────
    // Files the malware scanner (removed in 1.1.49) moved out of the site.
    // Shown only while there are some, so a false positive can be put back.
    $aswp_quarantined = class_exists( '\FortressWP\Quarantine' ) ? \FortressWP\Quarantine::entries() : [];
    if ( $aswp_quarantined ) :
        $aswp_can_restore = \FortressWP\Quarantine::can_handle_files();
        ?>
    <div class="aswp-panel" id="aswp-quarantine-panel" style="margin-top:16px">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Quarantined Files</h2>
        </div>
        <div class="aswp-form-body">
            <p class="aswp-desc">The malware scanner, removed in version 1.1.49, moved these files to <code>wp-content/aswp-quarantine/</code>. If one was a false positive that a plugin or theme needs, put it back here. The others can stay where they are: they are stored as text files that cannot run, and uninstalling the plugin deletes them.</p>
            <div class="aswp-table-wrapper">
                <table class="aswp-table">
                    <thead><tr><th>Original location</th><th>Quarantined</th><th></th></tr></thead>
                    <tbody>
                    <?php foreach ( $aswp_quarantined as $aswp_q ) : ?>
                        <tr>
                            <td><code style="word-break:break-all"><?php echo esc_html( $aswp_q['file'] ); ?></code></td>
                            <td><?php echo esc_html( $aswp_q['at'] ? wp_date( 'Y-m-d H:i', $aswp_q['at'] ) : '-' ); ?></td>
                            <td>
                                <?php if ( $aswp_can_restore ) : ?>
                                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-restore-q-btn" data-name="<?php echo esc_attr( $aswp_q['name'] ); ?>">Restore</button>
                                <?php else : ?>
                                    <span class="aswp-text-muted">Network administrator only</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <?php
    // ── WHERE YOU LEFT OFF ──────────────────────────────────────────────
    // Terminate Sessions, Force Password Reset and Rotate Keys all log the
    // admin out. Their results (and the report and admin audit run before
    // them) used to live only in the browser tab, so they were gone after
    // logging back in. Everything below is read from what the actions saved.
    $aswp_admin_audit  = get_option( 'aswp_admin_audit', [] );
    $aswp_admin_audit  = is_array( $aswp_admin_audit ) ? $aswp_admin_audit : [];
    $aswp_pending_keys = PostBreach::pending_keys_snippet();
    $aswp_has_report   = is_array( $last_report ) && ! empty( $last_report['data'] );
    $aswp_report_url   = add_query_arg( [ 'action' => 'aswp_download_incident_report', 'nonce' => wp_create_nonce( 'aswp_nonce' ) ], admin_url( 'admin-ajax.php' ) );
    ?>
    <?php if ( '' !== $aswp_pending_keys ) : ?>
    <div class="aw-result-panel" style="margin-top:16px;border-color:var(--c-red-border)">
        <div class="aw-result-panel__header">
            <span>🔑</span>
            <h2 class="aw-result-panel__title">Key rotation is not finished: paste these into wp-config.php</h2>
        </div>
        <div class="aw-result-panel__body">
            <p class="aswp-desc">wp-config.php could not be written automatically. Replace the eight existing <code>define( 'AUTH_KEY', ... )</code> to <code>define( 'NONCE_SALT', ... )</code> lines with these, then save the file. Until you do, the old keys stay in force. Only you see this box, and it disappears 15 minutes after the rotation or as soon as you confirm below.</p>
            <textarea class="aswp-code-block" id="keys-snippet-pending" readonly rows="9" aria-label="New secret keys"><?php echo esc_textarea( $aswp_pending_keys ); ?></textarea>
            <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aw-mt-8 aswp-copy-btn" data-copy-target="#keys-snippet-pending">📋 Copy keys</button>
            <?php if ( PostBreach::can_run( 'forget_rotated_keys' ) ) : ?>
            <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--primary aw-mt-8 aswp-breach-action-btn" data-action="forget_rotated_keys" data-confirm="Have you saved these keys in wp-config.php? The plugin will delete its copy.">I've pasted them - delete the plugin's copy</button>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>

    <?php if ( $aswp_has_report || ! empty( $aswp_admin_audit['at'] ) ) : ?>
    <div class="aswp-panel" style="margin-top:16px">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Earlier results</h2></div>
        <div class="aswp-form-body">
            <?php if ( $aswp_has_report ) : ?>
            <div class="aswp-form-row" style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
                <span><strong>Incident report</strong> generated <?php echo esc_html( \FortressWP\Time::ago( (string) ( $last_report['generated'] ?? '' ) ) ); ?></span>
                <a class="aswp-btn aswp-btn--sm aswp-btn--primary" href="<?php echo esc_url( $aswp_report_url ); ?>">⬇ Download JSON</a>
                <span class="aswp-desc">Generate a new one at the end of the clean-up so it shows the final state.</span>
            </div>
            <?php endif; ?>
            <?php if ( ! empty( $aswp_admin_audit['at'] ) ) :
                $aswp_flagged = (array) ( $aswp_admin_audit['results'] ?? [] ); ?>
            <div class="aswp-form-row">
                <strong>Admin account audit</strong> run <?php echo esc_html( \FortressWP\Time::ago( (string) $aswp_admin_audit['at'] ) ); ?>:
                <?php if ( ! $aswp_flagged ) : ?>
                    all <?php echo esc_html( (int) ( $aswp_admin_audit['total'] ?? 0 ) ); ?> administrator accounts passed.
                <?php else : ?>
                    <?php echo esc_html( count( $aswp_flagged ) ); ?> of <?php echo esc_html( (int) ( $aswp_admin_audit['total'] ?? 0 ) ); ?> flagged.
                    <ul style="margin:8px 0 0 18px">
                        <?php foreach ( $aswp_flagged as $aswp_u ) : ?>
                            <li>
                                <a href="<?php echo esc_url( admin_url( 'user-edit.php?user_id=' . (int) ( $aswp_u['id'] ?? 0 ) ) ); ?>"><code><?php echo esc_html( (string) ( $aswp_u['login'] ?? '' ) ); ?></code></a>
                                <?php echo esc_html( (string) ( $aswp_u['email'] ?? '' ) ); ?>:
                                <?php echo esc_html( implode( '; ', array_map( 'strval', (array) ( $aswp_u['flags'] ?? [] ) ) ) ); ?>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>

    <?php if ( $plugins_backed_up ) : ?>
    <div style="padding-top: 12px;">
        <div class="aswp-notice aswp-notice--warn aswp-notice--icon">
            <span>📦</span>
            <div>
                <strong>Plugin deactivation backup found.</strong>
                Plugins were previously disabled by Atlant Security.
                <?php if ( PostBreach::can_run( 'restore_plugins' ) ) : ?>
                <button class="aswp-btn aswp-btn--sm aswp-btn--amber aswp-breach-action-btn"
                        data-action="restore_plugins"
                        data-confirm="Re-enable all previously deactivated plugins?"
                        style="margin-left:12px">
                    Restore All Plugins
                </button>
                <?php else : ?>
                <?php echo esc_html( $network_only_note ); ?>
                <?php endif; ?>
            </div>
        </div>
    </div>
    <?php endif; ?>

    <!-- ── ACTION CARDS GRID ───────────────────────────────────────────── -->
    <?php
    // Group actions by severity
    $grouped = [ 'critical' => [], 'high' => [], 'medium' => [], 'low' => [] ];
    foreach ( $actions as $action ) {
        $is_lockdown = $action['id'] === 'lockdown_site';
        $is_unlock   = $action['id'] === 'unlock_site';
        if ( $is_lockdown && $lockdown_active )  continue;
        if ( $is_unlock  && ! $lockdown_active ) continue;
        $sev = $action['severity'] ?? 'low';
        if ( ! isset( $grouped[$sev] ) ) $sev = 'low';
        $grouped[$sev][] = $action;
    }

    $section_labels = [
        'critical' => [ 'label' => '⚠ Critical Actions', 'sub' => 'Execute these first' ],
        'high'     => [ 'label' => '🔶 High Priority',   'sub' => '' ],
        'medium'   => [ 'label' => '🔷 Medium Priority', 'sub' => '' ],
        'low'      => [ 'label' => '⬜ Standard Actions', 'sub' => '' ],
    ];
    foreach ( $grouped as $sev => $acts ) :
        if ( empty( $acts ) ) continue;
        $sinfo = $section_labels[$sev];
    ?>
    <div class="aw-grid-section">
        <h2><?php echo wp_kses( $sinfo['label'], [] ); ?><?php if($sinfo['sub']): ?> <span style="font-weight:400;text-transform:none;letter-spacing:0;font-size:.7rem;color:var(--aw-text-muted)"><?php echo esc_html($sinfo['sub']);?></span><?php endif; ?></h2>
    </div>
    <div class="aswp-breach-grid">
        <?php foreach ( $acts as $action ) :
            $btn_class = in_array( $action['severity'], ['critical','high'], true ) ? 'aswp-btn--danger' : 'aswp-btn--primary';
        ?>
        <div class="aswp-breach-card aswp-breach-card--<?php echo esc_attr($action['severity']); ?>"
             id="breach-card-<?php echo esc_attr($action['id']); ?>">
            <div class="aswp-breach-card__header">
                <div class="aswp-breach-card__icon"><?php echo esc_html( $action['icon'] ); ?></div>
                <div>
                    <h3 class="aswp-breach-card__title"><?php echo esc_html($action['title']); ?></h3>
                    <span class="aswp-badge aswp-badge--<?php echo esc_attr( match($action['severity']){ 'critical'=>'red','high'=>'orange','medium'=>'blue',default=>'gray' } ); ?>">
                        <?php echo esc_html( strtoupper($action['severity']) ); ?>
                    </span>
                </div>
            </div>
            <p class="aswp-breach-card__desc"><?php echo esc_html($action['desc']); ?></p>
            <div class="aswp-breach-card__footer">
                <?php if ( PostBreach::can_run( $action['id'] ) ) : ?>
                <button class="aswp-btn aswp-btn--sm <?php echo esc_attr( $btn_class ); ?> aswp-breach-action-btn"
                        data-action="<?php echo esc_attr($action['id']); ?>"
                        data-confirm="<?php echo esc_attr($action['confirm'] ?? ''); ?>">
                    <?php echo esc_html($action['btn']); ?>
                </button>
                <?php else : ?>
                <button class="aswp-btn aswp-btn--sm <?php echo esc_attr( $btn_class ); ?>" type="button" disabled>
                    <?php echo esc_html($action['btn']); ?>
                </button>
                <p class="aswp-desc" style="margin:6px 0 0"><?php echo esc_html( $network_only_note ); ?></p>
                <?php endif; ?>
                <div class="aswp-breach-card__result"
                     id="result-<?php echo esc_attr($action['id']); ?>"
                     style="display:none"></div>
            </div>
        </div>
        <?php endforeach; ?>

        <?php if ( $sev === 'critical' ) : ?>
        <!-- Lockdown Status Widget - inside critical actions grid -->
        <div class="aw-lockdown-widget <?php echo $lockdown_active ? 'aw-lockdown-widget--active' : ''; ?>">
            <span class="aw-lockdown-widget__icon"><?php echo $lockdown_active ? '🔴' : '🟢'; ?></span>
            <div class="aw-lockdown-widget__status <?php echo $lockdown_active ? 'aw-lockdown-widget__status--active' : 'aw-lockdown-widget__status--inactive'; ?>">
                <?php echo $lockdown_active ? 'Lockdown Active' : 'Site Online'; ?>
            </div>
            <p class="aw-lockdown-widget__desc">
                <?php if ( $lockdown_active ) : ?>
                    All non-admin visitors are being blocked. Lift lockdown when cleanup is complete.
                <?php else : ?>
                    Site is publicly accessible. Enable lockdown to block all visitors during incident response.
                <?php endif; ?>
            </p>
            <?php if ( $lockdown_active ) : ?>
                <button class="aswp-btn aswp-btn--success aw-lockdown-widget__btn aswp-breach-action-btn"
                        data-action="unlock_site"
                        data-confirm="Lift lockdown and restore public access?">
                    ✓ Lift Lockdown
                </button>
            <?php else : ?>
                <button class="aswp-btn aswp-btn--danger aw-lockdown-widget__btn aswp-breach-action-btn"
                        data-action="lockdown_site"
                        data-confirm="Enable lockdown? Visitors will be blocked until you lift it.">
                    🔒 Enable Lockdown
                </button>
            <?php endif; ?>
        </div>
        <?php endif; ?>
    </div>
    <?php endforeach; ?>

    <!-- ── RESULT PANELS (shown after actions run) ─────────────────────── -->
    <div id="breach-details-area" style="display:none;">
        <div class="aw-full-area">

            <!-- Admin audit -->
            <div class="aw-result-panel" id="admin-audit-panel" style="display:none">
                <div class="aw-result-panel__header">
                    <span>👤</span>
                    <h2 class="aw-result-panel__title">Admin Account Audit Results</h2>
                </div>
                <div class="aw-result-panel__body" id="admin-audit-body"></div>
            </div>

            <!-- New keys -->
            <div class="aw-result-panel" id="keys-panel" style="display:none">
                <div class="aw-result-panel__header">
                    <span>🔑</span>
                    <h2 class="aw-result-panel__title">New Secret Keys - Add to wp-config.php</h2>
                </div>
                <div class="aw-result-panel__body">
                    <p class="aswp-desc">Replace the existing <code>define('AUTH_KEY', ...)</code> lines in your wp-config.php with these new values.</p>
                    <textarea id="keys-snippet" class="aswp-code-block" readonly rows="10"></textarea>
                    <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aw-mt-8" id="btn-copy-keys">📋 Copy Keys</button>
                </div>
            </div>

            <!-- Plugin reinstall -->
            <div class="aw-result-panel" id="reinstall-panel" style="display:none">
                <div class="aw-result-panel__header">
                    <span>🔄</span>
                    <h2 class="aw-result-panel__title">Plugin Reinstall Results</h2>
                </div>
                <div class="aw-result-panel__body" id="reinstall-body"></div>
            </div>

            <!-- Incident report -->
            <div class="aw-result-panel" id="report-panel" style="display:none">
                <div class="aw-result-panel__header">
                    <span>📄</span>
                    <h2 class="aw-result-panel__title">Incident Report Ready</h2>
                </div>
                <div class="aw-result-panel__body">
                    <p class="aswp-desc">Your incident report has been compiled. Download it and share with your hosting provider or security team. It stays available on this page under "Earlier results".</p>
                    <a class="aswp-btn aswp-btn--primary" id="btn-download-report" href="<?php echo esc_url( add_query_arg( [ 'action' => 'aswp_download_incident_report', 'nonce' => wp_create_nonce( 'aswp_nonce' ) ], admin_url( 'admin-ajax.php' ) ) ); ?>">⬇ Download JSON Report</a>
                </div>
            </div>

        </div>
    </div>

    </div><!-- /.aswp-page-content -->

<!-- Block IP Modal (shared) -->
<div id="aswp-block-modal" style="display:none" class="aswp-modal-overlay">
    <div class="aswp-modal aswp-modal--sm" role="dialog" aria-modal="true" aria-labelledby="aswp-block-title">
        <div class="aswp-modal__header">
            <h2 class="aswp-modal__title" id="aswp-block-title">Block IP: <span id="block-modal-ip"></span></h2>
            <button type="button" class="aswp-modal__close aswp-block-modal-close" aria-label="Close">✕</button>
        </div>
        <div class="aswp-modal__body">
            <div class="aswp-form-row">
                <label class="aswp-label">Reason</label>
                <input type="text" id="block-reason-input" class="aswp-input" value="Manually blocked" />
            </div>
            <div class="aswp-form-row">
                <label class="aswp-label">Duration</label>
                <select id="block-duration-select" class="aswp-input">
                    <option value="0">Permanent</option>
                    <option value="3600">1 hour</option>
                    <option value="86400">24 hours</option>
                    <option value="604800">7 days</option>
                    <option value="2592000">30 days</option>
                </select>
            </div>
        </div>
        <div class="aswp-modal__footer">
            <button class="aswp-btn aswp-btn--danger" id="confirm-block-btn">🚫 Block IP</button>
            <button class="aswp-btn aswp-btn--ghost aswp-block-modal-close">Cancel</button>
        </div>
    </div>
</div>

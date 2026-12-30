<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\CronGuard;

$health     = CronGuard::get_cron_health();
$summary    = CronGuard::get_cron_summary();
$suspicious = CronGuard::get_suspicious_crons();
$gone       = CronGuard::get_flagged_gone();
$commands   = CronGuard::get_system_cron_command();
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x23F0;</span>
            <div>
                <h1 class="aswp-page-title">Cron Guard</h1>
                <p class="aswp-page-sub">wp-cron monitoring, abuse detection, and system cron migration</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <?php $baseline = CronGuard::get_baseline_review(); ?>
    <?php if ( ! empty( $baseline['hooks'] ) ) : ?>
    <!-- ══ ONE-TIME BASELINE REVIEW ═══════════════════════════════════════ -->
    <div class="aswp-panel" id="aswp-cron-baseline-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Review: scheduled tasks that were already present</h2>
            <span class="aswp-badge aswp-badge--orange"><?php echo esc_html( count( $baseline['hooks'] ) ); ?> to review</span>
        </div>
        <div class="aswp-form-body">
            <p class="aswp-desc" style="margin-bottom:10px">
                When Cron Guard first ran<?php echo ! empty( $baseline['at'] ) ? ' (' . esc_html( wp_date( 'M j, Y', (int) $baseline['at'] ) ) . ')' : ''; ?>, these non-WordPress scheduled tasks already existed and were trusted automatically. Most belong to your plugins and theme - but if you installed Atlant because you suspect a compromise, check that every one of them is something you recognise. Malware commonly hides persistence in a scheduled task with an innocent-looking name.
            </p>
            <ul style="margin:0 0 12px 18px;font-family:var(--mono,monospace);font-size:.82rem;columns:2;column-gap:24px">
                <?php foreach ( $baseline['hooks'] as $hook ) : ?>
                    <li><?php echo esc_html( $hook ); ?></li>
                <?php endforeach; ?>
            </ul>
            <p class="aswp-desc" style="margin-bottom:12px">Unsure about one? Search its name together with "WordPress" - plugin hooks are almost always documented. Anything you cannot account for can be removed from the Scheduled Events list below, or by deactivating the plugin that owns it.</p>
            <button type="button" class="aswp-btn aswp-btn--primary" id="aswp-dismiss-cron-baseline">These all look familiar - dismiss</button>
        </div>
    </div>
    <?php endif; ?>

    <!-- ══ CRON HEALTH STATUS ══════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Cron Health Status</h2>
            <?php if ( $health['has_overdue'] ) : ?>
                <span class="aswp-badge aswp-badge--orange">Overdue events detected</span>
            <?php else : ?>
                <span class="aswp-badge aswp-badge--green">Healthy</span>
            <?php endif; ?>
        </div>
        <div class="aswp-form-body">
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:16px; padding:4px 0;">

                <div style="text-align:center; padding:12px; background:#f7fafc; border-radius:8px;">
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase; margin-bottom:4px;">DISABLE_WP_CRON</div>
                    <?php if ( $health['disable_wp_cron'] ) : ?>
                        <span class="aswp-badge aswp-badge--green">Yes (defined)</span>
                    <?php else : ?>
                        <span class="aswp-badge aswp-badge--orange">No (not set)</span>
                    <?php endif; ?>
                </div>

                <div style="text-align:center; padding:12px; background:#f7fafc; border-radius:8px;">
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase; margin-bottom:4px;">Total Events</div>
                    <div style="font-size:1.5rem; font-weight:800; color:#2d3748;"><?php echo esc_html( $health['total_events'] ); ?></div>
                </div>

                <div style="text-align:center; padding:12px; background:#f7fafc; border-radius:8px;">
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase; margin-bottom:4px;">Next Event</div>
                    <div style="font-size:.9rem; font-weight:600; color:#2d3748;">
                        <?php if ( $health['next_event_time'] ) : ?>
                            <?php echo esc_html( wp_date( 'M j, H:i:s', $health['next_event_time'] ) ); ?>
                        <?php else : ?>
                            <span style="color:#a0aec0;">None</span>
                        <?php endif; ?>
                    </div>
                </div>

                <div style="text-align:center; padding:12px; background:<?php echo $health['overdue_count'] > 0 ? '#fff5f5' : '#f7fafc'; ?>; border-radius:8px;">
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase; margin-bottom:4px;">Overdue Events</div>
                    <?php if ( $health['overdue_count'] > 0 ) : ?>
                        <span class="aswp-badge aswp-badge--red"><?php echo esc_html( $health['overdue_count'] ); ?> overdue</span>
                    <?php else : ?>
                        <span class="aswp-badge aswp-badge--green">0</span>
                    <?php endif; ?>
                </div>

                <div style="text-align:center; padding:12px; background:#f7fafc; border-radius:8px;">
                    <div style="font-size:.72rem; color:#718096; text-transform:uppercase; margin-bottom:4px;">Cron Status</div>
                    <?php if ( $health['cron_running'] ) : ?>
                        <span class="aswp-badge aswp-badge--green">Running</span>
                    <?php else : ?>
                        <span class="aswp-badge aswp-badge--gray">Idle</span>
                    <?php endif; ?>
                </div>

            </div>
        </div>
    </div>

    <!-- ══ SCHEDULED EVENTS ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Scheduled Events</h2>
            <span class="aswp-badge aswp-badge--blue"><?php echo esc_html( $summary['total_hooks'] ); ?> hooks / <?php echo esc_html( $summary['total_events'] ); ?> events</span>
        </div>
        <div class="aswp-table-wrapper">
            <table class="aswp-table" id="cron-events-table">
                <thead>
                    <tr>
                        <th>Hook Name</th>
                        <th>Schedule</th>
                        <th>Next Run</th>
                        <th>Plugin / Source</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <?php
                    $crons        = CronGuard::get_registered_crons();
                    $seen_hooks   = [];
                    $susp_hooks   = array_column( $suspicious, 'hook' );

                    foreach ( $crons as $timestamp => $hooks ) :
                        foreach ( $hooks as $hook => $events ) :
                            if ( isset( $seen_hooks[ $hook ] ) ) {
                                continue;
                            }
                            $seen_hooks[ $hook ] = true;

                            $event        = reset( $events );
                            $schedule     = $event['schedule'] ?? 'single';
                            $is_suspicious = in_array( $hook, $susp_hooks, true );
                            $core_hooks    = CronGuard::get_known_cron_hooks();
                            $is_core       = in_array( $hook, $core_hooks, true );

                            // Detect plugin source from hook prefix
                            $plugin = 'unknown';
                            if ( $is_core || str_starts_with( $hook, 'wp_' ) ) {
                                $plugin = 'wordpress';
                            } elseif ( str_starts_with( $hook, 'aswp_' ) ) {
                                $plugin = 'atlant-security';
                            } elseif ( str_starts_with( $hook, 'wc_' ) || str_starts_with( $hook, 'woocommerce_' ) ) {
                                $plugin = 'woocommerce';
                            } else {
                                $parts = explode( '_', $hook, 2 );
                                if ( count( $parts ) === 2 && strlen( $parts[0] ) >= 2 ) {
                                    $plugin = $parts[0];
                                }
                            }
                    ?>
                    <tr class="<?php echo $is_suspicious ? 'aswp-row--warning' : ''; ?>">
                        <td><code><?php echo esc_html( $hook ); ?></code></td>
                        <td><?php echo esc_html( $schedule ); ?></td>
                        <td class="aswp-date-text"><?php echo esc_html( wp_date( 'M j, H:i:s', $timestamp ) ); ?></td>
                        <td><?php echo esc_html( $plugin ); ?></td>
                        <td>
                            <?php if ( $is_suspicious ) : ?>
                                <span class="aswp-badge aswp-badge--orange">&#x26A0; Suspicious</span>
                                <div style="margin-top:6px;">
                                    <?php if ( ! CronGuard::is_protected_hook( (string) $hook ) ) : ?>
                                    <button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-cron-approve-btn"
                                            data-hook="<?php echo CronGuard::hook_attr( (string) $hook ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hook_attr() escapes fully; esc_attr() would not encode an "&amp;" that is part of the name ?>">Approve</button>
                                    <?php endif; ?>
                                    <button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-cron-remove-btn"
                                            data-hook="<?php echo CronGuard::hook_attr( (string) $hook ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hook_attr() escapes fully; esc_attr() would not encode an "&amp;" that is part of the name ?>">Remove</button>
                                </div>
                            <?php elseif ( $is_core ) : ?>
                                <span class="aswp-badge aswp-badge--green">Core</span>
                            <?php else : ?>
                                <span class="aswp-badge aswp-badge--gray">Approved</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php
                        endforeach;
                    endforeach;

                    if ( empty( $seen_hooks ) ) : ?>
                        <tr><td colspan="5" class="aswp-empty-cell">No scheduled cron events found.</td></tr>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- ══ SUSPICIOUS ACTIVITY ═════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Suspicious Activity</h2>
            <?php if ( ! empty( $suspicious ) ) : ?>
                <span class="aswp-badge aswp-badge--red"><?php echo count( $suspicious ); ?> found</span>
            <?php endif; ?>
            <?php if ( ! empty( $gone ) ) : ?>
                <span class="aswp-badge aswp-badge--orange"><?php echo count( $gone ); ?> seen earlier</span>
            <?php endif; ?>
        </div>
        <div class="aswp-form-body">
            <?php if ( empty( $suspicious ) && ! empty( $gone ) ) : ?>
                <p class="aswp-desc" style="margin-bottom:12px">Nothing suspicious is scheduled right now.</p>
            <?php elseif ( empty( $suspicious ) ) : ?>
                <div class="aswp-notice aswp-notice--success">
                    No suspicious cron jobs detected. All registered hooks are either WordPress core or previously approved.
                </div>
            <?php else : ?>
                <?php foreach ( $suspicious as $entry ) : ?>
                    <div class="aswp-notice aswp-notice--warn" style="margin-bottom:12px;">
                        <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:8px;">
                            <div>
                                <strong><code><?php echo esc_html( $entry['hook'] ); ?></code></strong>
                                <span class="aswp-badge aswp-badge--orange" style="margin-left:8px;"><?php echo esc_html( $entry['schedule'] ); ?></span>
                                <ul style="margin:6px 0 0 16px; padding:0; font-size:.82rem; color:#744210;">
                                    <?php foreach ( $entry['reasons'] as $reason ) : ?>
                                        <li><?php echo esc_html( $reason ); ?></li>
                                    <?php endforeach; ?>
                                </ul>
                                <?php if ( $entry['next_run'] ) : ?>
                                    <p class="aswp-desc" style="margin-top:4px;">Next run: <?php echo esc_html( wp_date( 'M j, Y H:i:s', $entry['next_run'] ) ); ?></p>
                                <?php endif; ?>
                            </div>
                            <div style="display:flex; gap:6px;">
                                <?php if ( ! CronGuard::is_protected_hook( (string) $entry['hook'] ) ) : ?>
                                <button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-cron-approve-btn"
                                        data-hook="<?php echo CronGuard::hook_attr( (string) $entry['hook'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hook_attr() escapes fully; esc_attr() would not encode an "&amp;" that is part of the name ?>">Approve</button>
                                <?php endif; ?>
                                <button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-cron-remove-btn"
                                        data-hook="<?php echo CronGuard::hook_attr( (string) $entry['hook'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hook_attr() escapes fully; esc_attr() would not encode an "&amp;" that is part of the name ?>">Remove</button>
                            </div>
                        </div>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>

            <?php if ( ! empty( $gone ) ) : ?>
                <p style="margin:0 0 4px"><strong>Seen earlier, not scheduled now</strong></p>
                <p class="aswp-desc" style="margin-bottom:12px">These tasks were flagged on an earlier page load and have run or been removed since. A task that keeps coming back is being scheduled by something that is still active on this site: a plugin, a theme, or a file in <code>wp-content/mu-plugins</code>. Approve the ones you recognise and they are not reported again. An entry disappears 30 days after the task was last seen.</p>
                <?php foreach ( $gone as $entry ) : ?>
                    <div class="aswp-notice aswp-notice--warn" style="margin-bottom:12px;">
                        <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:8px;">
                            <div>
                                <strong><code><?php echo esc_html( $entry['hook'] ); ?></code></strong>
                                <span class="aswp-badge aswp-badge--orange" style="margin-left:8px;"><?php echo esc_html( $entry['schedule'] ); ?></span>
                                <ul style="margin:6px 0 0 16px; padding:0; font-size:.82rem; color:#744210;">
                                    <?php foreach ( $entry['reasons'] as $reason ) : ?>
                                        <li><?php echo esc_html( $reason ); ?></li>
                                    <?php endforeach; ?>
                                </ul>
                                <p class="aswp-desc" style="margin-top:4px;">First seen: <?php echo esc_html( wp_date( 'M j, Y H:i', $entry['first'] ) ); ?>. Last seen: <?php echo esc_html( wp_date( 'M j, Y H:i', $entry['last'] ) ); ?>.</p>
                            </div>
                            <?php if ( ! CronGuard::is_protected_hook( $entry['hook'] ) ) : ?>
                                <button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-cron-approve-btn"
                                        data-hook="<?php echo CronGuard::hook_attr( $entry['hook'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- hook_attr() escapes fully; esc_attr() would not encode an "&amp;" that is part of the name ?>">Approve</button>
                            <?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <!-- ── Settings ──────────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Settings</h2></div>
            <div class="aswp-form-body">

                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Cron Guard</strong>
                        <p class="aswp-desc">Monitors wp-cron for abuse and unauthorized jobs</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox"
                               name="aswp_cron_guard_enabled"
                               class="aswp-setting-input"
                               value="1"
                               <?php checked( get_option( 'aswp_cron_guard_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>

                <div class="aswp-form-row">
                    <label class="aswp-label">Rate Limit (cron runs/min)</label>
                    <input type="number"
                           name="aswp_cron_rate_limit"
                           class="aswp-input aswp-input--sm aswp-setting-input"
                           value="<?php echo esc_attr( get_option( 'aswp_cron_rate_limit', 60 ) ); ?>"
                           min="10" max="600" />
                    <p class="aswp-desc">How many runs of scheduled tasks one address may start through wp-cron.php in a minute. Above that, one event is logged and further runs from that address are refused with a 429 response where the server can still send one. Requests that start no run (nothing is due, or another run is in progress) are not counted: WordPress stops those itself.</p>
                </div>

                <button class="aswp-btn aswp-btn--primary aswp-btn--full" style="margin-top:8px;" id="btn-save-cron-settings">Save Settings</button>
                <div id="cron-settings-result" class="aswp-form-result" style="display:none; margin-top:10px;"></div>

            </div>
        </div>

        <!-- ── System Cron Migration ─────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">System Cron Migration</h2></div>
            <div class="aswp-form-body">

                <div style="margin-bottom:12px;">
                    <strong>DISABLE_WP_CRON:</strong>
                    <?php if ( $health['disable_wp_cron'] ) : ?>
                        <span class="aswp-badge aswp-badge--green">Defined (true)</span>
                    <?php else : ?>
                        <span class="aswp-badge aswp-badge--orange">Not set</span>
                    <?php endif; ?>
                </div>

                <?php if ( ! $health['disable_wp_cron'] ) : ?>
                    <div class="aswp-notice aswp-notice--info" style="margin-bottom:12px;">
                        <strong>Recommendation:</strong> Switch from WordPress virtual cron to a real system cron job for more reliable and performant scheduled task execution. Add <code>define('DISABLE_WP_CRON', true);</code> to your <code>wp-config.php</code> and set up one of the commands below.
                    </div>
                <?php endif; ?>

                <div style="margin-bottom:14px;">
                    <label class="aswp-label">wget command</label>
                    <div style="position:relative;">
                        <pre style="background:#1a202c; color:#e2e8f0; padding:12px; border-radius:6px; font-size:.78rem; overflow-x:auto; margin:0; white-space:pre-wrap; word-break:break-all;"><code id="cron-cmd-wget"><?php echo esc_html( $commands['wget'] ); ?></code></pre>
                        <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-copy-btn"
                                data-target="cron-cmd-wget"
                                style="position:absolute; top:6px; right:6px; font-size:.7rem;">Copy</button>
                    </div>
                </div>

                <div style="margin-bottom:14px;">
                    <label class="aswp-label">WP-CLI command</label>
                    <div style="position:relative;">
                        <pre style="background:#1a202c; color:#e2e8f0; padding:12px; border-radius:6px; font-size:.78rem; overflow-x:auto; margin:0; white-space:pre-wrap; word-break:break-all;"><code id="cron-cmd-wpcli"><?php echo esc_html( $commands['wp_cli'] ); ?></code></pre>
                        <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-copy-btn"
                                data-target="cron-cmd-wpcli"
                                style="position:absolute; top:6px; right:6px; font-size:.7rem;">Copy</button>
                    </div>
                </div>

                <div class="aswp-desc" style="line-height:1.6;">
                    <strong>How to add to system crontab:</strong>
                    <ol style="margin:6px 0 0 16px; padding:0;">
                        <li>SSH into your server</li>
                        <li>Run <code>crontab -e</code> to edit crontab</li>
                        <li>Paste one of the commands above</li>
                        <li>Save and exit the editor</li>
                        <li>Add <code>define('DISABLE_WP_CRON', true);</code> to <code>wp-config.php</code></li>
                    </ol>
                </div>

            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

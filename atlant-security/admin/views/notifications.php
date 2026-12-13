<?php
defined( 'ABSPATH' ) || exit;
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x1f514;</span>
            <div>
                <h1 class="aswp-page-title">Notifications</h1>
                <p class="aswp-page-sub">Configure how and when you receive security alerts</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content" style="max-width:720px">

    <div id="settings-saved-notice" class="aswp-notice aswp-notice--success" style="display:none;">Settings saved.</div>

    <div class="aswp-notice aswp-notice--info" style="margin-bottom:16px">
        All notifications are <strong>opt-in</strong> - nothing is sent unless you enable a channel below. The daily digest is off by default.
        <?php if ( is_multisite() ) : ?>
        <br><span style="opacity:.85">Optional network-wide mute (all subsites at once): the constant <code>ASWP_DISABLE_NOTIFICATIONS</code> or the network option <code>aswp_disable_notifications</code>.</span>
        <?php endif; ?>
    </div>

    <!-- ── EMAIL NOTIFICATIONS ──────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Email Notifications</h2></div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Email Alerts</strong>
                    <p class="aswp-desc">Send email notifications when security events occur</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_notify_email_enabled" class="aswp-setting-input" value="1"
                           <?php checked( get_option( 'aswp_notify_email_enabled', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_notify_email">Alert Email Address</label>
                <div class="aswp-input-with-btn">
                    <input type="email"
                           id="aswp_notify_email"
                           name="aswp_notify_email"
                           value="<?php echo esc_attr( get_option( 'aswp_notify_email', get_option( 'admin_email' ) ) ); ?>"
                           class="aswp-input aswp-setting-input"
                           placeholder="admin@example.com" />
                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-notify-test" data-channel="email" data-source="#aswp_notify_email">Send test</button>
                </div>
                <p class="aswp-desc">Alerts listed under "What sends an alert" below, at or above the minimum severity, plus the daily digest if enabled.</p>
                <div class="aswp-form-result" id="aswp-notify-test-email" style="display:none" role="status"></div>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_notify_severity">Minimum Severity</label>
                <select id="aswp_notify_severity" name="aswp_notify_severity" class="aswp-input aswp-input--sm aswp-setting-input">
                    <option value="low"      <?php selected( get_option( 'aswp_notify_severity', 'medium' ), 'low' ); ?>>Low (all events)</option>
                    <option value="medium"   <?php selected( get_option( 'aswp_notify_severity', 'medium' ), 'medium' ); ?>>Medium (recommended)</option>
                    <option value="high"     <?php selected( get_option( 'aswp_notify_severity', 'medium' ), 'high' ); ?>>High</option>
                    <option value="critical" <?php selected( get_option( 'aswp_notify_severity', 'medium' ), 'critical' ); ?>>Critical only</option>
                </select>
                <p class="aswp-desc">Applies to every channel. Each kind of alert is sent at most once per 15 minutes (lockouts, firewall blocks and honeypot bans: once per 6 hours); repeats in between are counted and summarised in the next alert.</p>
            </div>

        </div>
    </div>

    <!-- ── DAILY DIGEST ─────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Daily Digest</h2></div>
        <div class="aswp-form-body">
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Daily Digest</strong>
                    <p class="aswp-desc">Receive a daily summary of security activity at 8:00 AM (total requests, bots, blocked IPs, WAF events, failed logins)</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_notify_digest" class="aswp-setting-input" value="1"
                           <?php checked( get_option( 'aswp_notify_digest', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>
        </div>
    </div>

    <!-- ── SLACK ─────────────────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Slack Integration</h2></div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Slack Notifications</strong>
                    <p class="aswp-desc">Post security alerts to a Slack channel via incoming webhook</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_notify_slack_enabled" class="aswp-setting-input" value="1"
                           <?php checked( get_option( 'aswp_notify_slack_enabled', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_slack_webhook_url">Slack Webhook URL</label>
                <div class="aswp-input-with-btn">
                    <input type="url"
                           id="aswp_slack_webhook_url"
                           name="aswp_slack_webhook_url"
                           value="<?php echo esc_attr( get_option( 'aswp_slack_webhook_url', '' ) ); ?>"
                           class="aswp-input aswp-setting-input"
                           placeholder="https://hooks.slack.com/services/..." />
                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-notify-test" data-channel="slack" data-source="#aswp_slack_webhook_url">Send test</button>
                </div>
                <p class="aswp-desc">Create an incoming webhook in your Slack workspace settings and paste the URL here</p>
                <div class="aswp-form-result" id="aswp-notify-test-slack" style="display:none" role="status"></div>
            </div>

        </div>
    </div>

    <!-- ── GENERIC WEBHOOK ───────────────────────────────────────────────── -->
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">Custom Webhook</h2></div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Webhook</strong>
                    <p class="aswp-desc">Send JSON event payloads to a custom endpoint (for SIEM, Discord, Telegram bots, etc.)</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox" name="aswp_notify_webhook_enabled" class="aswp-setting-input" value="1"
                           <?php checked( get_option( 'aswp_notify_webhook_enabled', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label" for="aswp_webhook_url">Webhook URL</label>
                <div class="aswp-input-with-btn">
                    <input type="url"
                           id="aswp_webhook_url"
                           name="aswp_webhook_url"
                           value="<?php echo esc_attr( get_option( 'aswp_webhook_url', '' ) ); ?>"
                           class="aswp-input aswp-setting-input"
                           placeholder="https://example.com/webhook" />
                    <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-notify-test" data-channel="webhook" data-source="#aswp_webhook_url">Send test</button>
                </div>
                <p class="aswp-desc">POST requests with a JSON body: <code>{ source, site, subject, body, severity, timestamp, ip }</code>. Addresses that resolve to private or internal networks are refused.</p>
                <div class="aswp-form-result" id="aswp-notify-test-webhook" style="display:none" role="status"></div>
            </div>

        </div>
    </div>

    <!-- ── SAVE ──────────────────────────────────────────────────────────── -->
    <div style="padding:4px 0 24px">
        <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" style="width:100%;padding:12px 24px;font-size:.95rem">Save Notification Settings</button>
    </div>

    <!-- ── WHAT SENDS AN ALERT ─────────────────────────────────────────── -->
    <?php
    $aswp_catalog   = \FortressWP\modules\Notifications::catalog();
    $aswp_threshold = (string) get_option( 'aswp_notify_severity', 'medium' );
    $aswp_levels    = [ 'low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3 ];
    $aswp_sev_badge = [ 'critical' => 'red', 'high' => 'orange', 'medium' => 'blue', 'low' => 'gray' ];
    ?>
    <div class="aswp-panel">
        <div class="aswp-panel__header"><h2 class="aswp-panel__title">What sends an alert</h2></div>
        <div class="aswp-table-wrapper">
            <table class="aswp-table aswp-table--compact">
                <thead><tr><th>Event</th><th>Severity</th><th>At your current threshold</th></tr></thead>
                <tbody>
                <?php foreach ( $aswp_catalog as [ $aswp_desc, $aswp_sev ] ) :
                    $aswp_on = $aswp_levels[ $aswp_sev ] >= ( $aswp_levels[ $aswp_threshold ] ?? 1 ); ?>
                    <tr>
                        <td><?php echo esc_html( $aswp_desc ); ?></td>
                        <td><span class="aswp-badge aswp-badge--<?php echo esc_attr( $aswp_sev_badge[ $aswp_sev ] ); ?>"><?php echo esc_html( $aswp_sev ); ?></span></td>
                        <td><?php echo $aswp_on ? '<span class="aswp-badge aswp-badge--green">Alerts</span>' : '<span class="aswp-text-muted">Logged only</span>'; ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <p class="aswp-desc" style="padding:10px 18px 14px;margin:0">PHP-upload alerts are always sent, whatever the threshold. Everything is also written to the event log, alert or not.</p>
    </div>

    <!-- ── RECENT ALERTS ────────────────────────────────────────────────── -->
    <?php $aswp_recent = \FortressWP\modules\Notifications::recent_deliveries(); ?>
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Recent alerts</h2>
            <span class="aswp-badge aswp-badge--gray">last <?php echo esc_html( count( $aswp_recent ) ); ?></span>
        </div>
        <div class="aswp-table-wrapper">
            <table class="aswp-table aswp-table--compact">
                <thead><tr><th>Time</th><th>Alert</th><th>Severity</th><th>What happened</th></tr></thead>
                <tbody>
                <?php if ( ! $aswp_recent ) : ?>
                    <tr><td colspan="4" class="aswp-empty-cell">No alerts yet. Use "Send test" above to check a channel.</td></tr>
                <?php else : foreach ( $aswp_recent as $aswp_row ) : ?>
                    <tr>
                        <td class="aswp-nowrap"><?php echo esc_html( \FortressWP\Time::display( (string) ( $aswp_row['at'] ?? '' ), 'M j, H:i' ) ); ?></td>
                        <td><?php echo esc_html( (string) ( $aswp_row['subject'] ?? '' ) ); ?><?php echo ! empty( $aswp_row['type'] ) ? ' <code>' . esc_html( (string) $aswp_row['type'] ) . '</code>' : ''; ?></td>
                        <td><span class="aswp-badge aswp-badge--<?php echo esc_attr( $aswp_sev_badge[ $aswp_row['severity'] ?? 'low' ] ?? 'gray' ); ?>"><?php echo esc_html( (string) ( $aswp_row['severity'] ?? '' ) ); ?></span></td>
                        <td>
                            <?php foreach ( (array) ( $aswp_row['results'] ?? [] ) as $aswp_ch => $aswp_out ) : ?>
                                <div><strong><?php echo esc_html( (string) $aswp_ch ); ?>:</strong> <?php echo esc_html( (string) $aswp_out ); ?></div>
                            <?php endforeach; ?>
                        </td>
                    </tr>
                <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
    </div>

    </div><!-- /.aswp-page-content -->

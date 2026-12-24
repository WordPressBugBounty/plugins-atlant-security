<?php defined( 'ABSPATH' ) || exit; global $wpdb; // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function ?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🚫</span>
            <div>
                <h1 class="aswp-page-title">IP Management</h1>
                <p class="aswp-page-sub">Manage blocked IPs, IP ranges, and whitelist</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">

        <!-- BLOCKED IPs -->
        <div class="aswp-col-main">
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Blocked IP Addresses</h2>
                    <div class="aswp-panel__actions">
                        <input type="text" id="block-list-search" class="aswp-search-input" placeholder="Search blocked IPs…" />
                        <button class="aswp-btn aswp-btn--danger aswp-btn--sm" id="btn-open-block-form">+ Block IP</button>
                    </div>
                </div>
                <?php
                $now     = current_time( 'mysql' );
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
                $blocked = $wpdb->get_results( $wpdb->prepare(
                    "SELECT b.*, GREATEST( b.request_count, COALESCE(vl.cnt, 0) ) AS request_count
                       FROM {$wpdb->prefix}aswp_blocked_ips b
                       LEFT JOIN (
                           SELECT ip, COUNT(*) AS cnt
                             FROM {$wpdb->prefix}aswp_visitor_log
                            WHERE is_blocked = 1
                            GROUP BY ip
                       ) vl ON vl.ip = b.ip
                      WHERE b.permanent = 1 OR b.blocked_until IS NULL OR b.blocked_until > %s
                      ORDER BY b.created_at DESC
                      LIMIT 200",
                    $now
                ) );
                ?>
                <div class="aswp-table-wrapper">
                    <table class="aswp-table" id="blocked-ips-table">
                        <thead>
                            <tr>
                                <th>IP Address</th>
                                <th>Reason</th>
                                <th>Requests</th>
                                <th>Duration</th>
                                <th>Blocked At</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if ( empty( $blocked ) ) : ?>
                                <tr><td colspan="6" class="aswp-empty-cell">No blocked IPs. 🎉</td></tr>
                            <?php else : ?>
                                <?php foreach ( $blocked as $row ) : ?>
                                    <tr class="blocked-ip-row" data-ip="<?php echo esc_attr( $row->ip ); ?>">
                                        <td>
                                            <code class="aswp-ip-code"><?php echo esc_html( $row->ip ); ?></code>
                                            <button class="aswp-btn-link aswp-ip-detail-btn" data-ip="<?php echo esc_attr( $row->ip ); ?>" title="View details">🔍</button>
                                        </td>
                                        <td><span class="aswp-reason-text"><?php echo esc_html( $row->reason ); ?></span></td>
                                        <td><span class="aswp-badge aswp-badge--gray"><?php echo esc_html( number_format( $row->request_count ) ); ?></span></td>
                                        <td>
                                            <?php if ( $row->permanent ) : ?>
                                                <span class="aswp-badge aswp-badge--red">Permanent</span>
                                            <?php else : ?>
                                                <span class="aswp-badge aswp-badge--orange">Until <?php echo esc_html( \FortressWP\Time::display( $row->blocked_until, 'M j, H:i' ) ); ?></span>
                                            <?php endif; ?>
                                        </td>
                                        <td><span class="aswp-date-text"><?php echo esc_html( \FortressWP\Time::display( $row->created_at, 'M j, H:i' ) ); ?></span></td>
                                        <td class="aswp-actions-cell">
                                            <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-unblock-btn" data-ip="<?php echo esc_attr( $row->ip ); ?>">Unblock</button>
                                            <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-whitelist-btn" data-ip="<?php echo esc_attr( $row->ip ); ?>">Whitelist</button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- SIDEBAR: Add IP + Whitelist -->
        <div class="aswp-col-side">

            <!-- QUICK BLOCK FORM -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Block an IP</h2>
                </div>
                <div class="aswp-form-body">
                    <div class="aswp-form-row">
                        <label class="aswp-label">IP Address</label>
                        <input type="text" id="quick-block-ip" class="aswp-input" placeholder="e.g. 192.168.1.1" />
                    </div>
                    <div class="aswp-form-row">
                        <label class="aswp-label">Reason</label>
                        <input type="text" id="quick-block-reason" class="aswp-input" value="Manually blocked" />
                    </div>
                    <div class="aswp-form-row">
                        <label class="aswp-label">Duration</label>
                        <select id="quick-block-duration" class="aswp-input">
                            <option value="0">Permanent</option>
                            <option value="3600">1 Hour</option>
                            <option value="86400">24 Hours</option>
                            <option value="604800">7 Days</option>
                            <option value="2592000">30 Days</option>
                        </select>
                    </div>
                    <button class="aswp-btn aswp-btn--danger aswp-btn--full" id="quick-block-submit">🚫 Block IP</button>
                    <div id="quick-block-result" class="aswp-form-result" style="display:none;"></div>
                </div>
            </div>

            <!-- WHITELIST -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Whitelist</h2>
                </div>
                <?php
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
                $whitelist = $wpdb->get_results(
                    "SELECT * FROM {$wpdb->prefix}aswp_whitelist WHERE type='ip' ORDER BY created_at DESC LIMIT 50"
                );
                ?>
                <?php if ( empty( $whitelist ) ) : ?>
                    <p class="aswp-empty-panel">No whitelisted IPs.</p>
                <?php else : ?>
                    <ul class="aswp-whitelist-list">
                        <?php foreach ( $whitelist as $w ) : ?>
                            <li class="aswp-whitelist-item">
                                <code class="aswp-ip-code"><?php echo esc_html( $w->value ); ?></code>
                                <?php if ( $w->label ) : ?>
                                    <span class="aswp-wl-label"><?php echo esc_html( $w->label ); ?></span>
                                <?php endif; ?>
                                <button class="aswp-btn-link aswp-remove-wl-btn" data-id="<?php echo esc_attr( $w->id ); ?>" data-ip="<?php echo esc_attr( $w->value ); ?>"<?php echo \FortressWP\Whitelist::entry_covers( (string) $w->value, \FortressWP\Whitelist::my_ip() ) ? ' data-me="1"' : ''; ?> title="Remove from whitelist" aria-label="Remove from whitelist">✕</button>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>

        </div>
    </div>
    </div><!-- /.aswp-page-content -->
<?php require_once __DIR__ . '/_modals.php'; ?>


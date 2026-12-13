<?php defined( 'ABSPATH' ) || exit; // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function

// Filters come from the query string so a filtered view can be bookmarked
// or sent to a colleague; nothing here changes data, so no nonce is needed.
$aswp_f      = \FortressWP\AuditLogQuery::filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only filtering
$aswp_result = \FortressWP\AuditLogQuery::page( $aswp_f );
$aswp_facets = \FortressWP\AuditLogQuery::facets();
$aswp_base   = admin_url( 'admin.php?page=aswp-security-audit' );
$aswp_active = '' !== $aswp_f['q'] || '' !== $aswp_f['action'] || '' !== $aswp_f['user'] || '' !== $aswp_f['from'] || '' !== $aswp_f['to'];
// add_query_arg() does not encode values, so a search for "a&b" would split
// into two parameters on the next page; encode them first.
$aswp_query  = array_map( 'rawurlencode', array_filter( [
    'q'            => $aswp_f['q'],
    'audit_action' => $aswp_f['action'],
    'audit_user'   => $aswp_f['user'],
    'from'         => $aswp_f['from'],
    'to'           => $aswp_f['to'],
    'per_page'     => 50 !== $aswp_f['per_page'] ? (string) $aswp_f['per_page'] : '',
], 'strlen' ) );
$aswp_page_url = static fn( int $n ) => add_query_arg( array_merge( $aswp_query, [ 'paged' => $n ] ), $aswp_base );
$aswp_export   = add_query_arg( array_merge( $aswp_query, [ 'action' => 'aswp_export_audit_log', 'nonce' => wp_create_nonce( 'aswp_nonce' ) ] ), admin_url( 'admin-ajax.php' ) );
$aswp_retention = (int) get_option( 'aswp_log_retention_days', 30 );
?>
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">📜</span>
            <div><h1 class="aswp-page-title">Audit Log</h1><p class="aswp-page-sub">Admin actions and security events, kept for <?php echo esc_html( $aswp_retention ); ?> days</p></div>
        </div>
        <div class="aswp-page-header__right">
            <a class="aswp-btn aswp-btn--sm" href="<?php echo esc_url( $aswp_export ); ?>">⬇ Export CSV<?php echo $aswp_active ? ' (filtered)' : ''; ?></a>
        </div>
    </div>
    <div class="aswp-page-content">

    <form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="aswp-filter-bar">
        <input type="hidden" name="page" value="aswp-security-audit" />
        <div class="aswp-filter-bar__row">
            <div class="aswp-filter-bar__search">
                <span class="aswp-search-icon" aria-hidden="true">🔍</span>
                <input type="search" name="q" class="aswp-search-input" value="<?php echo esc_attr( $aswp_f['q'] ); ?>" placeholder="Search description, user, object or IP…" aria-label="Search the audit log" style="min-width:280px" />
            </div>
            <select name="audit_action" class="aswp-select" aria-label="Action">
                <option value="">Any action</option>
                <?php foreach ( $aswp_facets['actions'] as $aswp_a => $aswp_n ) : ?>
                    <option value="<?php echo esc_attr( $aswp_a ); ?>" <?php selected( $aswp_f['action'], $aswp_a ); ?>><?php echo esc_html( $aswp_a . ' (' . number_format_i18n( $aswp_n ) . ')' ); ?></option>
                <?php endforeach; ?>
            </select>
            <select name="audit_user" class="aswp-select" aria-label="User">
                <option value="">Any user</option>
                <?php foreach ( $aswp_facets['users'] as $aswp_u => $aswp_n ) : ?>
                    <option value="<?php echo esc_attr( $aswp_u ); ?>" <?php selected( $aswp_f['user'], $aswp_u ); ?>><?php echo esc_html( ( '__system__' === $aswp_u ? 'System' : $aswp_u ) . ' (' . number_format_i18n( $aswp_n ) . ')' ); ?></option>
                <?php endforeach; ?>
            </select>
            <span class="aswp-filter-dates">
                <input type="date" name="from" class="aswp-select" value="<?php echo esc_attr( $aswp_f['from'] ); ?>" aria-label="From date" />
                <span aria-hidden="true">to</span>
                <input type="date" name="to" class="aswp-select" value="<?php echo esc_attr( $aswp_f['to'] ); ?>" aria-label="To date" />
            </span>
            <select name="per_page" class="aswp-select" aria-label="Rows per page">
                <?php foreach ( \FortressWP\AuditLogQuery::PAGE_SIZES as $aswp_size ) : ?>
                    <option value="<?php echo esc_attr( $aswp_size ); ?>" <?php selected( $aswp_f['per_page'], $aswp_size ); ?>><?php echo esc_html( $aswp_size ); ?> rows</option>
                <?php endforeach; ?>
            </select>
            <button type="submit" class="aswp-btn aswp-btn--primary">Apply</button>
            <?php if ( $aswp_active ) : ?>
                <a class="aswp-btn aswp-btn--ghost" href="<?php echo esc_url( $aswp_base ); ?>">Clear</a>
            <?php endif; ?>
        </div>
    </form>

    <div class="aswp-results-info">
        <span><?php echo esc_html( number_format_i18n( $aswp_result['total'] ) ); ?> <?php echo $aswp_active ? 'matching entries' : 'entries'; ?></span>
    </div>

    <div class="aswp-panel aswp-panel--no-header">
        <div class="aswp-table-wrapper">
            <table class="aswp-table">
                <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Object</th><th>Description</th><th>IP</th></tr></thead>
                <tbody>
                    <?php if ( empty( $aswp_result['rows'] ) ) : ?>
                        <tr><td colspan="6" class="aswp-empty-cell"><?php echo $aswp_active ? 'Nothing matches these filters.' : 'No audit events yet.'; ?></td></tr>
                    <?php else : foreach ( $aswp_result['rows'] as $e ) : ?>
                        <tr>
                            <td class="aswp-nowrap"><?php echo esc_html( \FortressWP\Time::display( $e->created_at, 'M j, Y H:i:s' ) ); ?></td>
                            <td><?php echo $e->username ? esc_html( $e->username ) : '<em>System</em>'; ?></td>
                            <td><a href="<?php echo esc_url( add_query_arg( [ 'audit_action' => rawurlencode( (string) $e->action ) ], $aswp_base ) ); ?>" title="Show only this action"><code><?php echo esc_html( $e->action ); ?></code></a></td>
                            <td><?php echo esc_html( trim( $e->object_type . ' ' . $e->object_id ) ); ?></td>
                            <td class="aswp-td-wrap"><?php echo esc_html( $e->description ); ?></td>
                            <td><?php if ( $e->ip ) : ?><code class="aswp-ip-code"><?php echo esc_html( $e->ip ); ?></code> <button type="button" class="aswp-btn-link aswp-ip-detail-btn" data-ip="<?php echo esc_attr( $e->ip ); ?>" aria-label="<?php echo esc_attr( 'Details for ' . $e->ip ); ?>" title="IP details">🔍</button><?php endif; ?></td>
                        </tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </div>
        <?php if ( $aswp_result['pages'] > 1 ) : ?>
        <nav class="aswp-pagination" aria-label="Audit log pages">
            <?php $aswp_p = $aswp_result['paged']; ?>
            <a class="aswp-btn aswp-btn--sm aswp-btn--ghost<?php echo $aswp_p <= 1 ? ' is-disabled' : ''; ?>" href="<?php echo esc_url( $aswp_page_url( 1 ) ); ?>" aria-label="First page">«</a>
            <a class="aswp-btn aswp-btn--sm aswp-btn--ghost<?php echo $aswp_p <= 1 ? ' is-disabled' : ''; ?>" href="<?php echo esc_url( $aswp_page_url( max( 1, $aswp_p - 1 ) ) ); ?>">← Prev</a>
            <span class="aswp-pagination__info">Page <?php echo esc_html( number_format_i18n( $aswp_p ) ); ?> of <?php echo esc_html( number_format_i18n( $aswp_result['pages'] ) ); ?></span>
            <a class="aswp-btn aswp-btn--sm aswp-btn--ghost<?php echo $aswp_p >= $aswp_result['pages'] ? ' is-disabled' : ''; ?>" href="<?php echo esc_url( $aswp_page_url( min( $aswp_result['pages'], $aswp_p + 1 ) ) ); ?>">Next →</a>
            <a class="aswp-btn aswp-btn--sm aswp-btn--ghost<?php echo $aswp_p >= $aswp_result['pages'] ? ' is-disabled' : ''; ?>" href="<?php echo esc_url( $aswp_page_url( $aswp_result['pages'] ) ); ?>" aria-label="Last page">»</a>
        </nav>
        <?php endif; ?>
    </div>
    </div><!-- /.aswp-page-content -->
<?php require_once __DIR__ . '/_modals.php'; ?>

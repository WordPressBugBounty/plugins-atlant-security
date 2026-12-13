<?php defined( 'ABSPATH' ) || exit; ?>

    <!-- PAGE HEADER -->
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">📋</span>
            <div>
                <h1 class="aswp-page-title">Visitor Log</h1>
                <p class="aswp-page-sub">All requests to your site, searchable and filterable</p>
            </div>
        </div>
        <div class="aswp-page-header__right">
            <button class="aswp-btn aswp-btn--sm" id="btn-export-log">⬇ Export CSV</button>
        </div>
    </div>

    <!-- CONTENT AREA (padded, constrained) -->
    <div class="aswp-page-content">

        <?php
        // Every period up to the retention limit can be read back (the
        // table used to stop at 7 days while 30 were kept).
        $aswp_retention_days = max( 1, (int) get_option( 'aswp_log_retention_days', 30 ) );
        $aswp_periods = [ 1 => 'Last 1 hour', 6 => 'Last 6 hours', 24 => 'Last 24 hours', 48 => 'Last 48 hours', 72 => 'Last 3 days', 168 => 'Last 7 days', 336 => 'Last 14 days', 720 => 'Last 30 days' ];
        $aswp_periods = array_filter( $aswp_periods, fn( $h ) => $h <= $aswp_retention_days * 24, ARRAY_FILTER_USE_KEY );
        if ( ! isset( $aswp_periods[ $aswp_retention_days * 24 ] ) ) {
            $aswp_periods[ $aswp_retention_days * 24 ] = sprintf( 'Everything kept (%d days)', $aswp_retention_days );
        }
        $aswp_geo_on     = (bool) get_option( 'aswp_geoip_enabled', false ) && class_exists( '\FortressWP\GeoIP' ) && \FortressWP\GeoIP::db_exists();
        $aswp_countries  = $aswp_geo_on ? \FortressWP\modules\IPManager::log_countries() : [];
        $aswp_today      = wp_date( 'Y-m-d' );
        $aswp_oldest_day = wp_date( 'Y-m-d', time() - $aswp_retention_days * DAY_IN_SECONDS );
        ?>
        <!-- FILTER BAR -->
        <div class="aswp-filter-bar" id="aswp-filter-bar">
            <div class="aswp-filter-bar__row">
                <div class="aswp-filter-bar__search">
                    <span class="aswp-search-icon" aria-hidden="true">🔍</span>
                    <input type="text"
                           id="filter-ip"
                           class="aswp-search-input"
                           placeholder="Search by IP address…"
                           aria-label="Search by IP address"
                           autocomplete="off" />
                </div>
                <div class="aswp-filter-bar__search">
                    <span class="aswp-search-icon" aria-hidden="true">🔗</span>
                    <input type="text"
                           id="filter-url"
                           class="aswp-search-input"
                           placeholder="Search by URL / page…"
                           aria-label="Search by URL or page"
                           autocomplete="off" />
                </div>
                <select id="filter-bot" class="aswp-select" aria-label="Traffic type">
                    <option value="-1">All Traffic</option>
                    <option value="0">Humans Only</option>
                    <option value="1">Bots Only</option>
                </select>
                <select id="filter-blocked" class="aswp-select" aria-label="Blocked or allowed">
                    <option value="-1">Blocked or allowed</option>
                    <option value="1">Blocked Only</option>
                    <option value="0">Allowed Only</option>
                </select>
                <select id="filter-hours" class="aswp-select" aria-label="Period">
                    <?php foreach ( $aswp_periods as $aswp_h => $aswp_label ) : ?>
                        <option value="<?php echo esc_attr( $aswp_h ); ?>" <?php selected( 24, $aswp_h ); ?>><?php echo esc_html( $aswp_label ); ?></option>
                    <?php endforeach; ?>
                    <option value="custom">Custom dates…</option>
                </select>
                <span class="aswp-filter-dates" id="filter-dates" style="display:none">
                    <input type="date" id="filter-from" class="aswp-select" aria-label="From date" min="<?php echo esc_attr( $aswp_oldest_day ); ?>" max="<?php echo esc_attr( $aswp_today ); ?>" value="<?php echo esc_attr( wp_date( 'Y-m-d', time() - DAY_IN_SECONDS ) ); ?>" />
                    <span aria-hidden="true">to</span>
                    <input type="date" id="filter-to" class="aswp-select" aria-label="To date" min="<?php echo esc_attr( $aswp_oldest_day ); ?>" max="<?php echo esc_attr( $aswp_today ); ?>" value="<?php echo esc_attr( $aswp_today ); ?>" />
                </span>
                <button class="aswp-btn aswp-btn--primary" id="btn-apply-filters">Apply Filters</button>
                <button class="aswp-btn aswp-btn--ghost" id="btn-clear-filters">Clear</button>
            </div>
            <div class="aswp-filter-bar__row">
                <?php if ( $aswp_geo_on ) : ?>
                <select id="filter-country" class="aswp-select" aria-label="Country">
                    <option value="">Any country</option>
                    <?php foreach ( $aswp_countries as $aswp_cc => $aswp_n ) : ?>
                        <option value="<?php echo esc_attr( $aswp_cc ); ?>"><?php echo esc_html( $aswp_cc . ' (' . number_format_i18n( $aswp_n ) . ' in 7 days)' ); ?></option>
                    <?php endforeach; ?>
                    <option value="XX">Unknown country</option>
                </select>
                <?php else : ?>
                <span class="aswp-text-muted" style="font-size:12px">Country filter: <a href="<?php echo esc_url( admin_url( 'admin.php?page=aswp-security-geoip' ) ); ?>">install the GeoIP database</a> to record visitor countries.</span>
                <?php endif; ?>
                <select id="filter-method" class="aswp-select" aria-label="HTTP method">
                    <option value="">Any method</option>
                    <?php foreach ( [ 'GET', 'POST', 'HEAD', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' ] as $aswp_m ) : ?>
                        <option value="<?php echo esc_attr( $aswp_m ); ?>"><?php echo esc_html( $aswp_m ); ?></option>
                    <?php endforeach; ?>
                </select>
                <select id="filter-status" class="aswp-select" aria-label="HTTP status">
                    <option value="">Any HTTP status</option>
                    <option value="2xx">2xx - OK</option>
                    <option value="3xx">3xx - Redirects</option>
                    <option value="4xx">4xx - Client errors</option>
                    <option value="403">403 - Forbidden (blocked)</option>
                    <option value="404">404 - Not found</option>
                    <option value="429">429 - Rate limited</option>
                    <option value="5xx">5xx - Server errors</option>
                </select>
                <label class="aswp-filter-checkbox">
                    <input type="checkbox" id="filter-exclude-logged-in" />
                    <span>Exclude logged-in users</span>
                </label>
                <label class="aswp-filter-checkbox" style="margin-left:auto">
                    <span>Rows per page</span>
                    <select id="filter-per-page" class="aswp-select" aria-label="Rows per page">
                        <?php foreach ( \FortressWP\modules\IPManager::LOG_PAGE_SIZES as $aswp_size ) : ?>
                            <option value="<?php echo esc_attr( $aswp_size ); ?>" <?php selected( 50, $aswp_size ); ?>><?php echo esc_html( $aswp_size ); ?></option>
                        <?php endforeach; ?>
                    </select>
                </label>
            </div>
        </div>

        <!-- RESULTS INFO -->
        <div class="aswp-results-info" id="aswp-results-info">
            <span id="results-count">Loading…</span>
            <span class="aswp-results-info__time">Last refreshed: <span id="log-refresh-time">-</span></span>
            <button class="aswp-btn aswp-btn--sm aswp-btn--icon" id="btn-refresh-log" title="Refresh" aria-label="Refresh the log">↻</button>
        </div>

        <!-- LOG TABLE -->
        <div class="aswp-panel aswp-panel--no-header">
            <div class="aswp-table-wrapper aswp-table-wrapper--scroll">
                <table class="aswp-table aswp-table--log" id="visitor-log-table">
                    <thead>
                        <tr>
                            <th class="col-time aswp-sortable" data-sort="time" aria-sort="descending"><button type="button" class="aswp-sort-btn">Time <span class="aswp-sort-arrow" aria-hidden="true">▼</span></button></th>
                            <th class="col-ip aswp-sortable" data-sort="ip"><button type="button" class="aswp-sort-btn">IP <span class="aswp-sort-arrow" aria-hidden="true"></span></button></th>
                            <th class="col-country aswp-sortable" data-sort="country"><button type="button" class="aswp-sort-btn" aria-label="Country"><span aria-hidden="true">🌐</span> <span class="aswp-sort-arrow" aria-hidden="true"></span></button></th>
                            <th class="col-method aswp-sortable" data-sort="method"><button type="button" class="aswp-sort-btn" aria-label="Method">M <span class="aswp-sort-arrow" aria-hidden="true"></span></button></th>
                            <th class="col-page">Page / URL</th>
                            <th class="col-ua">Browser</th>
                            <th class="col-user">User</th>
                            <th class="col-status aswp-sortable" data-sort="status"><button type="button" class="aswp-sort-btn" aria-label="HTTP status">Status <span class="aswp-sort-arrow" aria-hidden="true"></span></button></th>
                            <th class="col-actions"><span class="screen-reader-text">Actions</span></th>
                        </tr>
                    </thead>
                    <tbody id="visitor-log-tbody">
                        <tr class="aswp-loading-row">
                            <td colspan="9" class="aswp-loading-cell">
                                <div class="aswp-spinner"></div> Loading visitor log…
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <!-- PAGINATION -->
            <div class="aswp-pagination" id="aswp-pagination">
                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-first-page" disabled aria-label="First page">«</button>
                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-prev-page" disabled>← Prev</button>
                <span class="aswp-pagination__info">
                    Page <input type="number" id="pagination-page" class="aswp-pagination__input" min="1" value="1" aria-label="Go to page" />
                    of <span id="pagination-pages">1</span>
                </span>
                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-next-page" disabled>Next →</button>
                <button class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-last-page" disabled aria-label="Last page">»</button>
            </div>
        </div>

    </div><!-- /.aswp-page-content -->

<?php require_once __DIR__ . '/_modals.php'; ?>


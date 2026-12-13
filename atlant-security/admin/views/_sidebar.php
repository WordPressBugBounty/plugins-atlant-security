<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
/**
 * Inner sidebar navigation (Nexus SEO style).
 * Rendered by Admin::page_open() - receives $active_slug.
 */
defined( 'ABSPATH' ) || exit;

$menu_items = [
    // Dashboard - pinned first
    [ 'aswp-security',                  'Dashboard',        '&#x25C6;' ],

    // Alphabetical A-Z
    [ 'aswp-security-ai-crawlers',      'AI Crawlers',      '&#x229B;' ],
    [ 'aswp-security-audit',            'Audit Log',        '&#x2630;' ],
    [ 'aswp-security-cron',             'Cron Guard',       '&#x23F1;' ],
    [ 'aswp-security-geoip',            'GeoIP Database',   '&#x2295;' ],
    [ 'aswp-security-hardening',        'Hardening',        '&#x25C8;' ],
    [ 'aswp-security-honeypot',         'Honeypot',         '&#x2B21;' ],
    [ 'aswp-security-ip-mgmt',          'IP Block List',    '&#x2298;' ],
    [ 'aswp-security-whitelist',        'IP Whitelist',     '&#x25CE;' ],
    [ 'aswp-security-login',            'Login Security',   '&#x26B7;' ],
    [ 'aswp-security-notifications',    'Notifications',    '&#x25C9;' ],
    [ 'aswp-security-outbound',         'Outbound Monitor', '&#x21C4;' ],
    [ 'aswp-security-password-policy',  'Password Policy',  '&#x25A1;' ],
    [ 'aswp-security-post-breach',      'Post-Breach',      '&#x229E;' ],
    [ 'aswp-security-rest-api',         'REST API',         '&#x27E1;' ],
    [ 'aswp-security-headers',          'Security Headers', '&#x25E7;' ],
    [ 'aswp-security-sessions',         'Session Security', '&#x25D1;' ],
    [ 'aswp-security-2fa',              'Two-Factor Auth',  '&#x229F;' ],
    [ 'aswp-security-visitor-log',      'Visitor Log',      '&#x25EB;' ],
    [ 'aswp-security-vuln-audit',       'Vuln Audit',       '&#x2690;' ],
    [ 'aswp-security-waf',              'WAF',              '&#x25C6;' ],
];

$bottom_items = [
    [ 'aswp-security-settings',         'Settings',         '&#x2699;' ],
    [ 'aswp-security-about',            'About',            '&#x24D8;' ],
    [ 'aswp-security-setup',            'Setup Wizard',     '&#x2606;' ],
];
?>
<?php
$aswp_active_label = 'Menu';
foreach ( array_merge( $menu_items, $bottom_items ) as [ $aswp_s, $aswp_l ] ) {
    if ( $active_slug === $aswp_s ) {
        $aswp_active_label = $aswp_l;
    }
}
?>
<nav class="aswp-sidebar" aria-label="<?php echo esc_attr( aswp_brand_name() ); ?>">

    <!-- Brand -->
    <div class="aswp-sidebar__brand">
        <img src="<?php echo esc_url( aswp_brand_logo_url() ); ?>"
             alt="<?php echo esc_attr( aswp_brand_name() ); ?>"
             class="aswp-sidebar__brand-logo" />
        <span class="aswp-sidebar__brand-name"><?php echo esc_html( aswp_brand_name() ); ?></span>
    </div>

    <!-- Settings search: every setting on every page, one box -->
    <div class="aswp-sidebar__search" role="search">
        <input type="search"
               id="aswp-settings-search"
               class="aswp-sidebar__search-input"
               placeholder="Search settings…"
               aria-label="Search all settings"
               aria-controls="aswp-search-results"
               aria-expanded="false"
               aria-autocomplete="list"
               role="combobox"
               autocomplete="off"
               spellcheck="false" />
        <kbd class="aswp-sidebar__search-key" aria-hidden="true">/</kbd>
        <div id="aswp-search-results" class="aswp-search-results" role="listbox" aria-label="Matching settings" hidden></div>
    </div>

    <!-- Small screens: the list collapses behind this button -->
    <button type="button" class="aswp-sidebar__toggle" aria-expanded="false" aria-controls="aswp-sidebar-nav">
        <span aria-hidden="true">☰</span> <?php echo esc_html( $aswp_active_label ); ?>
        <span class="aswp-sidebar__toggle-hint">All pages</span>
    </button>

    <!-- Main nav -->
    <div class="aswp-sidebar__nav" id="aswp-sidebar-nav">
        <?php foreach ( $menu_items as [ $slug, $label, $icon ] ) : ?>
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . $slug ) ); ?>"
               class="aswp-sidebar__item<?php echo $active_slug === $slug ? ' aswp-sidebar__item--active' : ''; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- static CSS class ?>"<?php echo $active_slug === $slug ? ' aria-current="page"' : ''; ?>>
                <span class="aswp-sidebar__icon" aria-hidden="true"><?php echo wp_kses( $icon, [] ); ?></span>
                <?php echo esc_html( $label ); ?>
            </a>
        <?php endforeach; ?>

        <div class="aswp-sidebar__sep" role="separator"></div>

        <?php foreach ( $bottom_items as [ $slug, $label, $icon ] ) : ?>
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . $slug ) ); ?>"
               class="aswp-sidebar__item<?php echo $active_slug === $slug ? ' aswp-sidebar__item--active' : ''; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- static CSS class ?>"<?php echo $active_slug === $slug ? ' aria-current="page"' : ''; ?>>
                <span class="aswp-sidebar__icon" aria-hidden="true"><?php echo wp_kses( $icon, [] ); ?></span>
                <?php echo esc_html( $label ); ?>
            </a>
        <?php endforeach; ?>
    </div>

    <!-- Footer -->
    <div class="aswp-sidebar__footer">
        v<?php echo esc_html( ASWP_VERSION ); ?>
    </div>

</nav>

<?php defined( 'ABSPATH' ) || exit; // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function ?>
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🔒</span>
            <div><h1 class="aswp-page-title">Hardening Status</h1><p class="aswp-page-sub">WordPress security hardening checklist</p></div>
        </div>
    </div>
    <div class="aswp-page-content">
    <?php
    // Rows are either an option (one-click Enable / Disable, with the
    // catalogue's warning as a confirm where switching it on can break
    // something) or a verified fact about the server. 'state' is ok, risk
    // or unknown; unknown means the check could not be carried out and
    // says why, instead of guessing either way.
    $aswp_catalog = class_exists( '\FortressWP\HardeningCatalog' ) ? \FortressWP\HardeningCatalog::options() : [];
    $aswp_option_row = static function ( string $opt, bool $default ) use ( $aswp_catalog ): array {
        $meta = $aswp_catalog[ $opt ] ?? [ 'label' => $opt, 'desc' => '', 'warn' => '' ];
        $on   = (bool) get_option( $opt, $default );
        return [
            'label' => $meta['label'],
            'state' => $on ? 'ok' : 'risk',
            'opt'   => $opt,
            'desc'  => $meta['desc'],
            'warn'  => $meta['warn'] ?? '',
            'on'    => $on,
        ];
    };

    $aswp_debug_on = defined( 'WP_DEBUG' ) && WP_DEBUG;
    $aswp_debug_display = $aswp_debug_on && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY );
    $aswp_debug_fix = "Open wp-config.php and set:\n\ndefine( 'WP_DEBUG', false );\ndefine( 'WP_DEBUG_DISPLAY', false );\n\nIf you need debugging on a live site for a while, keep WP_DEBUG on but add define( 'WP_DEBUG_DISPLAY', false ); and define( 'WP_DEBUG_LOG', true ); so errors go to wp-content/debug.log instead of the page. That log is then public unless your server blocks it; the Vulnerability Audit checks for that.";

    // The two server checks: verified by self-request, not by option value.
    $aswp_ug = class_exists( '\FortressWP\modules\UploadsGuard' ) ? \FortressWP\modules\UploadsGuard::status() : null;
    if ( $aswp_ug ) {
        $aswp_exec_state = [ 'protected' => 'ok', 'unverified' => 'unknown' ][ $aswp_ug['verdict'] ] ?? 'risk';
        $aswp_list_state = [ 'off' => 'ok', 'on' => 'risk' ][ $aswp_ug['listing'] ] ?? 'unknown';
        $aswp_list_desc  = match ( $aswp_ug['listing'] ) {
            'off'   => 'Verified: requesting an uploads folder in a browser does not list its files' . ( $aswp_ug['checked_at'] ? ' (checked ' . human_time_diff( $aswp_ug['checked_at'], time() ) . ' ago)' : '' ) . '.',
            'on'    => 'The server lists the contents of upload folders to anyone who asks. Visitors can browse every file you ever uploaded, including ones not linked from the site.',
            default => 'Could not verify: the site could not request itself. Check by opening ' . $aswp_ug['url'] . '/ in a private browser window; a page titled "Index of" means listing is on.',
        };
    }

    $checks = [
        $aswp_option_row( 'aswp_disable_file_editor', true ),
        [
            'label' => 'WordPress Debug Mode Off',
            'state' => $aswp_debug_on ? 'risk' : 'ok',
            'desc'  => $aswp_debug_display
                ? 'WP_DEBUG is on and errors are printed into pages, which shows visitors file paths, database table names and plugin internals.'
                : ( $aswp_debug_on ? 'WP_DEBUG is on. Errors are not printed into pages, but may be written to wp-content/debug.log.' : 'Debug output is off, so errors do not leak paths and internals to visitors.' ),
            'fix'   => $aswp_debug_fix,
        ],
        $aswp_option_row( 'aswp_block_xmlrpc', true ),
        $aswp_option_row( 'aswp_hide_wp_version', true ),
        $aswp_option_row( 'aswp_block_rest_users', true ),
        $aswp_option_row( 'aswp_block_author_enum', true ),
        // Author URLs: measured, not the setting echoed back. On, but a
        // published author's URL still shows the login (an account with no
        // other display name, or one another plugin keeps rewriting): risk.
        ( static function () use ( $aswp_option_row ): array {
            $row           = $aswp_option_row( 'aswp_mask_author_slug', false );
            $row['reload'] = true; // so the Author URLs panel below appears with the result
            if ( $row['on'] && class_exists( '\FortressWP\modules\AuthorSlug' ) ) {
                $state  = \FortressWP\modules\AuthorSlug::audit_users();
                $open   = count( $state['leaking'] ) + count( $state['needs_name'] ) + count( $state['broken'] );
                $shared = count( $state['other_sites'] );
                if ( $open + $shared > 0 ) {
                    $row['state']  = 'risk';
                    $row['desc']   = trim(
                        ( $open ? $open . ' author URL(s) still show a username or are not usable.' : '' )
                        . ( $shared ? ' ' . $shared . ' more belong to other sites of this network too: only a network administrator can change them.' : '' )
                    );
                    $row['anchor'] = '#aswp-author-urls';
                }
            }
            return $row;
        } )(),
        $aswp_option_row( 'aswp_log_enabled', true ),
        // HTTPS for admin: the status is what WordPress is actually doing
        // (force_ssl_admin()), not whether the box is ticked.
        ( static function () use ( $aswp_option_row ): array {
            $row = $aswp_option_row( 'aswp_force_ssl_admin', false );
            if ( ! class_exists( '\FortressWP\modules\Hardening' ) ) {
                return $row;
            }
            $aswp_ssl     = \FortressWP\modules\Hardening::https_admin_status();
            $row['state'] = [ 'ok' => 'ok', 'pending' => 'unknown' ][ $aswp_ssl['state'] ] ?? 'risk';
            if ( 'ok' !== $row['state'] ) {
                $row['desc'] = $aswp_ssl['desc'];
            } elseif ( ! $row['on'] ) {
                // WordPress forces it by itself when the site address is https.
                $row['desc'] = 'WordPress already redirects the login page and wp-admin to HTTPS, because the site address starts with https://.';
                $row['opt']  = null;
            }
            return $row;
        } )(),
    ];
    if ( $aswp_ug ) {
        $checks[] = [
            'label'  => 'PHP Execution in Uploads Blocked',
            'state'  => $aswp_exec_state,
            'opt'    => $aswp_ug['enabled'] ? null : 'aswp_block_php_uploads',
            'reload' => true,
            'desc'   => \FortressWP\modules\UploadsGuard::describe( $aswp_ug ),
            'extra'  => '<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="aswp-ug-recheck">Re-check</button>',
            'anchor' => 'ok' === $aswp_exec_state ? '' : '#aswp-uploads-rules',
        ];
        $checks[] = [
            'label' => 'Directory Listing Disabled',
            'state' => $aswp_list_state,
            'desc'  => $aswp_list_desc,
            'extra' => 'risk' === $aswp_list_state && ! $aswp_ug['index_file']
                ? '<button type="button" class="aswp-btn aswp-btn--sm aswp-btn--primary" id="aswp-ug-index">Add index file</button>'
                : '',
            'anchor' => 'ok' === $aswp_list_state ? '' : '#aswp-uploads-rules',
        ];
    }
    $checks[] = $aswp_option_row( 'aswp_auto_update_plugins', false );
    $checks[] = $aswp_option_row( 'aswp_auto_update_themes', false );

    $pass    = count( array_filter( $checks, fn( $c ) => 'ok' === $c['state'] ) );
    $unknown = count( array_filter( $checks, fn( $c ) => 'unknown' === $c['state'] ) );
    $total   = count( $checks );
    $pct     = $total ? round( ( $pass / $total ) * 100 ) : 0;
    ?>
    <div class="aswp-score-bar-wrap">
        <div class="aswp-score-bar">
            <div class="aswp-score-bar__fill" style="width:<?php echo esc_attr( $pct ); ?>%; background: <?php echo esc_attr( $pct >= 80 ? '#1e8449' : ( $pct >= 50 ? '#e67e22' : '#c0392b' ) ); ?>;"></div>
        </div>
        <span class="aswp-score-label"><?php echo esc_html( $pass ); ?>/<?php echo esc_html( $total ); ?> checks passed (<?php echo esc_html( $pct ); ?>%)<?php echo $unknown ? ', ' . esc_html( $unknown ) . ' could not be verified' : ''; ?></span>
    </div>
    <div class="aswp-panel aswp-panel--no-header">
        <div class="aswp-table-wrapper">
            <table class="aswp-table">
                <thead><tr><th>Check</th><th>Status</th><th>What it means</th><th>Action</th></tr></thead>
                <tbody>
                    <?php foreach ( $checks as $c ) : ?>
                        <?php $aswp_opt = $c['opt'] ?? null; ?>
                        <tr class="<?php echo 'ok' === $c['state'] ? '' : 'aswp-row--warning'; ?>">
                            <td class="aswp-td-wrap"><?php echo esc_html( $c['label'] ); ?></td>
                            <td class="aswp-td-badge">
                                <?php if ( 'ok' === $c['state'] ) : ?>
                                    <span class="aswp-badge aswp-badge--green">&#10003; Secure</span>
                                <?php elseif ( 'unknown' === $c['state'] ) : ?>
                                    <span class="aswp-badge aswp-badge--orange">? Unverified</span>
                                <?php else : ?>
                                    <span class="aswp-badge aswp-badge--red">&#10007; At Risk</span>
                                <?php endif; ?>
                            </td>
                            <td class="aswp-td-wrap">
                                <small><?php echo esc_html( $c['desc'] ); ?><?php if ( ! empty( $c['anchor'] ) ) : ?> <a href="<?php echo esc_attr( $c['anchor'] ); ?>">Details below.</a><?php endif; ?></small>
                                <?php if ( 'ok' !== $c['state'] && ! empty( $c['fix'] ) ) : ?>
                                    <?php // In the wide column: in the Action column the text was cut off (until 1.1.46). ?>
                                    <details class="aswp-howto">
                                        <summary>How to fix</summary>
                                        <pre><?php echo esc_html( $c['fix'] ); ?></pre>
                                    </details>
                                <?php endif; ?>
                            </td>
                            <td class="aswp-hardening-actions">
                                <?php if ( $aswp_opt && empty( $c['on'] ) ) : ?>
                                    <button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-toggle-setting"
                                            data-option="<?php echo esc_attr( $aswp_opt ); ?>"
                                            data-value="1"
                                            <?php if ( ! empty( $c['warn'] ) ) : ?>data-confirm="<?php echo esc_attr( $c['warn'] ); ?>"<?php endif; ?>
                                            <?php if ( ! empty( $c['reload'] ) ) : ?>data-reload="1"<?php endif; ?>>Enable</button>
                                <?php elseif ( $aswp_opt ) : ?>
                                    <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-toggle-setting"
                                            data-option="<?php echo esc_attr( $aswp_opt ); ?>"
                                            data-value="0"
                                            data-confirm="<?php echo esc_attr( 'Turn off "' . $c['label'] . '"?' ); ?>"
                                            <?php if ( ! empty( $c['reload'] ) ) : ?>data-reload="1"<?php endif; ?>>Disable</button>
                                <?php endif; ?>
                                <?php if ( ! empty( $c['extra'] ) ) : ?>
                                    <?php echo wp_kses( $c['extra'], [ 'button' => [ 'type' => [], 'class' => [], 'id' => [] ] ] ); ?>
                                <?php endif; ?>
                                <?php if ( ! $aswp_opt && empty( $c['extra'] ) ) : ?>
                                    <span class="aswp-text-muted"><?php echo ( 'ok' !== $c['state'] && ! empty( $c['fix'] ) ) ? 'Manual' : '-'; ?></span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

    <?php if ( $aswp_ug && ( 'ok' !== $aswp_exec_state || 'ok' !== $aswp_list_state ) ) : ?>
    <div class="aswp-panel" id="aswp-uploads-rules">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Uploads folder rules</h2>
            <span class="aswp-badge aswp-badge--gray">Server: <?php echo esc_html( $aswp_ug['server'] ); ?></span>
        </div>
        <div class="aswp-form-body">
            <p class="aswp-desc" style="margin:0 0 12px">
                Both checks above are verified by the site requesting itself: a throwaway PHP file is placed in
                <code><?php echo esc_html( $aswp_ug['path'] ); ?></code> and fetched over HTTP, then deleted, and an upload folder is requested to see whether the server lists it.
                <?php if ( 'apache' === $aswp_ug['server'] || 'unknown' === $aswp_ug['server'] ) : ?>
                    Atlant writes the rules below into <code>wp-content/uploads/.htaccess</code>
                    (<?php echo esc_html( [ 'written' => 'present', 'missing' => 'not present', 'unwritable' => 'could not be written', 'rejected' => 'rejected by the server' ][ $aswp_ug['rules'] ] ?? $aswp_ug['rules'] ); ?>).
                    If the self-test still fails with the file in place, the server is ignoring <code>.htaccess</code> for that folder; ask your host for <code>AllowOverride AuthConfig Limit Options</code> on <code>wp-content/uploads</code>, or to add the rules to the virtual host.
                <?php else : ?>
                    This server does not read <code>.htaccess</code>, so the rule belongs in its configuration. Paste the snippet, reload the server, then click Re-check.
                <?php endif; ?>
            </p>
            <?php if ( 'nginx' === $aswp_ug['server'] ) : ?>
                <pre class="aswp-code-block"><?php echo esc_html( $aswp_ug['nginx_snippet'] ); ?></pre>
            <?php elseif ( 'iis' === $aswp_ug['server'] ) : ?>
                <pre class="aswp-code-block"><?php echo esc_html( $aswp_ug['iis_snippet'] ); ?></pre>
            <?php else : ?>
                <pre class="aswp-code-block"><?php echo esc_html( \FortressWP\modules\UploadsGuard::htaccess_rules() ); ?></pre>
                <?php if ( 'caddy' === $aswp_ug['server'] ) : ?>
                    <p class="aswp-desc">Caddy does not read .htaccess either. The equivalent is a <code>@phpUploads path_regexp</code> matcher with <code>respond @phpUploads 403</code> above the php_fastcgi directive.</p>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
    <?php endif; ?>

    <?php
    // ── Author URL management ────────────────────────────────────────────
    $aswp_slug_masking = (bool) get_option( 'aswp_mask_author_slug', false );
    $aswp_has_module   = class_exists( '\FortressWP\modules\AuthorSlug' );
    $aswp_state        = [ 'needs_name' => [], 'leaking' => [], 'broken' => [], 'masked' => 0 ];
    $aswp_restorable   = 0;
    if ( $aswp_has_module ) {
        $aswp_state      = \FortressWP\modules\AuthorSlug::audit_users();
        $aswp_restorable = \FortressWP\modules\AuthorSlug::restorable_count();
    }
    ?>
    <?php if ( $aswp_has_module && ( $aswp_slug_masking || $aswp_restorable > 0 || ! empty( $aswp_state['broken'] ) ) ) : ?>
    <div class="aswp-panel" id="aswp-author-urls">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Author URLs</h2>
            <span class="aswp-badge <?php echo empty( $aswp_state['broken'] ) ? 'aswp-badge--blue' : 'aswp-badge--red'; ?>">
                <?php echo esc_html( $aswp_state['masked'] ); ?> hidden<?php
                    if ( ! empty( $aswp_state['broken'] ) ) {
                        echo ', ' . esc_html( count( $aswp_state['broken'] ) ) . ' broken';
                    }
                ?>
            </span>
        </div>
        <div class="aswp-form-body">

            <?php if ( ! empty( $aswp_state['broken'] ) ) : ?>
            <div class="aswp-notice aswp-notice--error" style="margin-bottom:14px">
                <strong>These author URLs are not usable and need rebuilding.</strong>
                Atlant Security 1.1.31 could write an empty or meaningless slug when a display name used a non-Latin script (Cyrillic, Greek, CJK, Arabic, Hebrew), because WordPress strips the encoded characters on save. Click <strong>Rebuild author URLs</strong> below to fix them.
                <ul style="margin:8px 0 0 18px">
                    <?php foreach ( $aswp_state['broken'] as $aswp_u ) : ?>
                        <li><code><?php echo esc_html( $aswp_u->user_login ); ?></code> &rarr; <code>/author/<?php echo esc_html( $aswp_u->user_nicename ); ?>/</code></li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <?php endif; ?>

            <p class="aswp-desc" style="margin-bottom:14px">
                Author archives stay exactly where they are. Only the URL slug changes, and it is built from each user's <strong>display name</strong> instead of their login name. Previous author URLs keep working: they are redirected to the new one, so links already published do not break.
            </p>

            <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px">
                <button type="button" class="aswp-btn aswp-btn--primary" id="aswp-regen-author-slugs">Rebuild author URLs from display names</button>
                <button type="button" class="aswp-btn aswp-btn--secondary" id="aswp-restore-author-slugs"
                        <?php disabled( 0, $aswp_restorable ); ?>>Restore original author URLs<?php echo $aswp_restorable ? ' (' . esc_html( $aswp_restorable ) . ')' : ''; ?></button>
            </div>
            <div id="aswp-author-slug-result" class="aswp-form-result" style="display:none;margin-bottom:12px"></div>

            <p class="aswp-desc" style="margin-bottom:14px">
                <strong>Rebuild</strong> rewrites every author URL from the current display names, including ones you set by hand. <strong>Restore</strong> puts back the slug each user had before Atlant Security first changed it. Both are logged in the Audit Log, and every change is verified after writing: if another plugin overrides the slug, the original is put straight back rather than left in an unexpected state.
            </p>

            <?php if ( ! empty( $aswp_state['other_sites'] ) ) : ?>
            <div class="aswp-notice aswp-notice--warn" style="margin-bottom:14px">
                <strong><?php echo esc_html( count( $aswp_state['other_sites'] ) ); ?> account(s) belong to other sites of this network too, or are super admins.</strong>
                An author URL is one setting for the whole network, so only a network administrator can change theirs: ask them to click <strong>Rebuild</strong> on this site. An account whose display name is the same as its username needs a different display name first.
                <ul style="margin:8px 0 0 18px">
                    <?php foreach ( $aswp_state['other_sites'] as $aswp_u ) : ?>
                        <li><code><?php echo esc_html( $aswp_u->user_login ); ?></code> &rarr; <code>/author/<?php echo esc_html( $aswp_u->user_nicename ); ?>/</code></li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <?php endif; ?>

            <?php if ( ! empty( $aswp_state['needs_name'] ) ) : ?>
            <div class="aswp-notice aswp-notice--warn">
                <strong><?php echo esc_html( count( $aswp_state['needs_name'] ) ); ?> account(s) still show a username.</strong>
                Either the display name is identical to the login name, so there is nothing to build a different URL from, or it cannot be turned into a URL-safe name on this server.
                <p style="margin:8px 0">
                    Open <a href="<?php echo esc_url( admin_url( 'users.php' ) ); ?>">Users</a>, edit the account, fill in <em>First Name</em> and <em>Last Name</em>, then set <em>Display name publicly as</em> to something that is <strong>not</strong> the username, and Update. The author URL is rewritten on save. The login name itself never changes, so nobody has to learn a new sign-in name.
                </p>
                <?php if ( ! function_exists( 'transliterator_transliterate' ) ) : ?>
                <p style="margin:8px 0">
                    <strong>Note:</strong> the PHP <code>intl</code> extension is not installed on this server, so display names written in Cyrillic, Greek, Chinese, Japanese, Arabic or Hebrew cannot be converted into a Latin URL. Atlant Security refuses to write a slug it cannot produce cleanly rather than leave a meaningless URL behind. Ask your host to enable <code>intl</code>, or give these accounts a Latin display name.
                </p>
                <?php endif; ?>
                <ul style="margin:0 0 0 18px">
                    <?php foreach ( $aswp_state['needs_name'] as $aswp_u ) : ?>
                        <li>
                            <code><?php echo esc_html( $aswp_u->user_login ); ?></code>
                            &rarr; <code>/author/<?php echo esc_html( $aswp_u->user_nicename ); ?>/</code>
                            <a href="<?php echo esc_url( get_edit_user_link( $aswp_u->ID ) ); ?>">Set a display name</a>
                        </li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <?php endif; ?>

            <p class="aswp-desc" style="margin-top:12px">
                Accounts with no published posts are not listed: WordPress only exposes an author archive, and only lists a user in <code>wp-sitemap-users-1.xml</code>, once that user has published something.
            </p>

        </div>
    </div>
    <?php endif; ?>
    </div><!-- /.aswp-page-content -->

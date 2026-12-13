<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$policies_enabled = (bool) get_option( 'aswp_rest_policies_enabled', true );
$policies         = \FortressWP\modules\RestApiPolicy::get_policies();
$namespaces       = [];

// REST server may not be initialised during admin page load.
if ( did_action( 'rest_api_init' ) ) {
    $namespaces = \FortressWP\modules\RestApiPolicy::get_available_namespaces();
} else {
    do_action( 'rest_api_init', rest_get_server() ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- triggering WP core hook
    $namespaces = \FortressWP\modules\RestApiPolicy::get_available_namespaces();
}

// Quick stats.
$total_policies    = count( $policies );
$auth_policies     = count( array_filter( $policies, fn( $p ) => ! empty( $p['auth_required'] ) ) );
$rl_policies       = count( array_filter( $policies, fn( $p ) => ! empty( $p['rate_limit'] ) && (int) $p['rate_limit'] > 0 ) );
$disabled_policies = count( array_filter( $policies, fn( $p ) => ! empty( $p['disabled'] ) ) );
$active_policies   = $total_policies - $disabled_policies;

$all_methods = [ 'GET', 'POST', 'PUT', 'DELETE', 'PATCH' ];
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x1F50C;</span>
            <div>
                <h1 class="aswp-page-title">REST API Policies</h1>
                <p class="aswp-page-sub">Per-route security rules for the WordPress REST API</p>
            </div>
        </div>
        <div class="aswp-page-header__right">
            <button class="aswp-btn aswp-btn--primary" id="btn-save-rest-policies">Save Policies</button>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">

        <div class="aswp-col-main">

            <!-- ══ MASTER TOGGLE + INFO ══════════════════════════════════════════ -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Policy Engine</h2>
                    <span class="aswp-badge <?php echo $policies_enabled ? 'aswp-badge--green' : 'aswp-badge--gray'; ?>" id="rest-policies-status-badge">
                        <?php echo $policies_enabled ? 'Active' : 'Disabled'; ?>
                    </span>
                </div>
                <div class="aswp-form-body">
                    <div class="aswp-form-row aswp-form-row--toggle">
                        <div>
                            <strong>Enable REST API Policies</strong>
                            <p class="aswp-desc">When enabled, all incoming REST API requests are evaluated against your policy rules</p>
                        </div>
                        <label class="aswp-toggle">
                            <input type="checkbox" id="rest-policies-enabled" <?php checked( $policies_enabled ); ?> />
                            <span class="aswp-toggle__slider"></span>
                        </label>
                    </div>
                    <div class="aswp-notice aswp-notice--info">
                        Every policy that matches a request is applied; the request must pass all of them. Whitelisted IPs bypass all policies.
                    </div>
                </div>
            </div>

            <!-- ══ ACTIVE POLICIES TABLE ═════════════════════════════════════════ -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">
                        Active Policies
                        <span class="aswp-badge aswp-badge--blue"><?php echo esc_html( $total_policies ); ?></span>
                    </h2>
                </div>
                <div class="aswp-table-wrapper">
                    <table class="aswp-table" id="rest-policies-table" data-policies="<?php echo esc_attr( wp_json_encode( array_values( $policies ) ) ); ?>">
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Namespace</th>
                                <th>Route</th>
                                <th>Auth Required</th>
                                <th>Methods</th>
                                <th>Rate Limit</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if ( empty( $policies ) ) : ?>
                                <tr>
                                    <td colspan="8" class="aswp-empty-cell">No policies configured. Add your first policy below.</td>
                                </tr>
                            <?php else : ?>
                                <?php foreach ( $policies as $index => $policy ) :
                                    $is_disabled = ! empty( $policy['disabled'] );
                                    $policy_id   = isset( $policy['id'] ) ? $policy['id'] : '';
                                    $namespace   = isset( $policy['namespace'] ) ? $policy['namespace'] : '';
                                    $route       = isset( $policy['route_pattern'] ) ? $policy['route_pattern'] : '';
                                    $auth_req    = ! empty( $policy['auth_required'] );
                                    $methods     = isset( $policy['methods'] ) && is_array( $policy['methods'] ) ? $policy['methods'] : [];
                                    $rate_limit  = isset( $policy['rate_limit'] ) ? (int) $policy['rate_limit'] : 0;
                                    $description = isset( $policy['description'] ) ? $policy['description'] : '';
                                ?>
                                <tr class="<?php echo $is_disabled ? 'aswp-row--muted' : ''; ?>" data-policy-id="<?php echo esc_attr( $policy_id ); ?>">
                                    <td><strong><?php echo esc_html( $index + 1 ); ?></strong></td>
                                    <td><code><?php echo esc_html( $namespace ?: '*' ); ?></code></td>
                                    <td>
                                        <?php if ( $route ) : ?>
                                            <code><?php echo esc_html( $route ); ?></code>
                                            <?php
                                            // Until 1.1.43 saving removed every backslash from a pattern
                                            // ("\d+" became "d+"). What was typed cannot be recovered,
                                            // so a pattern that looks like that is pointed out.
                                            if ( is_string( $route ) && 0 !== strpos( (string) $policy_id, 'default_' )
                                                 && \FortressWP\modules\RestApiPolicy::pattern_looks_damaged( $route ) ) : ?>
                                                <br><small class="aswp-desc"><span class="aswp-badge aswp-badge--orange">Check</span> This pattern may have lost a backslash when it was saved by an earlier version (<code>\d+</code> was stored as <code>d+</code>). If so, click Edit, type the pattern again and update the policy.</small>
                                            <?php endif; ?>
                                        <?php else : ?>
                                            <em>All routes</em>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ( $auth_req ) : ?>
                                            <span class="aswp-badge aswp-badge--green">Yes</span>
                                        <?php else : ?>
                                            <span class="aswp-badge aswp-badge--gray">No</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ( ! empty( $methods ) ) : ?>
                                            <?php foreach ( $methods as $m ) : ?>
                                                <span class="aswp-badge aswp-badge--blue"><?php echo esc_html( strtoupper( $m ) ); ?></span>
                                            <?php endforeach; ?>
                                        <?php else : ?>
                                            <span class="aswp-badge aswp-badge--gray">Any</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ( $rate_limit > 0 ) : ?>
                                            <strong><?php echo esc_html( $rate_limit ); ?></strong>/min
                                        <?php else : ?>
                                            &infin;
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if ( $is_disabled ) : ?>
                                            <span class="aswp-badge aswp-badge--red">Disabled</span>
                                        <?php else : ?>
                                            <span class="aswp-badge aswp-badge--green">Enabled</span>
                                        <?php endif; ?>
                                    </td>
                                    <td class="aswp-actions-cell">
                                        <button class="aswp-btn aswp-btn--sm aswp-btn--ghost aswp-edit-policy-btn"
                                                data-policy-id="<?php echo esc_attr( $policy_id ); ?>">Edit</button>
                                        <button class="aswp-btn aswp-btn--sm aswp-btn--danger aswp-delete-policy-btn"
                                                data-policy-id="<?php echo esc_attr( $policy_id ); ?>">Delete</button>
                                    </td>
                                </tr>
                                <?php if ( $description ) : ?>
                                <tr class="aswp-row--description <?php echo $is_disabled ? 'aswp-row--muted' : ''; ?>">
                                    <td></td>
                                    <td colspan="7"><small class="aswp-desc"><?php echo esc_html( $description ); ?></small></td>
                                </tr>
                                <?php endif; ?>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- ══ ADD NEW POLICY ════════════════════════════════════════════════ -->
            <div class="aswp-panel" id="add-policy-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">Add New Policy</h2>
                </div>
                <div class="aswp-form-body">

                    <div class="aswp-form-row">
                        <label class="aswp-label">Namespace</label>
                        <select id="policy-namespace" class="aswp-input">
                            <option value="">All namespaces</option>
                            <?php foreach ( $namespaces as $ns ) : ?>
                                <option value="<?php echo esc_attr( $ns ); ?>"><?php echo esc_html( $ns ); ?></option>
                            <?php endforeach; ?>
                            <option value="__custom__">Custom (type below)</option>
                        </select>
                        <input type="text" id="policy-namespace-custom" class="aswp-input" placeholder="e.g. my-plugin/v1" style="display:none; margin-top:8px;" />
                    </div>

                    <div class="aswp-form-row">
                        <label class="aswp-label">Route Pattern</label>
                        <input type="text" id="policy-route" class="aswp-input" placeholder="e.g. /wp/v2/users or #^/wp/v2/users/\d+$#" autocomplete="off" />
                        <p class="aswp-desc">The start of a route, such as <code>/wp/v2/users</code>, or a regular expression with delimiters, such as <code>#^/wp/v2/users/\d+$#</code>. Upper and lower case are treated alike. Leave empty to match all routes in the namespace.</p>
                    </div>

                    <div class="aswp-form-row aswp-form-row--toggle">
                        <div>
                            <strong>Auth Required</strong>
                            <p class="aswp-desc">Block unauthenticated requests matching this policy</p>
                        </div>
                        <label class="aswp-toggle">
                            <input type="checkbox" id="policy-auth-required" />
                            <span class="aswp-toggle__slider"></span>
                        </label>
                    </div>

                    <div class="aswp-form-row">
                        <label class="aswp-label">Allowed Methods</label>
                        <div class="aswp-checkbox-group">
                            <?php foreach ( $all_methods as $method ) : ?>
                                <label class="aswp-checkbox-label">
                                    <input type="checkbox" class="policy-method-cb" value="<?php echo esc_attr( $method ); ?>" />
                                    <?php echo esc_html( $method ); ?>
                                </label>
                            <?php endforeach; ?>
                        </div>
                        <p class="aswp-desc">Leave all unchecked to allow any method. HEAD and OPTIONS requests are allowed wherever GET is.</p>
                    </div>

                    <div class="aswp-form-row">
                        <label class="aswp-label">Rate Limit (per minute)</label>
                        <input type="number" id="policy-rate-limit" class="aswp-input aswp-input--sm" min="0" placeholder="0 = unlimited" value="0" />
                        <p class="aswp-desc">Maximum requests per minute per IP, counted across every route this policy matches. Set to 0 for unlimited.</p>
                    </div>

                    <div class="aswp-form-row">
                        <label class="aswp-label">Description</label>
                        <input type="text" id="policy-description" class="aswp-input" placeholder="Brief description of this policy rule" autocomplete="off" />
                    </div>

                    <button class="aswp-btn aswp-btn--primary" id="btn-add-policy">Add Policy</button>
                    <div id="add-policy-result" class="aswp-form-result" style="display:none;"></div>

                </div>
            </div>

        </div><!-- /.aswp-col-main -->

        <!-- ══ SIDEBAR ═══════════════════════════════════════════════════════ -->
        <div class="aswp-col-side">

            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Quick Stats</h2></div>
                <div style="padding:20px; display:flex; flex-direction:column; gap:16px;">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span>Total Policies</span>
                        <strong><?php echo esc_html( $total_policies ); ?></strong>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span>Active</span>
                        <span class="aswp-badge aswp-badge--green"><?php echo esc_html( $active_policies ); ?></span>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span>Disabled</span>
                        <span class="aswp-badge aswp-badge--gray"><?php echo esc_html( $disabled_policies ); ?></span>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span>Require Auth</span>
                        <span class="aswp-badge aswp-badge--orange"><?php echo esc_html( $auth_policies ); ?></span>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span>Rate Limited</span>
                        <span class="aswp-badge aswp-badge--blue"><?php echo esc_html( $rl_policies ); ?></span>
                    </div>
                </div>
            </div>

            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">How Policies Work</h2></div>
                <div class="aswp-form-body" style="padding:12px 20px;">
                    <ul class="aswp-wl-tips">
                        <li><strong>All matching policies apply</strong> &mdash; a request has to pass each one</li>
                        <li><strong>Namespace</strong> &mdash; matches the REST API namespace prefix</li>
                        <li><strong>Route pattern</strong> &mdash; regex tested against the full route</li>
                        <li><strong>Auth required</strong> &mdash; blocks unauthenticated users</li>
                        <li><strong>Methods</strong> &mdash; restricts allowed HTTP methods</li>
                        <li><strong>Rate limit</strong> &mdash; sliding-window per IP per minute, one count per policy</li>
                    </ul>
                    <div class="aswp-notice aswp-notice--info" style="margin-top:12px; font-size:.8rem;">
                        Whitelisted IPs always bypass all REST API policies. Administrators and users who can edit posts are not rate limited by a policy. The built-in policies never stop a logged-in user from reaching their own account (<code>/wp/v2/users/me</code>).
                    </div>
                </div>
            </div>

            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Detected Namespaces</h2></div>
                <div style="padding:16px 20px;">
                    <?php if ( empty( $namespaces ) ) : ?>
                        <p class="aswp-desc">No REST namespaces detected.</p>
                    <?php else : ?>
                        <?php foreach ( $namespaces as $ns ) : ?>
                            <div style="margin-bottom:4px;"><code><?php echo esc_html( $ns ); ?></code></div>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </div>
            </div>

        </div><!-- /.aswp-col-side -->

    </div><!-- /.aswp-main-grid -->
    </div><!-- /.aswp-page-content -->

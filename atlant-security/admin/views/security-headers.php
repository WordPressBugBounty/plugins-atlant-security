<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\SecurityHeaders;

$grade  = SecurityHeaders::compute_grade();
$status = SecurityHeaders::get_header_status();
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#x1f6e1;&#xfe0f;</span>
            <div>
                <h1 class="aswp-page-title">Security Headers</h1>
                <p class="aswp-page-sub">Configure HTTP security headers to protect against XSS, clickjacking, and data leakage</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">

        <!-- MAIN COLUMN -->
        <div class="aswp-col-main">

        <div id="settings-saved-notice" class="aswp-notice aswp-notice--success" style="display:none;">Settings saved.</div>

        <!-- ── MASTER SWITCH ─────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Send security headers</strong>
                        <p class="aswp-desc">Master switch for every header on this page. Off, the plugin sends only the minimal fallback set (nosniff, SAMEORIGIN, Referrer-Policy).</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_headers_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_headers_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── HSTS ──────────────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">HTTP Strict Transport Security (HSTS)</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable HSTS</strong>
                        <p class="aswp-desc">Force browsers to use HTTPS for all future requests. Only works if your site already has SSL.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_hsts_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_hsts_enabled', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row">
                    <label class="aswp-label">Max Age (seconds)</label>
                    <input type="number" name="aswp_hsts_max_age" class="aswp-input aswp-input--sm aswp-setting-input"
                           value="<?php echo esc_attr( get_option( 'aswp_hsts_max_age', 31536000 ) ); ?>"
                           min="300" max="63072000" />
                    <p class="aswp-desc">31536000 = 1 year (recommended). Browsers remember HTTPS preference for this duration.</p>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Include Subdomains</strong>
                        <p class="aswp-desc">Apply HSTS to all subdomains as well</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_hsts_subdomains" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_hsts_subdomains', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Preload</strong>
                        <p class="aswp-desc">Allow your domain to be added to browser HSTS preload lists. Requires includeSubDomains and max-age >= 1 year.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_hsts_preload" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_hsts_preload', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── X-FRAME-OPTIONS ───────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">X-Frame-Options</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable X-Frame-Options</strong>
                        <p class="aswp-desc">Prevents your site from being embedded in iframes on other domains (clickjacking protection)</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_xframe_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_xframe_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row">
                    <label class="aswp-label">Value</label>
                    <select name="aswp_xframe_value" class="aswp-input aswp-input--sm aswp-setting-input">
                        <option value="DENY"       <?php selected( get_option( 'aswp_xframe_value', 'SAMEORIGIN' ), 'DENY' ); ?>>DENY (block all framing)</option>
                        <option value="SAMEORIGIN" <?php selected( get_option( 'aswp_xframe_value', 'SAMEORIGIN' ), 'SAMEORIGIN' ); ?>>SAMEORIGIN (allow same domain)</option>
                    </select>
                </div>
            </div>
        </div>

        <!-- ── CONTENT-TYPE & REFERRER ───────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Content Sniffing & Referrer Policy</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>X-Content-Type-Options: nosniff</strong>
                        <p class="aswp-desc">Prevents browsers from MIME-sniffing content types, reducing XSS risk from uploaded files</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_xcontent_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_xcontent_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Referrer-Policy</strong>
                        <p class="aswp-desc">Controls how much referrer information is included with requests</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_referrer_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_referrer_enabled', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row">
                    <label class="aswp-label">Referrer Policy Value</label>
                    <select name="aswp_referrer_value" class="aswp-input aswp-input--sm aswp-setting-input">
                        <option value="no-referrer"                    <?php selected( get_option( 'aswp_referrer_value', 'strict-origin-when-cross-origin' ), 'no-referrer' ); ?>>no-referrer</option>
                        <option value="no-referrer-when-downgrade"     <?php selected( get_option( 'aswp_referrer_value', 'strict-origin-when-cross-origin' ), 'no-referrer-when-downgrade' ); ?>>no-referrer-when-downgrade</option>
                        <option value="same-origin"                    <?php selected( get_option( 'aswp_referrer_value', 'strict-origin-when-cross-origin' ), 'same-origin' ); ?>>same-origin</option>
                        <option value="strict-origin"                  <?php selected( get_option( 'aswp_referrer_value', 'strict-origin-when-cross-origin' ), 'strict-origin' ); ?>>strict-origin</option>
                        <option value="strict-origin-when-cross-origin" <?php selected( get_option( 'aswp_referrer_value', 'strict-origin-when-cross-origin' ), 'strict-origin-when-cross-origin' ); ?>>strict-origin-when-cross-origin (recommended)</option>
                    </select>
                </div>
            </div>
        </div>

        <!-- ── PERMISSIONS POLICY ────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Permissions Policy</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable Permissions-Policy</strong>
                        <p class="aswp-desc">Restrict browser features like geolocation, camera, and microphone access on your site</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_permissions_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_permissions_enabled', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <p class="aswp-desc" style="margin:4px 0 10px">Per feature: <strong>Blocked</strong> = no page on this site may use it (not even your own code), <strong>This site</strong> = your pages may, embedded third-party frames may not, <strong>Any</strong> = no restriction.</p>
                <?php
                $aswp_pp_features = [
                    'geolocation' => [ 'Geolocation',    '()' ],
                    'microphone'  => [ 'Microphone',     '()' ],
                    'camera'      => [ 'Camera',         '()' ],
                    'payment'     => [ 'Payment Request API', '()' ],
                    'usb'         => [ 'WebUSB',         '()' ],
                    'accel'       => [ 'Accelerometer',  '()' ],
                    'gyroscope'   => [ 'Gyroscope',      '()' ],
                    'magneto'     => [ 'Magnetometer',   '()' ],
                    'fullscreen'  => [ 'Fullscreen',     '(self)' ],
                    'autoplay'    => [ 'Autoplay',       '(self)' ],
                    'clipboard'   => [ 'Clipboard write','(self)' ],
                ];
                ?>
                <div class="aswp-pp-grid">
                    <?php foreach ( $aswp_pp_features as $aswp_pp_key => [ $aswp_pp_label, $aswp_pp_default ] ) :
                        $aswp_pp_val = (string) get_option( 'aswp_pp_' . $aswp_pp_key, $aswp_pp_default ); ?>
                        <label class="aswp-pp-row">
                            <span><?php echo esc_html( $aswp_pp_label ); ?></span>
                            <select name="aswp_pp_<?php echo esc_attr( $aswp_pp_key ); ?>" class="aswp-input aswp-input--sm aswp-setting-input">
                                <option value="()"     <?php selected( $aswp_pp_val, '()' ); ?>>Blocked</option>
                                <option value="(self)" <?php selected( $aswp_pp_val, '(self)' ); ?>>This site</option>
                                <option value="*"      <?php selected( $aswp_pp_val, '*' ); ?>>Any</option>
                            </select>
                        </label>
                    <?php endforeach; ?>
                </div>
                <p class="aswp-desc" style="margin-top:8px">A payment or store-locator plugin that stops working after enabling this usually needs Payment Request or Geolocation set to "This site".</p>
            </div>
        </div>

        <!-- ── CSP ───────────────────────────────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Content Security Policy (CSP)</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Enable CSP</strong>
                        <p class="aswp-desc">Restrict which resources (scripts, styles, images) can load on your site. Powerful XSS protection, but test in Report-Only mode first.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_csp_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_csp_enabled', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row">
                    <label class="aswp-label">CSP Mode</label>
                    <select name="aswp_csp_mode" class="aswp-input aswp-input--sm aswp-setting-input">
                        <option value="report-only" <?php selected( get_option( 'aswp_csp_mode', 'report-only' ), 'report-only' ); ?>>Report-Only (safe testing)</option>
                        <option value="enforce"     <?php selected( get_option( 'aswp_csp_mode', 'report-only' ), 'enforce' ); ?>>Enforce (block violations)</option>
                    </select>
                    <p class="aswp-desc">Start with Report-Only to find violations without breaking your site, then switch to Enforce</p>
                </div>
                <div class="aswp-notice aswp-notice--warn" style="margin-top:8px">
                    CSP can break plugins and themes that load external scripts. Always test in Report-Only mode first, and add every outside origin your site loads from (analytics, fonts, payment forms, embedded video) to the matching directive below before switching to Enforce.
                </div>

                <?php
                $aswp_csp_directives = [
                    'default_src'     => [ 'default-src',     "'self'",                                   'Fallback for every resource type not listed below.' ],
                    'script_src'      => [ 'script-src',      "'self' 'unsafe-inline' 'unsafe-eval'",     'Where scripts may load from. Add analytics, tag managers, payment SDKs (for example https://js.stripe.com).' ],
                    'style_src'       => [ 'style-src',       "'self' 'unsafe-inline'",                    'Stylesheets. Google Fonts needs https://fonts.googleapis.com.' ],
                    'img_src'         => [ 'img-src',         "'self' data: https:",                       'Images. "https:" allows any secure origin (gravatars, CDNs, embedded media).' ],
                    'font_src'        => [ 'font-src',        "'self' data: https://fonts.gstatic.com",   'Web fonts.' ],
                    'connect_src'     => [ 'connect-src',     "'self'",                                   'fetch/XHR/WebSocket targets. Analytics and most headless integrations need their API origin here.' ],
                    'media_src'       => [ 'media-src',       "'self'",                                   'Audio and video files.' ],
                    'object_src'      => [ 'object-src',      "'none'",                                   'Flash-era plugins; keep at none.' ],
                    'frame_src'       => [ 'frame-src',       "'self'",                                   'What this site may embed. YouTube needs https://www.youtube.com, Stripe https://js.stripe.com, reCAPTCHA https://www.google.com.' ],
                    'frame_ancestors' => [ 'frame-ancestors', "'self'",                                   'Who may embed this site (the modern X-Frame-Options).' ],
                ];
                ?>
                <div class="aswp-csp-fields">
                    <?php foreach ( $aswp_csp_directives as $aswp_csp_key => [ $aswp_csp_name, $aswp_csp_default, $aswp_csp_help ] ) : ?>
                        <div class="aswp-form-row">
                            <label class="aswp-label" for="aswp_csp_<?php echo esc_attr( $aswp_csp_key ); ?>"><code><?php echo esc_html( $aswp_csp_name ); ?></code></label>
                            <input type="text"
                                   id="aswp_csp_<?php echo esc_attr( $aswp_csp_key ); ?>"
                                   name="aswp_csp_<?php echo esc_attr( $aswp_csp_key ); ?>"
                                   class="aswp-input aswp-setting-input"
                                   style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.82rem"
                                   value="<?php echo esc_attr( (string) get_option( 'aswp_csp_' . $aswp_csp_key, $aswp_csp_default ) ); ?>"
                                   placeholder="<?php echo esc_attr( $aswp_csp_default ); ?>" />
                            <p class="aswp-desc"><?php echo esc_html( $aswp_csp_help ); ?> Leave empty to omit the directive.</p>
                        </div>
                    <?php endforeach; ?>
                    <div class="aswp-form-row">
                        <label class="aswp-label" for="aswp_csp_report_uri">Report URI</label>
                        <input type="url" id="aswp_csp_report_uri" name="aswp_csp_report_uri" class="aswp-input aswp-setting-input"
                               value="<?php echo esc_attr( (string) get_option( 'aswp_csp_report_uri', '' ) ); ?>"
                               placeholder="https://example.report-uri.com/r/d/csp/reportOnly" />
                        <p class="aswp-desc">Where browsers send violation reports. Without one, Report-Only mode reports to nobody: open your browser's developer console on the site instead and look for "Content Security Policy" messages. Free collectors: report-uri.com, csper.io.</p>
                    </div>
                </div>

                <div class="aswp-form-row">
                    <label class="aswp-label">Header as it will be sent (after saving)</label>
                    <pre class="aswp-code-block" style="white-space:pre-wrap;overflow-wrap:anywhere"><?php
                        echo esc_html( ( 'enforce' === get_option( 'aswp_csp_mode', 'report-only' ) ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only' ) . ': ' . SecurityHeaders::build_csp() );
                    ?></pre>
                </div>
            </div>
        </div>

        <!-- ── HEADER REMOVAL & CROSS-ORIGIN ─────────────────────────────── -->
        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Header Cleanup & Cross-Origin</h2></div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Remove X-Powered-By</strong>
                        <p class="aswp-desc">Hide the PHP version from response headers</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_remove_powered_by" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_remove_powered_by', true ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Remove Server Header</strong>
                        <p class="aswp-desc">Hide the web server software name (Apache, Nginx). May not work on all hosting providers.</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_remove_server" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_remove_server', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Cross-Origin-Resource-Policy</strong>
                        <p class="aswp-desc">Prevent other sites from embedding your resources (images, scripts)</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_corp_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_corp_enabled', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Cross-Origin-Opener-Policy</strong>
                        <p class="aswp-desc">Isolate your site from cross-origin popups to prevent Spectre-type attacks</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox" name="aswp_coop_enabled" class="aswp-setting-input" value="1"
                               <?php checked( get_option( 'aswp_coop_enabled', false ) ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ── SAVE ──────────────────────────────────────────────────────── -->
        <div style="padding:4px 0 24px">
            <button class="aswp-btn aswp-btn--primary aswp-save-settings-btn" data-reload="1" style="width:100%;padding:12px 24px;font-size:.95rem">Save Security Headers</button>
        </div>

        </div><!-- /col-main -->

        <!-- SIDEBAR -->
        <div class="aswp-col-side">

            <!-- ── GRADE ─────────────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Security Headers Grade</h2></div>
                <div class="aswp-form-body" style="text-align:center">
                    <?php
                    $grade_colors = [
                        'A+' => '#27ae60', 'A' => '#27ae60', 'B' => '#2ecc71',
                        'C'  => '#e67e22', 'D' => '#e74c3c', 'F' => '#c0392b',
                    ];
                    $color = $grade_colors[ $grade ] ?? '#718096';
                    ?>
                    <div style="font-size:3rem;font-weight:800;color:<?php echo esc_attr( $color ); ?>;line-height:1.1"><?php echo esc_html( $grade ); ?></div>
                    <p class="aswp-desc" style="margin-top:6px">Based on your currently enabled headers</p>
                    <?php if ( get_option( 'aswp_permissions_enabled', false ) ) : // Only a header that is sent is previewed. ?>
                    <pre class="aswp-code-block" style="text-align:left;white-space:pre-wrap;overflow-wrap:anywhere;margin-top:10px;font-size:.72rem"><?php
                        echo esc_html( 'Permissions-Policy: ' . SecurityHeaders::build_permissions_policy() );
                    ?></pre>
                    <?php endif; ?>
                </div>
            </div>

            <!-- ── HEADER STATUS ─────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">Header Status</h2></div>
                <ul class="aswp-whitelist-list">
                    <?php foreach ( $status as $header ) : ?>
                    <li class="aswp-whitelist-item" style="justify-content:space-between">
                        <span style="font-size:.82rem"><?php echo esc_html( $header['name'] ); ?></span>
                        <?php if ( $header['enabled'] ) : ?>
                            <span class="aswp-badge aswp-badge--green"><?php echo esc_html( $header['grade'] ); ?></span>
                        <?php else : ?>
                            <span class="aswp-badge aswp-badge--gray">Off</span>
                        <?php endif; ?>
                    </li>
                    <?php endforeach; ?>
                </ul>
            </div>

            <!-- ── INFO ──────────────────────────────────────────────────── -->
            <div class="aswp-panel">
                <div class="aswp-panel__header"><h2 class="aswp-panel__title">About Headers</h2></div>
                <div class="aswp-form-body">
                    <p class="aswp-desc">Security headers instruct browsers to enforce security policies, protecting visitors from attacks like clickjacking, XSS, and data injection.</p>
                    <div class="aswp-notice aswp-notice--info" style="margin-top:8px">
                        Test your headers at <a href="https://securityheaders.com" target="_blank" rel="noopener">securityheaders.com</a> after saving changes.
                    </div>
                </div>
            </div>

        </div><!-- /col-side -->

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

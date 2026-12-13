<?php defined( 'ABSPATH' ) || exit; ?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🔐</span>
            <div>
                <h1 class="aswp-page-title">Session Security</h1>
                <p class="aswp-page-sub">Cookie hardening, session binding, and concurrent session management</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">
    <div class="aswp-col-main">

    <!-- ══ MASTER SWITCH ═══════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-form-body">
            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Session Security</strong>
                    <p class="aswp-desc">Master switch for everything on this page: cookie hardening, session binding, the session limit and the idle timeout. Off, WordPress handles sessions on its own. The list of who is logged in below works either way.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_security_enabled"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_security_enabled', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>
        </div>
    </div>

    <!-- ══ WHO IS LOGGED IN ════════════════════════════════════════════════ -->
    <div class="aswp-panel" id="aswp-sessions-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Who is logged in</h2>
            <div class="aswp-panel__actions" style="display:flex;align-items:center;gap:8px">
                <span class="aswp-badge aswp-badge--gray" id="aswp-sessions-summary">…</span>
                <button type="button" class="aswp-btn aswp-btn--sm aswp-btn--ghost" id="btn-refresh-sessions" aria-label="Refresh the list">↻</button>
            </div>
        </div>
        <div class="aswp-table-wrapper">
            <table class="aswp-table aswp-table--compact">
                <thead><tr><th>User</th><th>Role</th><th>Sessions</th><th>Last login</th><th>From</th><th><span class="screen-reader-text">Actions</span></th></tr></thead>
                <tbody id="aswp-sessions-body">
                    <tr><td colspan="6" class="aswp-loading-cell"><div class="aswp-spinner"></div> Loading…</td></tr>
                </tbody>
            </table>
        </div>
        <p class="aswp-desc" style="padding:10px 18px 14px;margin:0">"Log out everywhere" ends every session of that account at once; for your own account it ends all the others and keeps this one. To log out everyone at once during an incident, use Terminate All Sessions on the Post-Breach page.</p>
    </div>

    <!-- ══ COOKIE HARDENING ════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Cookie Hardening</h2>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>HttpOnly Cookies</strong>
                    <p class="aswp-desc">Prevents JavaScript from accessing session cookies, mitigating XSS-based session theft.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_httponly"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_httponly', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Secure Cookies</strong>
                    <p class="aswp-desc">Ensures cookies are only sent over HTTPS connections, preventing interception on unencrypted channels.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_secure"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_secure', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">SameSite Attribute</label>
                <select name="aswp_session_samesite" class="aswp-input aswp-setting-input">
                    <option value="Strict" <?php selected( get_option( 'aswp_session_samesite', 'Lax' ), 'Strict' ); ?>>Strict</option>
                    <option value="Lax" <?php selected( get_option( 'aswp_session_samesite', 'Lax' ), 'Lax' ); ?>>Lax</option>
                    <option value="None" <?php selected( get_option( 'aswp_session_samesite', 'Lax' ), 'None' ); ?>>None</option>
                </select>
                <p class="aswp-desc">Controls when cookies are sent with cross-site requests. <strong>Strict</strong> blocks all cross-site cookie sending. <strong>Lax</strong> allows cookies on top-level navigations. <strong>None</strong> allows all cross-site cookies (requires Secure flag).</p>
            </div>

        </div>
    </div>

    <!-- ══ SESSION BINDING ═════════════════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Session Binding</h2>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Enable Session Binding</strong>
                    <p class="aswp-desc">Ties each session to the browser fingerprint that created it. If the fingerprint changes, the session is invalidated.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_binding"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_binding', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Bind to IP Address</strong>
                    <p class="aswp-desc"><strong>Off by default.</strong> Invalidates the session if the client IP address changes - which logs users out repeatedly on mobile networks, CGNAT, VPNs, and dynamic/IPv6 connections. Only enable this if all your admins connect from a fixed IP. User-Agent binding (below) already protects against most cookie theft without this side effect.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_bind_ip"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_bind_ip', false ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Bind to User-Agent</strong>
                    <p class="aswp-desc">Invalidates the session if the browser User-Agent string changes mid-session, indicating a possible hijack.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_bind_ua"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_bind_ua', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-notice aswp-notice--warn">
                Session binding detects hijacking by comparing the browser fingerprint on each request. If the IP or User-Agent changes unexpectedly, the session is destroyed to prevent unauthorized access.
            </div>

        </div>
    </div>

    <!-- ══ CONCURRENT SESSION LIMITS ═══════════════════════════════════════ -->
    <div class="aswp-panel">
        <div class="aswp-panel__header">
            <h2 class="aswp-panel__title">Concurrent Session Limits</h2>
        </div>
        <div class="aswp-form-body">

            <div class="aswp-form-row">
                <label class="aswp-label">Max Sessions per User</label>
                <input type="number"
                       name="aswp_max_sessions"
                       class="aswp-input aswp-input--sm aswp-setting-input"
                       value="<?php echo esc_attr( get_option( 'aswp_max_sessions', 3 ) ); ?>"
                       min="0" max="50" />
                <p class="aswp-desc">Maximum number of simultaneous active sessions allowed per user account. Set to <strong>0</strong> for unlimited.</p>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Over-Limit Action</label>
                <select name="aswp_max_sessions_action" class="aswp-input aswp-setting-input">
                    <option value="destroy_oldest" <?php selected( get_option( 'aswp_max_sessions_action', 'destroy_oldest' ), 'destroy_oldest' ); ?>>Destroy oldest session</option>
                    <option value="block_new" <?php selected( get_option( 'aswp_max_sessions_action', 'destroy_oldest' ), 'block_new' ); ?>>Block new login</option>
                </select>
                <p class="aswp-desc">What happens when a user exceeds the session limit. <strong>Destroy oldest</strong> removes the earliest session. <strong>Block new</strong> prevents the new login entirely.</p>
            </div>

            <div class="aswp-form-row aswp-form-row--toggle">
                <div>
                    <strong>Exempt Administrators</strong>
                    <p class="aswp-desc">Administrators bypass idle timeout, session binding, and concurrent session limits.</p>
                </div>
                <label class="aswp-toggle">
                    <input type="checkbox"
                           name="aswp_session_exempt_admins"
                           class="aswp-setting-input"
                           value="1"
                           <?php checked( get_option( 'aswp_session_exempt_admins', true ) ); ?> />
                    <span class="aswp-toggle__slider"></span>
                </label>
            </div>

            <div class="aswp-form-row">
                <label class="aswp-label">Idle Timeout (seconds)</label>
                <input type="number"
                       name="aswp_session_idle_timeout"
                       class="aswp-input aswp-input--sm aswp-setting-input"
                       value="<?php echo esc_attr( get_option( 'aswp_session_idle_timeout', 0 ) ); ?>"
                       min="0" max="86400" />
                <p class="aswp-desc">Automatically destroy sessions that have been idle for this many seconds. <strong>0</strong> (the default) turns the idle timeout off; 1800 is 30 minutes. Exempt administrators are never timed out.</p>
            </div>

        </div>
    </div>

    </div><!-- /col-main -->

    <!-- SIDEBAR -->
    <div class="aswp-col-side">

        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Current Session Status</h2></div>
            <div class="aswp-form-body">
                <p>Session security is <strong><?php echo esc_html( get_option( 'aswp_session_security_enabled', true ) ? 'on' : 'off' ); ?></strong><?php echo get_option( 'aswp_session_security_enabled', true ) ? '; session binding is <strong>' . esc_html( get_option( 'aswp_session_binding', true ) ? 'on' : 'off' ) . '</strong>' : ''; ?>.</p>
                <p class="aswp-desc">Cookie hardening and session binding work together to protect authenticated users from session hijacking, fixation, and replay attacks.</p>
                <ul style="margin:12px 0 0; padding-left:18px; font-size:.85rem; color:#4a5568;">
                    <li>HttpOnly: <?php echo esc_html( get_option( 'aswp_session_httponly', true ) ? 'Enabled' : 'Disabled' ); ?></li>
                    <li>Secure: <?php echo esc_html( get_option( 'aswp_session_secure', true ) ? 'Enabled' : 'Disabled' ); ?></li>
                    <li>SameSite: <?php echo esc_html( get_option( 'aswp_session_samesite', 'Lax' ) ); ?></li>
                    <li>Max sessions: <?php echo esc_html( get_option( 'aswp_max_sessions', 3 ) ); ?></li>
                    <?php $aswp_idle = (int) get_option( 'aswp_session_idle_timeout', 0 ); ?>
                    <li>Idle timeout: <?php echo esc_html( $aswp_idle <= 0 ? 'off' : ( 0 === $aswp_idle % 60 ? number_format_i18n( $aswp_idle / 60 ) . ' min' : number_format_i18n( $aswp_idle ) . ' s' ) ); ?></li>
                </ul>
            </div>
        </div>

        <div class="aswp-panel">
            <div class="aswp-panel__header"><h2 class="aswp-panel__title">Save Settings</h2></div>
            <div class="aswp-form-body">
                <button class="aswp-btn aswp-btn--primary aswp-btn--full" id="btn-save-session-settings">Save Session Settings</button>
                <div id="session-settings-result" class="aswp-form-result" style="display:none; margin-top:10px;"></div>
            </div>
        </div>

    </div>

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

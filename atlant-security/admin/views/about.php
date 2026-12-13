<?php defined( 'ABSPATH' ) || exit; // phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function

// Everything with a number or a status on this page is read from the code
// or from this site's settings. It used to be a static page that said "A+"
// and "All Active" on every install, including ones with the WAF in Log
// Only mode and nothing else switched on.

$aswp_audit      = get_option( 'aswp_vulnaudit_summary', [] );
$aswp_audit      = is_array( $aswp_audit ) ? $aswp_audit : [];
$aswp_grade      = isset( $aswp_audit['grade'] ) ? (string) $aswp_audit['grade'] : '';
$aswp_score      = isset( $aswp_audit['score'] ) ? (int) $aswp_audit['score'] : 0;
$aswp_audit_at   = (string) get_option( 'aswp_vulnaudit_last_run', '' );
$aswp_audit_url  = admin_url( 'admin.php?page=aswp-security-vuln-audit' );

$aswp_waf_on     = (bool) get_option( 'aswp_waf_enabled', true );
$aswp_waf_mode   = (string) get_option( 'aswp_waf_mode', 'log' );
$aswp_honeypot   = (bool) get_option( 'aswp_honeypot_enabled', false );
$aswp_rate_limit = (bool) get_option( 'aswp_rate_limit_enabled', true );
$aswp_outbound   = (bool) get_option( 'aswp_outbound_monitor_enabled', true );
$aswp_twofa      = (bool) get_option( 'aswp_twofa_enabled', false );
$aswp_sessions   = (bool) get_option( 'aswp_session_security_enabled', true );

// Each layer: name, icon, what it does, state (on / partial / off), state label.
$aswp_layers = [
    [
        'name'  => 'Early-Request WAF',
        'icon'  => '&#9889;',
        'desc'  => 'Inspects every request at init priority 0, before the page renders',
        'state' => ! $aswp_waf_on ? 'off' : ( 'log' === $aswp_waf_mode ? 'partial' : 'on' ),
        'label' => ! $aswp_waf_on ? 'Off' : ( 'log' === $aswp_waf_mode ? 'Log only - blocks nothing' : ( 'tarpit' === $aswp_waf_mode ? 'Tarpit' : 'Blocking' ) ),
        'url'   => admin_url( 'admin.php?page=aswp-security-waf' ),
    ],
    [
        'name'  => 'Login &amp; Sessions',
        'icon'  => '&#128274;',
        'desc'  => 'Brute-force lockouts, two-factor authentication, session binding and limits',
        'state' => $aswp_twofa ? 'on' : 'partial',
        'label' => $aswp_twofa ? 'Lockouts, 2FA' . ( $aswp_sessions ? ', sessions' : '' ) : 'Lockouts' . ( $aswp_sessions ? ', sessions' : '' ) . '; 2FA not required',
        'url'   => admin_url( 'admin.php?page=aswp-security-login' ),
    ],
    [
        'name'  => 'Outbound Monitor',
        'icon'  => '&#128225;',
        'desc'  => 'Watches every HTTP request your server makes; blocks private-network and cloud-metadata targets',
        'state' => $aswp_outbound ? 'on' : 'off',
        'label' => $aswp_outbound ? ( 'enforce' === get_option( 'aswp_outbound_mode', 'log' ) ? 'Enforcing' : 'Logging' ) : 'Off',
        'url'   => admin_url( 'admin.php?page=aswp-security-outbound' ),
    ],
    [
        'name'  => 'Vulnerability Audit',
        'icon'  => '&#128451;',
        'desc'  => 'Configuration, exposure and core file integrity checks, graded A to F',
        'state' => '' !== $aswp_audit_at && in_array( $aswp_grade, [ 'A', 'B' ], true ) ? 'on' : 'partial',
        'label' => '' !== $aswp_audit_at ? 'Grade ' . ( '' !== $aswp_grade ? $aswp_grade : '-' ) . ', run ' . human_time_diff( (int) \FortressWP\Time::to_ts( $aswp_audit_at ), time() ) . ' ago' : 'Never run',
        'url'   => $aswp_audit_url,
    ],
    [
        'name'  => 'Bots &amp; Honeypots',
        'icon'  => '&#127855;',
        'desc'  => 'Server-side bot scoring, honeypot traps, AI-crawler rules and request rate limits',
        'state' => $aswp_honeypot && $aswp_rate_limit ? 'on' : ( $aswp_rate_limit || $aswp_honeypot ? 'partial' : 'off' ),
        'label' => trim( ( $aswp_rate_limit ? 'Rate limits' : '' ) . ( $aswp_honeypot ? ( $aswp_rate_limit ? ', honeypots' : 'Honeypots' ) : '' ) ) ?: 'Off',
        'url'   => admin_url( 'admin.php?page=aswp-security-honeypot' ),
    ],
];
$aswp_layers_on = count( array_filter( $aswp_layers, fn( $l ) => 'on' === $l['state'] ) );

// What makes the plugin different: icon, title, one-line edge, description (HTML, trusted).
$aswp_features = [
    [ '&#9889;', 'Early-Request WAF', 'Runs before the page renders',
      'Many plugin-based WAFs inspect requests late in the page lifecycle. Atlant hooks in at <code>init</code> priority <strong>0</strong> - as early as a WordPress plugin can act - so malicious requests are matched and blocked <strong>before the main query runs, before the page renders, and before other plugins process the request</strong>. It runs after WordPress core and plugin files have loaded (it is a WordPress-integrated WAF, not a pre-boot <code>auto_prepend_file</code> firewall), and blocked requests short-circuit immediately, skipping the theme, the template, and the rest of the page build.' ],
    [ '&#128225;', 'Outbound HTTP Monitor &amp; SSRF Prevention', 'Few security plugins watch outbound traffic',
      'Security plugins inspect <em>inbound</em> requests; almost none watch the <strong>outbound</strong> HTTP calls your own server makes. A compromised plugin can quietly exfiltrate data, scan the internal network, or hit cloud metadata endpoints (169.254.169.254). Atlant intercepts every <code>wp_remote_get/post</code> call and traces it to the plugin or theme that made it. It blocks requests to private and internal IP ranges, including redirects that lead there, unless you list the service with its port (for example <code>search.internal:9200</code>); in Enforce mode it also blocks every domain that is not on the allowlist (wildcards supported).' ],
    [ '&#129302;', 'Bot Detection &amp; Honeypots', 'Signals an attacker cannot buy with a proxy list',
      'Every request is scored server-side: scanner signatures (sqlmap, WPScan, nuclei and others), headless browsers, HTTP libraries posing as visitors, empty user agents, and bursts of plugin-slug probing. Four honeypot traps catch what scoring misses: hidden links, a decoy login page, invisible comment fields and Contact Form 7 fields. Search engines and link-preview crawlers are verified by reverse DNS before anything is blocked, so Googlebot is never caught.' ],
    [ '&#129302;', 'AI / LLM Crawler Management', 'Not addressed by most security plugins',
      'AI training crawlers (GPTBot, ClaudeBot, Google-Extended, Bytespider, CCBot and more) scrape content to train language models, often ignoring robots.txt. Atlant provides <strong>per-crawler toggles</strong> so you can allow some while blocking others, writes the matching robots.txt rules, and returns 403 to crawlers that ignore them. Block training crawlers while search engine bots keep working.' ],
    [ '&#127855;', 'Honeypot Traps', 'Four trap types, verified safe-bot list',
      '<strong>Hidden link traps</strong> (CSS-hidden links with robots.txt Disallow rules), <strong>fake login pages</strong> (a decoy wp-login.php that bans any IP that posts to it), <strong>comment honeypots</strong> (invisible form fields that only bots fill) and <strong>Contact Form 7 integration</strong>. Known-good crawlers - search engines, link previewers and uptime monitors - get a 404 instead of a ban, and the big search engines are confirmed by reverse DNS first.' ],
    [ '&#9201;', 'Cron Guard', 'Watches wp-cron for persistence',
      'Malware plants hidden cron jobs to re-infect a site on schedule after a clean-up. Cron Guard <strong>detects scheduled tasks that were not there at baseline</strong>, monitors wp-cron.php for flood attacks, and includes a system-cron migration helper. If a task you did not create appears, you know.' ],
    [ '&#128295;', 'Post-Breach Recovery Command Center', 'Eleven emergency actions in one place',
      'When a breach happens you need to act on several fronts at once. Atlant provides <strong>eleven emergency actions in one command center</strong>: terminate all sessions, force password resets, rotate the WordPress secret keys, trigger an emergency lockdown, reinstall WordPress core, reinstall plugins, audit admin accounts for hidden users, revoke application passwords, clear all caches, disable suspicious plugins, and generate a downloadable incident report.' ],
    [ '&#128272;', 'Session Security &amp; Fingerprint Binding', 'Stolen cookies stop working',
      'LiteSpeed Cache\'s CVE-2024-44000 exposed session cookies in publicly readable debug logs, enabling unauthenticated admin takeover. Atlant enforces <strong>HttpOnly, Secure and SameSite cookie attributes</strong>, binds sessions to an IP and user-agent fingerprint (a stolen cookie is useless when the fingerprint does not match), enforces concurrent session limits, and provides idle timeout with an optional admin bypass.' ],
    [ '&#128268;', 'Granular REST API Policies', 'Per-route control, not all-or-nothing',
      'The REST API exposes user data, post content and search at <code>/wp-json/</code> by default. Blocking it outright breaks contact forms, headless front ends and mobile apps. Atlant provides <strong>per-namespace, per-route policies</strong> with authentication requirements, HTTP method restrictions, rate limits and IP whitelists. Five built-in policies protect the most-targeted endpoints out of the box.' ],
    [ '&#128737;', 'Security Headers', 'Most security plugins ignore headers',
      'Atlant manages <strong>HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CSP, CORP and COOP</strong>, grades the result, removes X-Powered-By and Server headers, and supports CSP report-only mode so a policy can be tested before it blocks anything.' ],
    [ '&#128273;', 'Password Policy', 'WordPress has none built in',
      'Minimum length, character complexity, <strong>common-password blocking</strong>, and <strong>passphrase support</strong> with configurable word count and separators. Users can generate memorable passphrases such as "correct-horse-battery-staple" that are both stronger and easier to remember than symbol soup.' ],
    [ '&#128202;', 'Real-Time Visitor Dashboard', 'Live feed, 15-second refresh',
      'See who is on the site right now: IP, country (GeoIP), current page, browser and bot classification, <strong>updated every 15 seconds</strong>. Stat cards for online visitors, 24-hour requests, bot share and blocked requests; traffic charts, top IPs with one-click VirusTotal lookup, top pages, browser distribution, and a detail view with full request history for any IP.' ],
    [ '&#128735;', 'Safe Mode &amp; Anti-Lockout', 'Three ways back in',
      'Security plugins are the leading cause of admin lockouts. Atlant whitelists the administrator\'s IP during setup, disables the custom login URL on deactivation, and offers <strong>Safe Mode</strong>: one constant in wp-config.php (<code>ASWP_SAFE_MODE</code>) pauses every blocking feature while the admin interface stays reachable.' ],
    [ '&#128683;', 'Zero Phone-Home', 'No telemetry, no external calls on page load',
      'Many security plugins quietly report site URLs, plugin lists or usage data to their vendor, or load fonts and scripts from a CDN on every page. Atlant runs <strong>entirely on your server</strong>: no telemetry, no tracking, no CDN dependencies. Outbound calls are limited to the features that need them: WordPress.org core checksums when you run the Vulnerability Audit, and, once you switch them on, the GeoIP database download, cloud IP range refreshes and your CAPTCHA provider. The full list is in the readme under External Services.' ],
];

$aswp_vectors = [
    [ 'Brute force / wp-login.php',         'covered' ],
    [ 'XML-RPC amplification attacks',      'covered' ],
    [ 'REST API user enumeration',          'covered' ],
    [ 'Credential stuffing',                'covered' ],
    [ 'Password spraying',                  'covered' ],
    [ 'SQL injection (SQLi)',               'covered' ],
    [ 'Cross-site scripting (XSS)',         'covered' ],
    [ 'PHP object injection / unserialize', 'partial' ],
    [ 'File inclusion (LFI/RFI)',           'covered' ],
    [ 'Remote code execution (RCE)',        'covered' ],
    [ 'Directory traversal',                'covered' ],
    [ 'Malware injection &amp; backdoors',  'partial' ],
    [ 'Supply chain attacks',               'partial' ],
    [ 'CSRF vulnerabilities',               'covered' ],
    [ 'SSRF / outbound HTTP abuse',         'partial' ],
    [ 'Cookie / session hijacking',         'covered' ],
    [ 'Clickjacking (X-Frame-Options)',     'covered' ],
    [ 'Outdated plugin exploitation',       'covered' ],
    [ 'WP file editor exploitation',        'covered' ],
    [ 'Database credential exposure',       'covered' ],
    [ 'wp-config.php disclosure',           'covered' ],
    [ 'Debug log exposure',                 'covered' ],
    [ 'XML-RPC 2FA bypass',                 'covered' ],
    [ 'Username enumeration (?author=N)',   'covered' ],
    [ 'Username enumeration (author URLs)', 'covered' ],
    [ 'PHP execution from uploads',         'covered' ],
    [ 'Hotlinking / bandwidth theft',       'roadmap' ],
    [ 'AI / LLM crawler abuse',             'partial' ],
    [ 'Subdomain takeover',                 'roadmap' ],
    [ 'wp-cron abuse',                      'covered' ],
    [ 'DDoS amplification via pingback',    'covered' ],
    [ 'Content scraping',                   'partial' ],
    [ 'Multisite privilege escalation',     'covered' ],
];
$aswp_vectors_covered = count( array_filter( $aswp_vectors, fn( $v ) => 'covered' === $v[1] ) );
?>

    <!-- PAGE HEADER -->
    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">&#8505;</span>
            <div>
                <h1 class="aswp-page-title">About Atlant Security</h1>
                <p class="aswp-page-sub">Defense architecture, attack coverage, and plugin information</p>
            </div>
        </div>
        <div class="aswp-page-header__right">
            <span class="aswp-badge aswp-badge--blue">v<?php echo esc_html( ASWP_VERSION ); ?></span>
        </div>
    </div>

    <!-- CONTENT AREA -->
    <div class="aswp-page-content">

        <!-- THREAT COVERAGE BANNER -->
        <div class="aw-coverage-banner">
            <div>
                <div class="aw-coverage-banner__title">&#128737; Threat Coverage</div>
                <p class="aw-coverage-banner__sub">
                    In 2025, researchers catalogued 11,334 WordPress vulnerabilities, up 34% on the year, 96% of them in plugins and
                    43% exploitable without logging in. The grade on the right is this site's own, from the Vulnerability Audit.
                </p>
                <div class="aw-coverage-banner__stats">
                    <div class="aw-cov-stat">
                        <span class="aw-cov-stat__num"><?php echo esc_html( $aswp_vectors_covered ); ?></span>
                        <div class="aw-cov-stat__lbl">Attack Vectors<br>Covered</div>
                    </div>
                    <div class="aw-cov-stat">
                        <span class="aw-cov-stat__num"><?php echo esc_html( count( $aswp_features ) ); ?></span>
                        <div class="aw-cov-stat__lbl">Distinctive<br>Features</div>
                    </div>
                    <div class="aw-cov-stat">
                        <span class="aw-cov-stat__num"><?php echo esc_html( $aswp_layers_on ); ?>/<?php echo esc_html( count( $aswp_layers ) ); ?></span>
                        <div class="aw-cov-stat__lbl">Defense Layers<br>Fully Active</div>
                    </div>
                </div>
            </div>
            <a class="aw-coverage-banner__right" href="<?php echo esc_url( $aswp_audit_url ); ?>" style="color:inherit;text-decoration:none">
                <?php if ( '' !== $aswp_grade ) : ?>
                    <div class="aw-big-score"><?php echo esc_html( $aswp_grade ); ?></div>
                    <div class="aw-score-label">Audit score <?php echo esc_html( $aswp_score ); ?>%<?php echo '' !== $aswp_audit_at ? ' &middot; ' . esc_html( human_time_diff( (int) \FortressWP\Time::to_ts( $aswp_audit_at ), time() ) ) . ' ago' : ''; ?></div>
                <?php else : ?>
                    <div class="aw-big-score">?</div>
                    <div class="aw-score-label">Run the Vulnerability Audit</div>
                <?php endif; ?>
            </a>
        </div>

        <!-- 5 PROTECTION LAYERS -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">&#9889; 5-Layer Defense Architecture</h2>
                <span class="aswp-badge <?php echo $aswp_layers_on === count( $aswp_layers ) ? 'aswp-badge--green' : 'aswp-badge--orange'; ?>">
                    <?php echo esc_html( $aswp_layers_on ); ?> of <?php echo esc_html( count( $aswp_layers ) ); ?> fully active
                </span>
            </div>
            <div class="aw-layers-grid" style="border-radius:0;border:none">
                <?php foreach ( $aswp_layers as $aswp_i => $aswp_layer ) : ?>
                <a class="aw-layer-item" href="<?php echo esc_url( $aswp_layer['url'] ); ?>" style="text-decoration:none">
                    <div class="aw-layer-item__num">Layer <?php echo esc_html( $aswp_i + 1 ); ?></div>
                    <span class="aw-layer-item__icon"><?php echo $aswp_layer['icon']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- static HTML entity ?></span>
                    <div class="aw-layer-item__name"><?php echo wp_kses( $aswp_layer['name'], [] ); ?></div>
                    <div class="aw-layer-item__desc"><?php echo esc_html( $aswp_layer['desc'] ); ?></div>
                    <div class="aw-layer-item__state aw-layer-item__state--<?php echo esc_attr( $aswp_layer['state'] ); ?>"><?php echo esc_html( $aswp_layer['label'] ); ?></div>
                </a>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- COMPETITIVE FEATURES -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">&#127942; What Makes Us Different</h2>
                <span class="aswp-badge aswp-badge--green"><?php echo esc_html( count( $aswp_features ) ); ?> features</span>
            </div>
            <div class="aw-features-list">
                <?php foreach ( $aswp_features as [ $aswp_icon, $aswp_title, $aswp_gap, $aswp_desc ] ) : ?>
                <div class="aw-feature-card">
                    <div class="aw-feature-card__icon"><?php echo $aswp_icon; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- static HTML entity ?></div>
                    <div class="aw-feature-card__body">
                        <div class="aw-feature-card__title"><?php echo wp_kses( $aswp_title, [] ); ?></div>
                        <div class="aw-feature-card__gap"><?php echo esc_html( $aswp_gap ); ?></div>
                        <p class="aw-feature-card__desc"><?php echo wp_kses( $aswp_desc, [ 'strong' => [], 'em' => [], 'code' => [] ] ); ?></p>
                    </div>
                </div>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- ATTACK VECTOR COVERAGE -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">&#127919; Attack Vector Coverage</h2>
                <div style="display:flex;align-items:center;gap:12px;font-size:.73rem;color:var(--aw-text-muted)">
                    <span style="display:flex;align-items:center;gap:5px"><span class="aw-vector-dot aw-vector-dot--covered" style="display:inline-block"></span> Covered</span>
                    <span style="display:flex;align-items:center;gap:5px"><span class="aw-vector-dot aw-vector-dot--partial" style="display:inline-block"></span> Partial</span>
                    <span style="display:flex;align-items:center;gap:5px"><span class="aw-vector-dot aw-vector-dot--roadmap" style="display:inline-block"></span> Roadmap</span>
                </div>
            </div>
            <div class="aw-vector-grid">
                <?php foreach ( $aswp_vectors as [ $aswp_name, $aswp_status ] ) : ?>
                <div class="aw-vector-item">
                    <span class="aw-vector-dot aw-vector-dot--<?php echo esc_attr( $aswp_status ); ?>"></span>
                    <span><?php echo wp_kses( $aswp_name, [] ); ?></span>
                </div>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- PLUGIN INFO -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Plugin Information</h2>
            </div>
            <div style="padding:16px 18px;font-size:13px;color:var(--c-text-3);line-height:1.7">
                <table style="border-collapse:collapse;width:100%;max-width:480px">
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">Version</td><td><?php echo esc_html( ASWP_VERSION ); ?></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">Author</td><td><a href="<?php echo esc_url( aswp_brand_url() ); ?>" target="_blank" rel="noopener"><?php echo esc_html( aswp_brand_name() ); ?></a></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">Website</td><td><a href="<?php echo esc_url( aswp_brand_url() ); ?>" target="_blank" rel="noopener"><?php echo esc_url( aswp_brand_url() ); ?></a></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">Documentation</td><td><a href="<?php echo esc_url( ASWP_BRAND_DOCS ); ?>" target="_blank" rel="noopener">View docs</a></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">Support</td><td><a href="<?php echo esc_url( aswp_brand_support_url() ); ?>" target="_blank" rel="noopener">Support forum on WordPress.org</a></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">PHP</td><td><?php echo esc_html( PHP_VERSION ); ?></td></tr>
                    <tr><td style="padding:4px 16px 4px 0;font-weight:600;color:var(--c-text-2)">WordPress</td><td><?php echo esc_html( get_bloginfo( 'version' ) ); ?></td></tr>
                </table>
            </div>
        </div>

    </div><!-- /.aswp-page-content -->

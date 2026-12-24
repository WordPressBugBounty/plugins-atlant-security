<?php
namespace FortressWP\modules;

defined( 'ABSPATH' ) || exit;

/**
 * Web Application Firewall
 *
 * Inspects every request at `init` priority 0 - early in WordPress's load,
 * before the main query, template rendering, and before other plugins act on
 * the request. This is a WordPress-integrated WAF: it runs AFTER WordPress
 * (core, DB, and plugin files) has loaded, not before. It is NOT an
 * auto_prepend_file / pre-boot firewall - there is no drop-in and no server
 * config is written. Keep marketing/admin copy consistent with that.
 */
class WAF {

    // ── Rule definitions ───────────────────────────────────────────────────────
    private static array $rules = [];

    public static function init(): void {
        if ( ! get_option( 'aswp_waf_enabled', true ) ) return;
        // Safe Mode (ASWP_SAFE_MODE in wp-config.php) must disable the WAF too -
        // it is documented as the emergency way back in after a lockout, and a
        // WAF in block/tarpit mode that ignored it left admins stuck.
        if ( defined( 'ASWP_BLOCKING_DISABLED' ) && ASWP_BLOCKING_DISABLED ) return;

        self::build_rules();

        // Hook as early as possible - before most plugins run
        add_action( 'init', [ __CLASS__, 'inspect_request' ], 0 );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Rule set
    // ─────────────────────────────────────────────────────────────────────────
    private static function build_rules(): void {
        // The site's own name, for the backup-file rule ("example.com.zip").
        $site_names = '';
        $site_host  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
        if ( '' !== $site_host ) {
            $bare        = (string) preg_replace( '/^www\./', '', $site_host );
            $site_names  = '|(?:www\.)?' . preg_quote( $bare, '/' );
            $first_label = (string) strtok( $bare, '.' );
            if ( strlen( $first_label ) > 2 ) {
                $site_names .= '|' . preg_quote( $first_label, '/' );
            }
        }

        self::$rules = [

            // ── SQL Injection ──────────────────────────────────────────────
            [ 'id' => 'sqli_union',    'cat' => 'sqli',    'sev' => 9, 'name' => 'SQL UNION SELECT',
              'pattern' => '/union(?:\s|\/\*[^*]{0,400}\*\/){1,10}(?:all(?:\s|\/\*[^*]{0,400}\*\/){1,10})?select(?:\s|\/\*[^*]{0,400}\*\/|\()/i',
              'fields'  => [ 'get', 'post', 'cookie', 'path' ] ],

            // The call must carry a number, as it does in an attack
            // ("sleep(5)", "benchmark(5000000,md5(1))", "waitfor delay '0:0:5'").
            // The bare word followed by a parenthesis matched ordinary
            // sentences: "I could not sleep (again)".
            [ 'id' => 'sqli_sleep',    'cat' => 'sqli',    'sev' => 9, 'name' => 'SQL Time-Based Blind',
              'pattern' => '/(?:(?:pg_)?sleep\((?!\s?(?:[a-z]{1,30}(?:\s[a-z0-9 ,.\'\-]{0,60})?\)|\d{1,6}\s[a-z]))|(?:pg_)?sleep\s\(\s?(?:(?:0x[0-9a-f]{1,8}|[\d.]{1,10})\s?\)|select\b|if\s?\(|case\b|@)|benchmark\s?\((?!\s?[a-z]{1,30}[\s)])|waitfor\s?delay\s?(?:[\'"]\s?\d|@))/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'sqli_error',    'cat' => 'sqli',    'sev' => 8, 'name' => 'SQL Error-Based',
              'pattern' => '/(?:extractvalue\s*\(|updatexml\s*\(|exp\s*\(\s*~)/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // A semicolon followed by an SQL STATEMENT, not by an English
            // verb: "; drop table", "; update x set", "; exec xp_". The single
            // word matched "Thanks; update me" and "my order; delete it".
            [ 'id' => 'sqli_stacked',  'cat' => 'sqli',    'sev' => 9, 'name' => 'SQL Stacked Queries',
              'pattern' => '/;\s?(?:insert\s(?:ignore\s|low_priority\s|delayed\s|high_priority\s)?into\s[\w.`"\[\]]{1,64}\s?(?:\(|values\b|select\b|set\b)|insert\s[\w.`"\[\]]{1,64}\s(?:values\b|set\s[\w.`"\[\]]{1,64}\s?=)|update\s(?:ignore\s|low_priority\s)?[\w.`"\[\]]{1,64}\s(?:(?:as\s)?[\w`]{1,30}\s)?set\s[\w.`"\[\]]{1,64}\s?=|delete\s(?:low_priority\s|quick\s|ignore\s){0,3}from\s[\w.`"\[\]]{1,64}(?:\s(?:where|limit|order|using|as)\b|\s?(?:;|--|#|$))|delete\s([\w`]{1,30})\sfrom\s[\w.`"\[\]]{1,64}\s(?:as\s)?\1\b|drop\s(?:temporary\s)?(?:table|database|schema|index|view|user|procedure|function|trigger|event)\s(?:if\sexists\s)?[\w.`"\[\]\'@]{1,64}\s?(?:;|--|#|,|$|cascade\b|restrict\b)|create\s(?:temporary\s|or\sreplace\s)?(?:table|view|function|trigger|procedure|event)\s(?:if\snot\sexists\s)?[\w.`"\[\]]{1,64}\s?(?:\(|as\b|before\b|after\b|returns\b|like\b|select\b)|create\suser\s[\w.`"\'\[\]]{1,64}\s?(?:@|identified\b)|alter\s(?:table|user|database|view|event)\s[\w.`"\'@\[\]]{1,64}\s(?:add|drop|modify|change|rename|identified|engine|convert|character|as|on)\b|truncate\s(?:table\s)?[\w`.]{1,64}\s?(?:;|--|#|$)|prepare\s\w{1,30}\sfrom\s|exec(?:ute)?\s?(?:\(|\s(?:sp_|xp_|master\b|immediate\b|@|\[)))/im',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'sqli_auth',     'cat' => 'sqli',    'sev' => 8, 'name' => 'SQL Auth Bypass',
              'pattern' => "/['\"`]\s*(?:or|and)\s+['\"`]?[01]['\"`]?\s*=\s*['\"`]?[01]/i",
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // A trailing "--" / "#" only counts as a comment injection when it
            // terminates a string-breakout: a quote followed by an SQL token
            // (or/and/union/;/)/=/--/#) somewhere before it, or a closing
            // parenthesis right before it - `' or 1=1--`, `admin'#`, `1) --`.
            // A bare trailing "#" or "--" matched ordinary text (searching for
            // "C#", a comment ending in "wait --") and blocked the request.
            [ 'id' => 'sqli_comment',  'cat' => 'sqli',    'sev' => 7, 'name' => 'SQL Comment Injection',
              // Every repetition is bounded. Unbounded, this pattern took
              // time proportional to the SQUARE of the input's length on a
              // value made of quotes, which let a few large requests keep
              // the server busy without matching anything.
              'pattern' => '/(?:\/\*!\d{0,6}|\/\*\*\/|\)[ \t]?(?:--|#)[ \t]?$|[\'"`]\s{0,2}(?=or\b|and\b|union\b|;|\)|=|--|#)[^\r\n]{0,400}?(?:--|#)[ \t]?$)/im',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'sqli_outband',  'cat' => 'sqli',    'sev' => 9, 'name' => 'SQL Out-of-Band',
              'pattern' => '/(?:load_file\s*\(|into\s+(?:out|dump)file\s)/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // ── XSS ───────────────────────────────────────────────────────
            [ 'id' => 'xss_script',    'cat' => 'xss',     'sev' => 8, 'name' => 'XSS Script Tag',
              // The opening of the tag is enough; scanning on for its ">" made
              // the cost grow with the square of the input.
              'pattern' => '/<\s?script(?:\s[^<>]{0,600}?\b(?:src|href|type|async|defer|nonce|integrity|charset|language|on\w{1,30})\s?=|[^<>]{0,600}>)/i',
              'fields'  => [ 'get', 'post', 'cookie', 'referer' ] ],

            [ 'id' => 'xss_event',     'cat' => 'xss',     'sev' => 8, 'name' => 'XSS Event Handler',
              'pattern' => '/\bon\w{1,30}\s?=\s?["\'`]?\s?(?:javascript|eval|alert|prompt|confirm|print|document|window|location|fetch|setTimeout|setInterval|import|constructor|this)\b/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'xss_jsuri',     'cat' => 'xss',     'sev' => 8, 'name' => 'XSS JavaScript URI',
              // ReDoS hardening: collapse the overlapping `\s*` runs that previously
              // appeared between `data`, `:`, `text/html`, and the trailing `:`. The
              // old expression `data\s*:\s*text\/html\s*:` had nested optional
              // whitespace runs which produced catastrophic backtracking on long
              // crafted strings. Browsers do not allow whitespace inside a URL
              // scheme, and the rule still catches every real-world attack form.
              //
              // The scheme must be followed by something that is code: a call
              // or assignment, a comment, "void", or an opening bracket or
              // quote. The scheme name alone matched a search for the book
              // "JavaScript: The Good Parts".
              'pattern' => '/(?:^\s?(?:javascript|vbscript):\S|["\'=(]\s?(?:javascript|vbscript):\S|(?:javascript|vbscript):\s?(?:[\w$.]{1,60}\s?[(=\[`]|\/[\/*]|(?:void|var|let|const|new|try|if|for|while|await|return|throw|function)\b|[(\[{"\'`!+\-~%&;])|data:text\/html[;,])/i',
              'fields'  => [ 'get', 'post', 'cookie', 'referer' ] ],

            [ 'id' => 'xss_svg',       'cat' => 'xss',     'sev' => 7, 'name' => 'XSS SVG/Iframe',
              'pattern' => '/<\s?(?:svg|iframe|object|embed|frame|meta)\s[^<>]{0,600}?(?:\bon\w{1,30}\s?=|(?:href|src|srcdoc|data|action|formaction)\s?=\s?["\']?\s?(?:javascript:|data:text\/html)|http-equiv\s?=\s?["\']?\s?refresh)/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'xss_dom',       'cat' => 'xss',     'sev' => 7, 'name' => 'XSS DOM Manipulation',
              'pattern' => '/document\s*\.\s*(?:write|cookie|location|body)\s*(?:\[|=|\()/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'xss_encoded',   'cat' => 'xss',     'sev' => 7, 'name' => 'XSS Encoded Payload',
              'pattern' => '/(?:%3c\s*script|\\\\u003c\s*script|&lt;\s*script)/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'xss_tpl',       'cat' => 'xss',     'sev' => 8, 'name' => 'Template Injection',
              // Bounded for the same reason as sqli_comment above. The text
              // between the opening braces and the keyword may not contain a
              // brace: with that, a value made of nothing but "{{" costs one
              // step per brace instead of two hundred.
              'pattern' => '/(?:\{\{[^{}]{0,300}?(?:constructor|__proto__|process|require|import|eval|alert|document|window)[^}]{0,300}?\}\}|\$\{[^{}]{0,300}?(?:constructor|__proto__|process|require|import|eval|alert|document|window)[^}]{0,300}?\}|<%[=\-][^%]{1,300}%>|#\{[^{}]{0,300}?(?:constructor|__proto__|process|require|import|eval|alert|document|window)[^}]{0,300}?\})/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // ── LFI / Path Traversal ──────────────────────────────────────
            // One "../" directly before a system folder NAME is what every
            // traversal ends in, however many "../" precede it; matching the
            // whole run made the cost quadratic. The name must be complete
            // (followed by a slash or the end), so "../variables.css" and
            // "../homepage.html" in ordinary content no longer match.
            [ 'id' => 'lfi_traversal', 'cat' => 'lfi',     'sev' => 8, 'name' => 'Path Traversal',
              'pattern' => '/\.{2}[\/\\\\](?:(?:etc|proc|windows|winnt|boot|var|usr|tmp|home|root|sys|dev)(?=[\/\\\\]|$|[\s"\'&?#;)>|*,])|(?:boot|win|php|system)\.ini\b|wp-config\.php)/i',
              'fields'  => [ 'get', 'post', 'cookie', 'path' ] ],

            [ 'id' => 'lfi_wrapper',   'cat' => 'lfi',     'sev' => 9, 'name' => 'PHP Stream Wrapper',
              'pattern' => '/(?:php|phar|data|zip|glob|expect|input|fd)\s*:\/\//i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'lfi_wpconfig',  'cat' => 'lfi',     'sev' => 10,'name' => 'wp-config Access Attempt',
              'pattern' => '/wp-config(?:\.php)?(?:\.bak|\.old|\.backup|\.txt|~)?$/i',
              'fields'  => [ 'get', 'path', 'referer' ] ],

            // A real NUL byte, however it was encoded (the value has been URL-
            // and \x-decoded by the time it is matched). Until 1.1.42 this
            // only fired because WordPress had turned the byte into the two
            // characters "\0", and that text also matched Windows paths such
            // as C:\Users\anna\01_scans.
            [ 'id' => 'lfi_nullbyte',  'cat' => 'lfi',     'sev' => 8, 'name' => 'Null Byte Injection',
              'pattern' => '/(?:\x00|%00)/',
              'fields'  => [ 'get', 'post', 'cookie', 'path' ] ],

            // ── Remote Code Execution ─────────────────────────────────────
            // After a backtick, "&&", "||" or "$(" a command name is enough.
            // After a semicolon, which is ordinary punctuation, the command
            // must also be followed the way a command is: nothing, another
            // separator, or an argument that starts like one ("-la", "/etc",
            // "http://"). "my order; ID 12345" and the generated password
            // "k9$Tq;id!R2m" both used to match this severity-10 rule.
            [ 'id' => 'rce_shell',     'cat' => 'rce',     'sev' => 10,'name' => 'Shell Command Injection',
              'pattern' => '/(?:(?:`|&&|\$\()\s?(?:ls|cat|id|whoami|uname|wget|curl|nc|bash|sh|python[23]?|perl|ruby)\b|;\s?(?-i:(?:ls|cat|id|whoami|uname|pwd|bash|sh|python[23]?|perl|ruby)(?=\s?(?:$|[;|&`)>"\'#<$}\]])|\s(?:[\-\/.~$<>*"\']|\d>|https?:|[\w.\-\/]{1,60}\.(?:sh|py|pl|rb|php|txt|conf|cfg|ini|log|bash|bak|sql)\b))|(?:wget|curl|nc|ncat)\s(?:-|["\']?https?:|\/|[\w.\-]{1,80}\.[a-z]{2,}|\d{1,3}\.\d{1,3}\.)))/im',
              'fields'  => [ 'get', 'post' ] ],

            [ 'id' => 'rce_eval',      'cat' => 'rce',     'sev' => 10,'name' => 'PHP Code Execution',
              'pattern' => '/(?:eval|assert|preg_replace)\s?\(\s?(?:base64_decode|str_rot13|gzinflate|gzuncompress|gzdecode|rawurldecode)\s?\(/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // A CALL, not the word: the argument is a string, a variable or
            // another call ("system('id')", exec of a GET value), or one bare word
            // with no space before the bracket ("system(id)"). The word
            // followed by any bracket matched "My operating system (Windows 11)".
            [ 'id' => 'rce_phpfunc',   'cat' => 'rce',     'sev' => 9, 'name' => 'PHP Dangerous Functions',
              'pattern' => '/(?<![\w$])(?<!->)(?<!::)(?:system|passthru|shell_exec|proc_open|popen|exec)(?:\s?\(\s?(?:[\'"$`(@\[~!]|\.\.\.|[\w\\\\]{1,60}\s?\()|\(\s?[\w.\/\-:]{2,40}(?:[\s,][\w.\/\-:]{1,40}){0,3}\s?\))/i',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            // ── Object Injection / Deserialization ────────────────────────
            [ 'id' => 'deser_obj',     'cat' => 'deser',   'sev' => 9, 'name' => 'PHP Object Injection',
              'pattern' => '/O:\d+:"[A-Za-z_\\\\][A-Za-z0-9_\\\\]*":\d+:\{/',
              'fields'  => [ 'get', 'post', 'cookie' ] ],

            [ 'id' => 'deser_payload', 'cat' => 'deser',   'sev' => 8, 'name' => 'Serialized Payload',
              'pattern' => '/(?:^|\s|=|;)(?:a|s|i|d|b|N|O|C):\d+(?::\d+)?\{/',
              'fields'  => [ 'get', 'post' ] ],

            // ── SSRF ──────────────────────────────────────────────────────
            // An internal address in the HOST position of a URL (or as the
            // whole value), which is what a server-side request needs. The
            // address anywhere in the text matched "it works on localhost"
            // and "my IP is 10.1.2.3". The site's own address is taken out
            // of the value first (see inspect_request), so a site that lives
            // on a private address can still be redirected to itself.
            [ 'id' => 'ssrf_internal', 'cat' => 'ssrf',    'sev' => 9, 'name' => 'SSRF Internal Network',
              'pattern' => '/(?:(?:\b(?:https?|ftp|gopher|dict|ldap|tftp|sftp|file):[\/\\\\]{0,3}|\/\/)(?:[^\/\s?#]{0,200}@)?(?:169\.254\.169\.254|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:[0-9a-f.:]{1,20}\]|metadata\.google\.internal)\.?(?=[:\/?#"\'<,;&\\\\]|\s?$|(?:nip|sslip|xip)\.io\b)|^\s?["\']?(?:(?:169\.254\.169\.254|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|\[::1\]|\[::ffff:[0-9a-f.:]{1,20}\]|metadata\.google\.internal)\.?|::1)(?=[:\/?#"\',;]|\s?$))/i',
              'fields'  => [ 'get', 'post' ] ],

            // ── WordPress-Specific ────────────────────────────────────────
            [ 'id' => 'wp_debug_log',  'cat' => 'wp',      'sev' => 7, 'name' => 'Debug Log Access',
              'pattern' => '/debug\.log$/i',
              'fields'  => [ 'path' ] ],

            [ 'id' => 'wp_env',        'cat' => 'wp',      'sev' => 8, 'name' => '.env File Access',
              'pattern' => '/\.env(?:\.(?:local|prod|dev|staging))?$/i',
              'fields'  => [ 'path' ] ],

            [ 'id' => 'wp_git',        'cat' => 'wp',      'sev' => 8, 'name' => 'Git Repository Access',
              'pattern' => '/\.git(?:\/(?:config|HEAD|index|COMMIT_EDITMSG))?$/i',
              'fields'  => [ 'path' ] ],

            [ 'id' => 'wp_xmlrpc_mc',  'cat' => 'wp',      'sev' => 8, 'name' => 'XML-RPC Multicall Abuse',
              'pattern' => '/system\.multicall/i',
              'fields'  => [ 'body' ] ],

            // Database dumps and ".bak" copies by extension; archives only
            // when the file is NAMED like a backup. Any ".zip" matched a
            // shop's downloadable price list.
            [ 'id' => 'wp_backup',     'cat' => 'wp',      'sev' => 7, 'name' => 'Backup File Access',
              'pattern' => '/(?:\.(?:sql|bak|backup|swp)(?:\.(?:gz|zip|bz2|tar|tar\.gz|tgz))?|\.(?:php|sql|inc|conf|config|ini|env|htaccess)\.(?:old|orig|save|copy)|^\/[\w.\-]{1,60}\.(?:zip|tar|tar\.gz|tgz|rar|7z)|(?:^|\/)(?:[\w.\-]{0,40}(?:backup|bak|bkp|dump|database)[\w.\-]{0,40}|db|sql|mysql|www|wwwroot|site|website|web|html|htdocs|public|public_html|wordpress|wp|wp-content|uploads|plugins|themes|files|data|home|old|new|archive|latest|full|\d{1,4}' . $site_names . ')\.(?:zip|tar|tar\.gz|tgz|rar|7z))\s?$/i',
              'fields'  => [ 'path' ] ],

            [ 'id' => 'wp_readme',     'cat' => 'wp',      'sev' => 5, 'name' => 'WP Readme Access',
              'pattern' => '/(?:readme\.html|license\.txt|readme\.txt|wp-config\.php\.bak)$/i',
              'fields'  => [ 'path' ] ],

            // ── Scanner Detection (UA-based) ────────────────────────────────
            // Named scanners - match known User-Agent signatures.
            // WPScan default: "WPScan v3.x.x (https://wpscan.com/...)"
            // WPScan w/ Typhoeus: header set by Ruby http library Typhoeus/Ethon
            // "httpx" is ProjectDiscovery's probe; "python-httpx/0.28" and
            // "httpx.rb/1.2" are Python and Ruby HTTP libraries (as
            // python-requests is) and go to scanner_tool_ua below. Until 1.1.51 it matched here, and one
            // request from an integration built on it banned its address.
            [ 'id' => 'scanner_named', 'cat' => 'scanner', 'sev' => 10,'name' => 'Security Scanner Detected',
              'pattern' => '/(?:sqlmap|nikto|nmap|masscan|wpscan|wpvulndb|dirbuster|gobuster|nuclei|acunetix|nessus|burpsuite|zaproxy|havij|openvas|vega\/|wfuzz|ffuf|feroxbuster|(?<!python-)httpx(?!\.rb)|subfinder|amass|katana|jaeles|xsstrike|dalfox|commix|tplmap)/i',
              'fields'  => [ 'ua' ] ],

            // Automated HTTP libraries - real browsers never expose these UAs.
            // Go-http-client = WPProbe default (before uarand randomisation).
            // python-requests/urllib = common WPScan wrappers & custom scripts.
            // Severity 7: the request is refused in Block mode, but the
            // address is not banned for it (auto-block starts at 8). At 8 one
            // request from a mobile app or an integration banned its address.
            [ 'id' => 'scanner_tool_ua', 'cat' => 'scanner', 'sev' => 7,'name' => 'Automated Tool User-Agent',
              'pattern' => '/(?:^Go-http-client|^python-requests|^python-httpx|^httpx\.rb\/|^python-urllib|^python\/|^libwww-perl|^Faraday|^aiohttp|^node-fetch|^undici|^axios|^got\/\d|^Java\/|^Apache-HttpClient|^okhttp|^Ruby|^Typhoeus|^Mechanize|^PHPCrawl|^Scrapy|^colly|^PycURL|^Wget|^Curl\/|^lwp-trivial|^libcurl|^Jakarta|^Jersey|^Embarcadero|^Deno\/|^Bun\/)/i',
              'fields'  => [ 'ua' ] ],

            // ── Scanner Detection (Path-based) ─────────────────────────────
            // Direct access to plugin readme/changelog files. Both WPScan and
            // WPProbe probe these to extract version numbers. Normal visitors
            // never request them. WPProbe tries 3 case variants:
            // readme.txt, Readme.txt, README.txt.
            [ 'id' => 'scanner_readme_enum', 'cat' => 'scanner', 'sev' => 8, 'name' => 'Plugin Readme Enumeration',
              'pattern' => '/\/wp-content\/plugins\/[a-z0-9_-]+\/(?:readme|README|Readme)\.(?:txt|md)$/i',
              'fields'  => [ 'path' ] ],

            // WPScan probes plugin changelog/license files for version info.
            [ 'id' => 'scanner_changelog_enum', 'cat' => 'scanner', 'sev' => 7, 'name' => 'Plugin Changelog Probe',
              'pattern' => '/\/wp-content\/plugins\/[a-z0-9_-]+\/(?:changelog|CHANGELOG|CHANGES|license)\.(?:txt|md|html)$/i',
              'fields'  => [ 'path' ] ],

            // WPProbe checks for 403 vs 404 on bare plugin directories.
            // Normal traffic never requests a trailing-slash directory path.
            [ 'id' => 'scanner_plugin_dir', 'cat' => 'scanner', 'sev' => 7, 'name' => 'Plugin Directory Probe',
              'pattern' => '/\/wp-content\/plugins\/[a-z0-9_-]+\/$/i',
              'fields'  => [ 'path' ] ],

            // WPScan probes theme style.css / screenshot.png for detection.
            // Theme stylesheets load from enqueued handles (with ?ver= param).
            // A bare direct request without query params is enumeration.
            [ 'id' => 'scanner_theme_enum', 'cat' => 'scanner', 'sev' => 7, 'name' => 'Theme Enumeration Probe',
              'pattern' => '/\/wp-content\/themes\/[a-z0-9_-]+\/(?:style\.css|screenshot\.png)$/i',
              'fields'  => [ 'path' ] ],

            // WPProbe fetches /wp-content/uploads/ directory listing for plugin discovery.
            // Real visitors never request the uploads directory root.
            [ 'id' => 'scanner_uploads_dir', 'cat' => 'scanner', 'sev' => 8, 'name' => 'Uploads Directory Probe',
              'pattern' => '/\/wp-content\/(?:uploads|mu-plugins)\/$/i',
              'fields'  => [ 'path' ] ],

            // WPScan probes xmlrpc.php with POST to system.listMethods for fingerprinting.
            [ 'id' => 'scanner_xmlrpc_list', 'cat' => 'scanner', 'sev' => 8, 'name' => 'XML-RPC Method Enumeration',
              'pattern' => '/system\.listMethods/i',
              'fields'  => [ 'body' ] ],

            // Catch WPScan wp-login.php username enumeration via specific POST patterns.
            // WPScan sends login requests with incrementing usernames to see
            // "Invalid username" vs "incorrect password" error messages.
            [ 'id' => 'scanner_user_enum',   'cat' => 'scanner', 'sev' => 7, 'name' => 'Author/User Enumeration',
              'pattern' => '/\?author=\d+/i',
              'fields'  => [ 'get' ] ],
        ];
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Main inspection
    // ─────────────────────────────────────────────────────────────────────────
    public static function inspect_request(): void {
        // Whitelisted IPs bypass the WAF entirely
        $ip = \FortressWP\RequestLogger::get_real_ip();
        if ( class_exists( 'FortressWP\\Whitelist' ) && \FortressWP\Whitelist::is_allowed( $ip ) ) return;

        // Logged-in administrators bypass the WAF entirely.
        // If an admin account is compromised the attacker already has full
        // WordPress access; the WAF cannot mitigate that scenario, and
        // false positives could lock the admin out of their own site.
        if ( self::is_current_user_admin() ) {
            return;
        }

        // Logged-in content editors working INSIDE wp-admin, admin-ajax or the
        // REST API (Gutenberg saves) are exempt too. Those endpoints enforce
        // WordPress capabilities themselves; the WAF's job is the anonymous
        // attack surface. Without this, an Editor saving a post that contains
        // a <script> example or an SQL snippet had the entire save refused
        // with a 403 (it looked like a broken Save button) once the WAF was in
        // block mode. Front-end submissions by these users are still inspected.
        if ( is_user_logged_in() && function_exists( 'current_user_can' ) && current_user_can( 'edit_posts' ) ) {
            $uri     = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- substring test only
            $is_rest = str_contains( $uri, '/wp-json/' ) || isset( $_GET['rest_route'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- routing check
            if ( is_admin() || ( defined( 'DOING_AJAX' ) && DOING_AJAX ) || $is_rest ) {
                return;
            }
        }

        // Non-admin logged-in users: optionally skip WAF on AJAX requests.
        // SECURITY: scoped to users who can manage_options OR can edit_pages
        // - never to subscriber-level accounts. WooCommerce/membership sites
        // routinely auto-create subscriber accounts, so a blanket "all
        // logged-in users" exemption was a full WAF bypass for any attacker
        // who could register.
        if ( defined( 'DOING_AJAX' ) && DOING_AJAX && is_user_logged_in() ) {
            if ( get_option( 'aswp_waf_whitelist_logged_in', false )
                 && function_exists( 'current_user_can' )
                 && ( current_user_can( 'manage_options' ) || current_user_can( 'edit_pages' ) ) ) {
                return;
            }
        }

        // Skip CLI
        if ( defined( 'WP_CLI' ) && WP_CLI ) return;

        // Build request targets
        $targets = self::build_targets();

        $mode = get_option( 'aswp_waf_mode', 'log' );

        // ── Smart UA-scanning: only flag tool UAs on sensitive paths ──────
        // A `Java/1.8` request to /pricing/ is just browsing - not an attack.
        // Only flag automated tool UAs when they're probing WordPress internals
        // (login, admin, REST API, plugin/theme dirs, xmlrpc, etc.).
        // Also bypass entirely for known service UAs (Google, Microsoft, etc.)
        // or known search engine / cloud provider IP ranges.
        $ua_str          = $targets['ua'][0] ?? '';
        $is_known_svc    = self::is_known_service_ua( $ua_str );
        $path_str        = $targets['path'][0] ?? '';
        $skip_tool_ua    = $is_known_svc
                        || self::is_search_engine_ip( $ip )
                        || ! self::is_sensitive_path( $path_str );

        // Decode every value ONCE, not once per rule (39 rules used to decode
        // each value 39 times), and stop reading at a fixed number of bytes
        // per request so that the work one request can cause is bounded.
        $decoded = self::decode_targets( $targets );

        // The site's own address, for the SSRF rule: a site that lives on a
        // private address must be able to carry its own URL in redirect_to.
        $own_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
        // ...on its own port only: a site on localhost must not excuse
        // http://localhost:6379/, which is somebody else's service.
        $port     = wp_parse_url( home_url(), PHP_URL_PORT );
        $own_port = $port ? '(?::' . (int) $port . ')?' : '';

        foreach ( self::$rules as $rule ) {
            if ( ! self::is_rule_enabled( $rule['id'] ) ) continue;

            // Skip scanner_tool_ua for known services or regular content paths
            if ( $skip_tool_ua && $rule['id'] === 'scanner_tool_ua' ) continue;

            // A body that is not a form (XML, plain text) is matched by the
            // rules for form fields, under its own name: what is logged for
            // it is the matching text only, never what stands around it,
            // because a login sent as XML or text carries its password there.
            $fields = $rule['fields'];
            if ( in_array( 'post', $fields, true ) ) {
                $fields[] = 'rawpost';
            }

            foreach ( $fields as $field ) {
                if ( empty( $decoded[ $field ] ) ) continue;
                $raw = 'rawpost' === $field || 'body' === $field;

                foreach ( $decoded[ $field ] as $value ) {
                    if ( 'ssrf_internal' === $rule['id'] && '' !== $own_host && false !== stripos( $value, $own_host ) ) {
                        // The host and nothing longer: 192.168.1.20 must not
                        // also excuse 192.168.1.200.
                        $value = (string) preg_replace( '~//' . preg_quote( $own_host, '~' ) . $own_port . '(?=[/?#]|$)~i', '//own-site.invalid', $value );
                    }

                    $found = preg_match( $rule['pattern'], $value, $m, PREG_OFFSET_CAPTURE );
                    if ( 1 === $found ) {
                        self::handle_match( $rule, 'rawpost' === $field ? 'post' : $field, self::excerpt( $value, (int) $m[0][1], strlen( $m[0][0] ), $raw ), $mode );
                        return; // Stop at first match
                    }
                    // false = the regex engine gave up (backtrack or JIT stack
                    // limit). That is not "no match": say so once per request.
                    if ( false === $found ) {
                        self::note_regex_failure( $rule['id'] );
                    }
                }
            }
        }

        // ── Behavioral detection: scanner enumeration burst ─────────────
        // After regex rules pass, check if this IP is doing rapid plugin
        // enumeration (WPScan aggressive mode / WPProbe bruteforce mode).
        self::check_enumeration_burst( $targets, $mode );
    }

    /**
     * Detect rapid plugin/theme enumeration (behavioral, not regex).
     *
     * Both WPScan (aggressive) and WPProbe (bruteforce) hit hundreds of
     * /wp-content/plugins/{slug}/ or /wp-content/themes/{slug}/ paths
     * in seconds. Normal visitors hit zero.
     *
     * Uses a short-lived transient per IP that stores unique slug count.
     * Threshold: >15 unique slugs within 60 seconds = auto-block.
     */
    private static function check_enumeration_burst( array $targets, string $mode ): void {
        $path = $targets['path'][0] ?? '';
        if ( ! preg_match( '#/wp-content/(?:plugins|themes)/([a-z0-9_-]+)/#i', $path, $m ) ) {
            return;
        }
        $slug = strtolower( $m[1] );
        $ip   = \FortressWP\RequestLogger::get_real_ip();
        $key  = 'aswp_enum_' . md5( $ip );

        $data = get_transient( $key );
        if ( ! is_array( $data ) ) {
            $data = [ 'slugs' => [], 'first' => time() ];
        }

        // Expire if older than 60 seconds (reset window)
        if ( ( time() - $data['first'] ) > 60 ) {
            $data = [ 'slugs' => [], 'first' => time() ];
        }

        $data['slugs'][ $slug ] = true;
        set_transient( $key, $data, 120 );

        $threshold = (int) get_option( 'aswp_enum_threshold', 15 );
        if ( count( $data['slugs'] ) >= $threshold ) {
            $synth_rule = [
                'id'   => 'scanner_enum_burst',
                'cat'  => 'scanner',
                'sev'  => 10,
                'name' => 'Enumeration Burst Detected (' . count( $data['slugs'] ) . ' slugs in 60s)',
            ];
            delete_transient( $key );
            self::handle_match( $synth_rule, 'path', $path, $mode );
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Handle a rule match
    // ─────────────────────────────────────────────────────────────────────────
    // phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- WAF inspects raw request data; nonce is not applicable
    private static function handle_match( array $rule, string $field, string $value, string $mode ): void {
        $ip     = \FortressWP\RequestLogger::get_real_ip();
        $uri    = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
        // Cut to the width of the column. Apache hands PHP any word as the
        // method, and $wpdb refuses a row with a value longer than its
        // column without an error: a request sent with a 12-letter method
        // was blocked and left no trace in the log.
        $method = isset( $_SERVER['REQUEST_METHOD'] ) ? substr( strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ), 0, 10 ) : 'GET';

        // Log the event. In Log Only mode the request goes through, so it is a
        // "waf_match", not a "waf_block": block counts (WAF page, daily digest,
        // incident report) read waf_block only; Top Triggered reads both.
        $passive = in_array( $mode, [ 'detect', 'log' ], true );
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => $passive ? 'waf_match' : 'waf_block',
                'severity'    => self::sev_label( $rule['sev'] ),
                'ip'          => $ip,
                'user_id'     => get_current_user_id(),
                'url'         => home_url( $uri ),
                'method'      => $method,
                'rule_id'     => $rule['id'],
                // $value is the excerpt around the match (see excerpt()), not
                // the start of the field: the first 200 characters of a login
                // or checkout form are usually not the attack and can be
                // someone's password.
                'description' => sprintf( 'WAF: %s matched in %s field. Payload: %s',
                    $rule['name'], $field, esc_html( substr( $value, 0, 200 ) ) ),
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s','%s','%s','%d','%s','%s','%s','%s','%s' ]
        );

        // Update visitor log row if we have one. In Log Only mode the request
        // goes through, so the row records the match without claiming a block:
        // it used to say "403, blocked", which the dashboard's Blocked (24h)
        // count and traffic chart then reported as blocked attacks.
        if ( ! empty( $GLOBALS['aswp_current_log_id'] ) ) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
            $wpdb->update(
                $wpdb->prefix . 'aswp_visitor_log',
                $passive
                    ? [ 'block_reason' => 'WAF log only: ' . $rule['name'] ]
                    : [ 'is_blocked' => 1, 'block_reason' => 'WAF: ' . $rule['name'], 'status_code' => 403 ],
                [ 'id' => $GLOBALS['aswp_current_log_id'] ],
                $passive ? [ '%s' ] : [ '%d','%s','%d' ],
                [ '%d' ]
            );
        }

        // phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
        // Respond based on mode
        switch ( $mode ) {
            case 'detect':
            case 'log':
                // Log only - do NOT block or auto-ban in passive mode
                break;

            case 'tarpit':
                self::maybe_autoblock( $ip, $rule );
                if ( ! headers_sent() ) {
                    // 403 and no-cache: the old blank 200 could be stored by a
                    // page cache or CDN and served to real visitors.
                    http_response_code( 403 );
                    if ( function_exists( 'nocache_headers' ) ) {
                        nocache_headers();
                    }
                    // Each tarpitted request holds a PHP worker for 3 seconds.
                    // Only two may do so at once; the rest are refused at once.
                    // Without the cap, a handful of requests per second from
                    // addresses that are not blocked yet (or with auto-block
                    // off) kept every worker of a small site asleep.
                    if ( ! self::take_tarpit_slot() ) {
                        exit;
                    }
                    if ( function_exists( 'set_time_limit' ) ) {
                        @set_time_limit( 6 ); // phpcs:ignore Generic.PHP.NoSilencedErrors.Discouraged, Squiz.PHP.DiscouragedFunctions.Discouraged, WordPress.PHP.NoSilencedErrors.Discouraged -- intentional for WAF tarpit slow-drip response; hosts may list it in disable_functions
                    }
                    ob_start();
                    for ( $i = 0; $i < 3; $i++ ) {
                        echo esc_html( str_repeat( ' ', 512 ) );
                        if ( connection_aborted() ) break;
                        @ob_flush(); flush(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- flushing whitespace padding
                        sleep( 1 );
                    }
                    ob_end_clean();
                    exit;
                }
                break;

            case 'challenge':
                // TODO: serve JS challenge - fall through to block for now
            case 'block':
            default:
                self::maybe_autoblock( $ip, $rule );
                self::send_block_response( $rule );
                break;
        }
    }

    private static function maybe_autoblock( string $ip, array $rule ): void {
        // Never auto-block a logged-in administrator - prevents self-lockout
        if ( self::is_current_user_admin() ) return;

        // Never auto-block IPs from major search engine / cloud providers.
        // A WAF rule may still block the CURRENT request, but we don't persist
        // the ban - otherwise one false-positive on a sensitive path bans the
        // crawler from all pages for the entire auto-block duration.
        if ( self::is_search_engine_ip( $ip ) ) return;

        if ( $rule['sev'] >= 8 && get_option( 'aswp_waf_autoblock', true ) ) {
            // 0 means "permanent" to block_ip(); the setting is limited to 60 s..30 days.
            $duration = \FortressWP\SettingsSpec::int( 'aswp_auto_block_duration' );
            $blocked  = \FortressWP\modules\IPManager::block_ip(
                $ip,
                'Auto-blocked by WAF: ' . $rule['name'],
                $duration,
                $rule['id'],
                0
            );
            if ( $blocked ) {
                do_action( 'aswp_security_event', 'waf_autoblock', sprintf(
                    'IP %s was blocked for %s: it triggered the firewall rule "%s".',
                    $ip,
                    $duration > 0 ? human_time_diff( 0, $duration ) : 'good',
                    $rule['name']
                ), 'low' );
            }
        }
    }

    /**
     * Check if the IP belongs to a known search engine or major cloud provider.
     * Used to prevent auto-blocking crawlers that trigger false positives.
     *
     * This is separate from Whitelist::is_allowed() - whitelisting exempts the
     * IP from ALL security checks. This only prevents persistent auto-blocking;
     * the WAF still blocks individual malicious requests from these IPs.
     */
    private static function is_search_engine_ip( string $ip ): bool {
        if ( ! class_exists( 'FortressWP\\Whitelist' ) ) return false;
        return \FortressWP\Whitelist::is_google_ip( $ip )
            || \FortressWP\Whitelist::is_microsoft_ip( $ip );
    }

    private static function send_block_response( array $rule ): void {
        if ( headers_sent() ) return;
        $code = (int) get_option( 'aswp_block_response_code', 403 );
        http_response_code( $code );
        header( 'Content-Type: text/html; charset=utf-8' );
        // Do not add identifying headers - avoid fingerprinting the security plugin
        wp_register_style( 'aswp-block-page', ASWP_URL . 'includes/assets/css/block-page.css', [], ASWP_VERSION );
        wp_enqueue_style( 'aswp-block-page' );
        echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Access Denied</title>';
        wp_print_styles( 'aswp-block-page' );
        echo '</head>
<body><div class="card">
<div class="icon">🛡️</div>
<h1>Request Blocked</h1>
<p>This request has been blocked because it matches a known attack pattern.</p>
<p><small>Rule: ' . esc_html( $rule['name'] ) . ' &nbsp;|&nbsp; If you believe this is a mistake, contact the site administrator.</small></p>
<p><small>Site owner locked out? Add <code>define( \'ASWP_SAFE_MODE\', true );</code> to wp-config.php to pause all blocking, then adjust the rule.</small></p>
</div></body></html>';
        exit;
    }

    /**
     * Check if the UA belongs to a known legitimate service that uses
     * HTTP library user-agents (Java/, Apache-HttpClient, okhttp, etc.)
     *
     * Google and Microsoft services often send requests with generic library
     * UAs but include their service name. Plain "Java/1.8" from an unknown
     * source is still caught - only UAs that also identify their service pass.
     */
    private static function is_known_service_ua( string $ua ): bool {
        if ( $ua === '' ) return false;
        $lower = strtolower( $ua );
        $patterns = [
            // Google services
            'google',                   // Google-HTTP-Java-Client, Google-Site-Verification, etc.
            'apis-google',              // Google APIs
            'feedfetcher-google',       // Google Feed Fetcher
            'adsbot',                   // AdsBot-Google
            'mediapartners',            // Mediapartners-Google (AdSense)
            // Microsoft services
            'microsoft',               // Microsoft Office, Microsoft Outlook, Microsoft-CryptoAPI, etc.
            'msn',                     // msnbot
            'bingpreview',             // Bing URL Preview
            'bingbot',                 // Bing crawler
            'outlook',                 // Outlook link prefetch
            'office',                  // Office link validation
            'azure',                   // Azure Traffic Manager / Azure DevOps
            'onedrive',                // OneDrive link checker
            'sharepoint',              // SharePoint crawler
            'teams',                   // Microsoft Teams link unfurl
            'skype',                   // Skype URI Preview
            // Apple services
            'apple',                   // Applebot, Apple-PubSub
            // Meta / social
            'facebookexternalhit',     // Facebook link previews
            'linkedinbot',             // LinkedIn link previews
            // Monitoring / uptime (common false positives)
            'uptimerobot',
            'pingdom',
            'statuscake',
            'site24x7',
            'datadog',
            'newrelic',
        ];
        foreach ( $patterns as $p ) {
            if ( str_contains( $lower, $p ) ) return true;
        }
        return false;
    }

    /**
     * Check if the request path targets WordPress internals (login, admin,
     * REST API, plugin/theme directories, xmlrpc, etc.).
     *
     * Regular content paths (/pricing/, /blog/, /about/, images, etc.) are
     * NOT sensitive - automated tools accessing them is just browsing, not
     * scanning. We only flag tool UAs when they probe sensitive endpoints.
     */
    private static function is_sensitive_path( string $path ): bool {
        $path = strtolower( $path );
        $sensitive = [
            '/wp-admin',
            '/wp-login.php',
            // Not /wp-json/: the REST API exists to be called by programs.
            // Mobile apps (okhttp), integrations (axios, python-requests,
            // Java) and uptime checks use exactly these user agents, and a
            // "tool user agent" there refused them. REST policies and rate
            // limits cover the API. Not /wp-content/uploads/ either: media
            // is fetched by feed readers, podcast apps and link checkers.
            '/xmlrpc.php',
            '/wp-content/plugins/',
            '/wp-content/themes/',
            '/wp-content/mu-plugins/',
            '/wp-includes/',
            '/.git',
            '/.env',
            '/.htaccess',
            '/wp-config',
            '/readme.html',
            '/license.txt',
        ];
        foreach ( $sensitive as $prefix ) {
            if ( str_contains( $path, $prefix ) ) return true;
        }
        // Media under uploads is fetched by all kinds of programs; a PHP file
        // there is not media.
        if ( str_contains( $path, '/wp-content/uploads/' ) && preg_match( '/\.(?:php\d?|phtml|phar)$/', $path ) ) return true;
        // Also check full URI for query string probing (author enum, etc.)
        // $path from build_targets is stripped at '?', so check raw URI.
        $uri = strtolower( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ( str_contains( $uri, '?author=' ) ) return true;
        return false;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────
    // phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- WAF inspects raw request data for attack pattern detection; all values are sanitized via esc_html()/sanitize_text_field() before database storage in handle_match()
    /**
     * Most bytes of one request the rules are run on. With PCRE's JIT
     * compiler (the PHP default) the whole megabyte costs a fraction of a
     * second on input built to be slow; without it the same work takes
     * about ten times longer, so request_budget() allows an eighth.
     */
    private const MAX_REQUEST_BYTES = 1048576;

    private static function request_budget(): int {
        return ini_get( 'pcre.jit' ) ? self::MAX_REQUEST_BYTES : (int) ( self::MAX_REQUEST_BYTES / 8 );
    }

    /** How deep nested arrays (form fields, JSON) are followed. */
    private const MAX_DEPTH = 10;

    private static function build_targets(): array {
        // CRITICAL: do NOT pass URL/path/UA through sanitize_text_field() before
        // matching. sanitize_text_field strips `<` and `>`, normalises whitespace,
        // and removes control bytes - exactly the chars that LFI / XSS / RCE
        // payloads rely on. Use raw wp_unslash() values for matching; sanitize
        // only when storing to the events table (see handle_match()).
        $path   = isset( $_SERVER['REQUEST_URI'] )     ? (string) strtok( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), '?' ) : '';
        $ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] )                     : '';
        $ref    = isset( $_SERVER['HTTP_REFERER'] )    ? (string) wp_unslash( $_SERVER['HTTP_REFERER'] )                       : '';

        // WordPress adds a backslash before every quote, backslash and NUL in
        // $_GET, $_POST and $_COOKIE before `init` (wp_magic_quotes). Until
        // 1.1.42 the rules were run on that slashed text, so every rule that
        // expects a quote next to something (onerror="alert(1)", ' or '1'='1,
        // O:8:"stdClass") saw a backslash in between and did not match: the
        // most common attack strings went through in every mode.
        //
        // Password fields are never inspected and so never stored, on any
        // address (see is_credential_key()). Until 1.1.42 that was true only
        // for wp-login.php, which left out WooCommerce, every other login or
        // registration form, and the site's own custom login address.
        $get    = self::flatten( (array) wp_unslash( $_GET ), false, true );
        $post   = self::flatten( (array) wp_unslash( $_POST ), true, true );
        $cookie = self::flatten( (array) wp_unslash( $_COOKIE ), false, false );

        // Raw body (XML-RPC, JSON, ...). Read for every method that can carry
        // one, up to the same limit as everything else.
        $body       = '';
        $raw_post   = [];
        $method_raw = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) );
        if ( ! in_array( $method_raw, [ 'GET', 'HEAD', 'OPTIONS' ], true ) ) {
            $body = (string) @file_get_contents( 'php://input', false, null, 0, self::MAX_REQUEST_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- the stream is unavailable on some SAPIs

            // When $_POST is empty, the body came via a non-form Content-Type
            // (application/json, text/plain, application/xml, etc.). Merge body
            // values into 'post' targets so all existing rules inspect them.
            if ( '' !== $body && empty( $_POST ) ) {
                $ct   = strtolower( sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ?? '' ) ) );
                $json = null;
                // Decoded only up to a quarter of a megabyte. A bigger body can
                // hold hundreds of thousands of values, and decoding those
                // costs more memory than a small site allows a request
                // (WordPress's default is 40 MB). Above that size the body is
                // inspected as text, below.
                if ( str_contains( $ct, 'json' ) && strlen( $body ) <= 262144 ) {
                    // Intentionally unsanitized: WAF must inspect raw decoded values
                    // to detect attack payloads (SQLi, XSS, etc.) in JSON request bodies.
                    $json = json_decode( $body, true, 64 ); // phpcs:ignore -- WAF attack detection requires raw unsanitized values
                }
                if ( is_array( $json ) ) {
                    // The decoded values stand in for the body (minus password
                    // fields). The raw text is not added on top: it would put
                    // the passwords straight back.
                    $post = array_merge( $post, self::flatten( $json, true, true ) );
                } elseif ( '' === $ct || str_starts_with( $ct, 'text/' ) || str_contains( $ct, 'xml' )
                           || str_contains( $ct, 'json' ) || str_contains( $ct, 'x-www-form-urlencoded' ) ) {
                    // Text of another kind (XML, plain text, JSON that did not
                    // parse): the rules run on the body as it is. Binary
                    // bodies (an image sent to the media endpoint) are not
                    // text and are left alone; they are full of bytes that
                    // look like anything.
                    $raw_post[] = $body;
                }
            }
        }

        return [
            'get'    => $get,
            'post'   => $post,
            'rawpost' => $raw_post,
            'cookie' => $cookie,
            'path'   => [ $path ],
            'ua'     => [ $ua ],
            'referer'=> [ $ref ],
            'body'   => [ $body ],
        ];
    }
    // phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput

    /**
     * Every value in a (nested) request array, as a flat list of strings.
     *
     * @param array $arr              $_GET, $_POST, $_COOKIE or decoded JSON.
     * @param bool  $skip_credentials Leave out password fields.
     * @param bool  $with_names       Also return parameter NAMES that contain
     *                                something other than name characters: an
     *                                attack can sit in the name of a field.
     */
    private static function flatten( array $arr, bool $skip_credentials = false, bool $with_names = false, int $depth = 0 ): array {
        $result = [];
        foreach ( $arr as $key => $val ) {
            // The name first, whatever the field holds: a field called
            // "pass <script>" is inspected as a name before its value is
            // left alone as a password.
            if ( $with_names && is_string( $key ) && preg_match( '/[^A-Za-z0-9_.\-]/', $key ) ) {
                $result[] = $key;
            }
            if ( is_array( $val ) ) {
                if ( $depth < self::MAX_DEPTH ) {
                    foreach ( self::flatten( $val, $skip_credentials, $with_names, $depth + 1 ) as $v ) {
                        $result[] = $v;
                    }
                } else {
                    // Deeper than MAX_DEPTH: inspected as one piece of text
                    // rather than not at all.
                    $text = json_encode( $val, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR );
                    if ( is_string( $text ) && '' !== $text ) {
                        $result[] = $text;
                    }
                }
                continue;
            }
            if ( ! is_scalar( $val ) ) {
                continue;
            }
            // Only a plain value under a password name is left out. An array
            // under such a name (password[cmd]=...) is not a password and was
            // followed above.
            if ( $skip_credentials && is_string( $key ) && self::is_credential_key( $key ) ) {
                continue;
            }
            $result[] = (string) $val;
        }
        return $result;
    }

    /**
     * Field names that hold a password in WordPress, WooCommerce and the
     * usual login and registration forms. Compared in lower case with
     * punctuation removed, so password_1, user-pass and newPassword match.
     */
    private const CREDENTIAL_KEYS = [
        'pwd', 'pass', 'pass1', 'pass2', 'passwd', 'password', 'password1', 'password2',
        'passwordcurrent', 'currentpassword', 'newpassword', 'oldpassword', 'confirmpassword',
        'passwordconfirm', 'passwordconfirmation', 'passwordagain', 'repeatpassword', 'passwordrepeat',
        'accountpassword', 'userpass', 'userpassword', 'userpwd', 'loginpassword', 'regpassword',
        'postpassword', 'passphrase',
    ];

    /**
     * A form or JSON field that holds a password.
     *
     * The name has to BE one of the known password field names. (Any name
     * that merely contains "pass" would let an attacker choose which field
     * the firewall does not look at: pass_through_url, passThrough.)
     */
    private static function is_credential_key( string $key ): bool {
        $name = strtolower( (string) preg_replace( '/[^A-Za-z0-9]/', '', $key ) );
        return in_array( $name, self::CREDENTIAL_KEYS, true );
    }

    /** More values than this in one request are inspected in groups, not one by one. */
    private const MAX_VALUES = 2000;

    /** Every value gets at least this many bytes looked at, however full the request is. */
    private const MIN_SLICE = 512;

    /**
     * Decode every value once, and bound the work one request can cause
     * without leaving any value unlooked-at.
     *
     * - The address, the user agent and the referrer are always inspected in
     *   full (the web server already limits their size).
     * - The other values share request_budget() bytes. Short values go first
     *   and take what they need; what is left is divided among the longer
     *   ones, so every value gets a slice. A value that does not fit is
     *   looked at from both ends (three quarters from the start, the rest
     *   from the end), where a padded payload has to sit.
     * - A request with more than MAX_VALUES values has its shortest values
     *   joined, one per line, and inspected together: half a million one-byte
     *   values would otherwise mean half a million runs of every rule.
     *
     * @param array<string,string[]> $targets From build_targets().
     * @return array<string,string[]>
     */
    private static function decode_targets( array $targets ): array {
        $out = [];

        foreach ( [ 'path', 'ua', 'referer' ] as $field ) {
            foreach ( (array) ( $targets[ $field ] ?? [] ) as $value ) {
                if ( is_string( $value ) && '' !== $value ) {
                    $out[ $field ][] = self::multi_decode( substr( $value, 0, 16384 ) );
                }
            }
            unset( $targets[ $field ] );
        }

        // The raw body only feeds the two XML-RPC rules, which look for a
        // fixed method name. It is already capped when read.
        $body = (string) ( $targets['body'][0] ?? '' );
        unset( $targets['body'] );
        if ( '' !== $body ) {
            $out['body'] = [ $body ];
        }

        // Too many values: within each field the shortest are joined, one
        // per line, and inspected together. Done field by field on the plain
        // lists of strings: building a record per value first needed more
        // memory than a small site's limit for half a million values.
        $by_length = static fn( string $x, string $y ): int => strlen( $x ) <=> strlen( $y );
        $fields    = max( 1, count( $targets ) );
        $per_field = max( 1, intdiv( self::MAX_VALUES, $fields ) );
        $items     = [];
        foreach ( $targets as $field => $values ) {
            $values = array_values( array_filter( (array) $values, static fn( $v ): bool => is_string( $v ) && '' !== $v ) );
            if ( count( $values ) > $per_field ) {
                usort( $values, $by_length );
                $cut      = count( $values ) - $per_field + 1;
                $blob     = implode( "\n", array_slice( $values, 0, $cut ) );
                $values   = array_slice( $values, $cut );
                $values[] = $blob;
            }
            foreach ( $values as $value ) {
                $items[] = [ $field, $value ];
            }
            unset( $targets[ $field ], $values );
        }
        usort( $items, static fn( array $x, array $y ): int => strlen( $x[1] ) <=> strlen( $y[1] ) );

        $budget = self::request_budget();
        $left   = count( $items );
        foreach ( $items as [ $field, $value ] ) {
            $share  = max( self::MIN_SLICE, intdiv( max( $budget, 0 ), max( $left, 1 ) ) );
            $length = strlen( $value );
            if ( $length > $share ) {
                $head   = (int) ( $share * 0.75 );
                // One byte less from the end: the line break between the two
                // parts takes its place, so the whole stays within the share.
                $value  = substr( $value, 0, $head ) . "\n" . substr( $value, -( $share - $head - 1 ) );
                $length = $share;
            }
            $budget -= $length;
            $left--;
            $out[ $field ][] = self::multi_decode( $value );
        }
        return $out;
    }

    /**
     * The part of a value that goes into the event log: the text that
     * matched, with a little of what surrounds it. Never the start of the
     * field, which for a form body is whatever the form's first fields hold.
     * For the raw request body, only the matched text itself.
     */
    private static function excerpt( string $value, int $offset, int $length, bool $match_only ): string {
        $context = $match_only ? 0 : 40;
        $start   = max( 0, $offset - $context );
        $text    = substr( $value, $start, min( 180, ( $offset - $start ) + $length + $context ) );
        $more    = $start + strlen( $text ) < strlen( $value );
        $text    = (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text );
        // A cut can land inside a multi-byte character; esc_html() returns
        // nothing at all for text that is not valid UTF-8.
        if ( function_exists( 'mb_scrub' ) ) {
            $text = mb_scrub( $text, 'UTF-8' );
        } elseif ( function_exists( 'wp_check_invalid_utf8' ) ) {
            $text = wp_check_invalid_utf8( $text, true );
        }
        return ( $start > 0 ? '...' : '' ) . $text . ( $more ? '...' : '' );
    }

    /**
     * A rule could not finish on a value (PCRE's backtrack or JIT stack limit).
     * That is not "no match", so it is recorded - at most once an hour, so the
     * record itself cannot be used to fill the events table.
     */
    private static function note_regex_failure( string $rule_id ): void {
        if ( get_transient( 'aswp_waf_regex_failed' ) ) {
            return;
        }
        set_transient( 'aswp_waf_regex_failed', 1, HOUR_IN_SECONDS );
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        $wpdb->insert(
            $wpdb->prefix . 'aswp_events',
            [
                'event_type'  => 'waf_error',
                'severity'    => 'medium',
                'ip'          => \FortressWP\RequestLogger::get_real_ip(),
                'rule_id'     => $rule_id,
                'description' => 'The firewall rule "' . $rule_id . '" could not finish checking one value of a request (the pattern engine gave up), so that value was not checked by this rule. Recorded at most once an hour.',
                'created_at'  => current_time( 'mysql' ),
            ],
            [ '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    /**
     * Tarpit holds a PHP worker for three seconds. At most two requests may
     * be held at once across the site; the caller refuses the rest at once.
     */
    private static function take_tarpit_slot(): bool {
        $now   = time();
        $slots = array_values( array_filter(
            (array) get_transient( 'aswp_tarpit_slots' ),
            static fn( $until ): bool => is_int( $until ) && $until > $now
        ) );
        if ( count( $slots ) >= 2 ) {
            return false;
        }
        $slots[] = $now + 4;
        set_transient( 'aswp_tarpit_slots', $slots, 15 );
        return true;
    }

    private static function multi_decode( string $s ): string {
        // decode_targets() has already limited the input; this is a backstop
        // for any other caller.
        if ( strlen( $s ) > self::MAX_REQUEST_BYTES ) {
            $s = substr( $s, 0, self::MAX_REQUEST_BYTES );
        }
        // URL decode twice (catches double-encoding).
        $decoded = urldecode( urldecode( $s ) );
        // HTML entity decode.
        $decoded = html_entity_decode( $decoded, ENT_QUOTES, 'UTF-8' );
        // JS-style \uXXXX escapes - without this, `<script` sails past
        // every XSS rule because the rule patterns look for literal `<`.
        if ( false !== strpos( $decoded, '\\u' ) ) {
            $decoded = preg_replace_callback(
                '/\\\\u([0-9a-fA-F]{4})/',
                static function ( $m ) {
                    $cp = hexdec( $m[1] );
                    if ( function_exists( 'mb_chr' ) ) {
                        $c = mb_chr( $cp, 'UTF-8' );
                        return false !== $c ? $c : $m[0];
                    }
                    return $m[0];
                },
                $decoded
            ) ?: $decoded;
        }
        // JS-style \xNN hex escapes.
        if ( false !== strpos( $decoded, '\\x' ) ) {
            $decoded = preg_replace_callback(
                '/\\\\x([0-9a-fA-F]{2})/',
                static fn( $m ) => chr( hexdec( $m[1] ) ),
                $decoded
            ) ?: $decoded;
        }
        // Runs of spaces and tabs become one space, and long runs of line
        // breaks two. The rules can then allow "one optional space" between
        // the parts of an attack and still not be stepped over by padding
        // them with twenty.
        if ( false !== strpos( $decoded, '  ' ) || false !== strpos( $decoded, "\t" ) || false !== strpos( $decoded, "\n\n\n" ) ) {
            $decoded = (string) preg_replace( [ '/[ \t\x0B\f]{2,}|\t/', '/(?:\r?\n){3,}/' ], [ ' ', "\n\n" ], $decoded );
        }
        return $decoded;
    }

    private static function sev_label( int $sev ): string {
        if ( $sev >= 9 ) return 'critical';
        if ( $sev >= 7 ) return 'high';
        if ( $sev >= 5 ) return 'medium';
        return 'low';
    }

    /**
     * Check if the current request is from a logged-in administrator.
     *
     * Uses the standard WP user functions first, with a direct auth-cookie
     * fallback for edge cases where the WP user system isn't fully
     * initialized at this early hook (init priority 0).
     */
    private static function is_current_user_admin(): bool {
        if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in()
             && function_exists( 'current_user_can' ) && current_user_can( 'manage_options' ) ) {
            return true;
        }
        if ( defined( 'LOGGED_IN_COOKIE' ) && ! empty( $_COOKIE[ LOGGED_IN_COOKIE ] )
             && function_exists( 'wp_validate_auth_cookie' ) ) {
            $uid = wp_validate_auth_cookie( sanitize_text_field( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ) ), 'logged_in' );
            if ( $uid && function_exists( 'user_can' ) && user_can( $uid, 'manage_options' ) ) {
                return true;
            }
        }
        return false;
    }

    private static function is_rule_enabled( string $rule_id ): bool {
        // Allow disabling individual rules via option. Defensive coercion:
        // the array is filtered to string entries only and intersected with
        // the actual rule-id list - so a poisoned option (e.g. from an
        // unrelated plugin's SQL injection) cannot disable rules whose ids
        // we don't recognise, and cannot trip in_array on non-string values.
        static $valid_ids = null;
        if ( null === $valid_ids ) {
            $valid_ids = array_column( self::get_rules(), 'id' );
        }
        $stored   = (array) get_option( 'aswp_waf_disabled_rules', [] );
        $disabled = array_values( array_filter( $stored, static fn( $v ) => is_string( $v ) && in_array( $v, $valid_ids, true ) ) );
        return ! in_array( $rule_id, $disabled, true );
    }

    // ── Public helpers (used by admin) ─────────────────────────────────────────
    public static function get_rules(): array {
        if ( empty( self::$rules ) ) self::build_rules();
        return self::$rules;
    }

    public static function get_top_triggered_rules( int $limit = 10 ): array {
        global $wpdb;
        $cutoff = wp_date( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- security data must not be served from cache
        // Blocked requests and Log Only matches: "hits" counts both, "blocked"
        // only the ones the firewall actually stopped.
        return $wpdb->get_results( $wpdb->prepare(
            "SELECT rule_id, COUNT(*) AS hits, SUM( event_type = 'waf_block' ) AS blocked, MAX(created_at) AS last_hit
               FROM {$wpdb->prefix}aswp_events
              WHERE event_type IN ( 'waf_block', 'waf_match' )
                AND created_at >= %s
              GROUP BY rule_id
              ORDER BY hits DESC
              LIMIT %d",
            $cutoff,
            $limit
        ) );
    }
}

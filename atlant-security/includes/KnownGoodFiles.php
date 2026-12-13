<?php
namespace FortressWP;

defined( 'ABSPATH' ) || exit;

/**
 * PHP files under uploads that are there on purpose: code-free index.php
 * placeholders, the Twig templates WPML compiles into its cache folder, and
 * folders the site owner lists on the Vulnerability Audit page. The
 * "No PHP Files in Uploads Directory" check does not count them.
 *
 * (Until 1.1.48 this class also served the malware scanner, which was
 * removed in 1.1.49; the option keeps its old name so saved lists stay.)
 */
final class KnownGoodFiles {

    /** Option: one uploads-relative folder or file per line. */
    public const OPT_UPLOADS_PHP_ALLOWED = 'aswp_scan_uploads_php_allowed';

    /** Most entries kept from the folder list. */
    private const MAX_ENTRIES = 50;

    /** Placeholders are a line or a licence header, not kilobytes of comments. */
    private const MAX_PLACEHOLDER_BYTES = 2048;

    /** Largest compiled template examined; real ones are a few kilobytes. */
    private const MAX_TEMPLATE_BYTES = 262144;

    /** Variables a compiled template never reads. */
    private const REQUEST_VARIABLES = [
        '$GLOBALS', '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$_SERVER', '$_ENV', '$_SESSION', '$http_response_header',
    ];

    /** Functions a compiled template never calls (tripwire, see template_body_is_plain()). */
    private const TEMPLATE_DENIED_CALLS = [
        // commands and code
        'system', 'exec', 'shell_exec', 'passthru', 'proc_open', 'popen', 'pcntl_exec', 'assert', 'create_function',
        // anything that calls a function given by name
        'call_user_func', 'call_user_func_array', 'forward_static_call', 'forward_static_call_array',
        'register_shutdown_function', 'register_tick_function', 'set_error_handler', 'set_exception_handler', 'spl_autoload_register',
        'array_map', 'array_filter', 'array_walk', 'array_walk_recursive', 'array_reduce', 'iterator_apply', 'usort', 'uasort', 'uksort',
        'array_udiff', 'array_udiff_assoc', 'array_udiff_uassoc', 'array_uintersect', 'array_uintersect_assoc', 'array_uintersect_uassoc',
        'array_diff_ukey', 'array_diff_uassoc', 'array_intersect_ukey', 'array_intersect_uassoc',
        'preg_replace_callback', 'preg_replace_callback_array', 'mb_ereg_replace_callback', 'header_register_callback',
        'session_set_save_handler', 'stream_filter_register', 'stream_wrapper_register',
        'add_action', 'add_filter', 'twig_template_from_string',
        // decoding
        'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'convert_uudecode', 'hex2bin', 'unserialize',
        // files and network
        'file_put_contents', 'file_get_contents', 'fopen', 'fwrite', 'fputs', 'fgets', 'fread', 'file', 'readfile', 'move_uploaded_file',
        'stream_get_contents', 'highlight_file', 'show_source', 'copy', 'rename', 'unlink', 'mkdir', 'chmod', 'symlink', 'tempnam',
        'curl_init', 'curl_exec', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'socket_create',
        'wp_remote_get', 'wp_remote_post', 'wp_remote_request', 'download_url',
        // request input and environment
        'getallheaders', 'apache_request_headers', 'filter_input', 'filter_input_array', 'parse_str', 'extract', 'getenv', 'putenv', 'ini_set', 'dl',
        // accounts and settings
        'wp_set_auth_cookie', 'wp_set_current_user', 'wp_insert_user', 'wp_create_user', 'wp_update_user', 'wp_set_password',
        'update_option', 'add_option', 'update_user_meta', 'add_user_meta', 'activate_plugin',
    ];

    /** Methods a compiled template never calls: invoking callables, extending Twig at run time. */
    private const TEMPLATE_DENIED_METHODS = [
        'fromcallable', '__invoke', 'invoke', 'invokeargs', 'call', 'bind', 'bindto', 'newinstance', 'newinstanceargs',
        'usort', 'uasort', 'uksort',
        'registerundefinedfiltercallback', 'registerundefinedfunctioncallback', 'registerundefinedtokenparsercallback',
        'createtemplate', 'templatefromstring', 'addfilter', 'addfunction', 'addtest', 'addextension', 'setloader',
        'addpath', 'prependpath', 'setpaths', 'settemplate', 'setcache',
    ];

    /**
     * Names that have no business in a template as a plain string (a callback
     * in waiting). Not "system", "exec" or "assert": a template variable or
     * attribute can carry those names ($context["system"]).
     */
    private const TEMPLATE_DENIED_NAMES = [
        'shell_exec', 'passthru', 'proc_open', 'popen', 'pcntl_exec', 'create_function',
        'call_user_func', 'call_user_func_array', 'base64_decode', 'registerundefinedfiltercallback', 'registerundefinedfunctioncallback',
    ];

    /** Classes a compiled template builds with "new" (Twig 1 to 3, scoped or not). */
    private const TEMPLATE_NEW_ALLOWED = '/^(?:Twig_)?(?:Markup|Source|TemplateWrapper)\z|(?:Error|Exception)\z/i';

    /** The base class of every compiled template, after namespace resolution. */
    private const TEMPLATE_PARENT = '/(?:^|\\\\)Twig(?:\\\\|_)Template\z/i';

    // ── PHP that belongs in uploads ─────────────────────────────────────────

    /**
     * True when a PHP file under uploads is there on purpose, so the "No PHP
     * Files in Uploads Directory" check should not count it.
     *
     * @param string $rel     Path relative to the uploads folder ("cache/wpml/twig/a/b.php").
     * @param string $content The file's contents.
     */
    public static function php_expected_in_uploads( string $rel, string $content ): bool {
        if ( 1 !== preg_match( '/\.php\z/i', $rel ) ) {
            return false; // PHP inside an image or other file is never expected
        }
        return self::is_code_free_php( $content )
            || self::is_wpml_twig_cache( $rel, $content )
            || self::in_listed_folder( $rel );
    }

    /**
     * True for a PHP file that runs nothing: only opening and closing tags,
     * comments and whitespace. Plugins drop these ("<?php // Silence is
     * golden") into their upload folders to stop directory listing.
     */
    public static function is_code_free_php( string $content ): bool {
        if ( str_starts_with( $content, "\xEF\xBB\xBF" ) ) {
            $content = substr( $content, 3 );
        }
        if ( strlen( $content ) > self::MAX_PLACEHOLDER_BYTES || ! function_exists( 'token_get_all' ) ) {
            return false;
        }
        // An encoded blob inside a comment is a payload stored for a loader
        // somewhere else, not a placeholder. (A regex error counts as a blob.)
        if ( 0 !== preg_match( '/[A-Za-z0-9+\/=]{120,}/', $content ) ) {
            return false;
        }

        $saw_open_tag = false;
        foreach ( @token_get_all( $content ) as $token ) {
            if ( ! is_array( $token ) ) {
                return false; // ; ( { = and every other bare character are code
            }
            switch ( $token[0] ) {
                case T_OPEN_TAG:
                    $saw_open_tag = true;
                    break;
                case T_CLOSE_TAG:
                case T_COMMENT:
                case T_DOC_COMMENT:
                case T_WHITESPACE:
                    break;
                case T_INLINE_HTML:
                    if ( '' !== trim( $token[1] ) ) {
                        return false; // printed output (HTML, script) is not a placeholder
                    }
                    break;
                default:
                    return false; // T_OPEN_TAG_WITH_ECHO, attributes, statements...
            }
        }
        return $saw_open_tag;
    }

    /**
     * True for a template WPML compiled with Twig into its cache folder
     * (uploads/cache/wpml/twig/, per site on multisite), which WPML 4.x
     * writes and includes by design.
     *
     * Three checks, all on the token stream rather than the text, so comments
     * and spacing cannot hide anything:
     * 1. The name is Twig's: a hash, under WPML's twig cache folder.
     * 2. The file holds nothing but namespace and use lines and the classes
     *    Twig compiles ("class __TwigTemplate_<hash> extends Twig's Template",
     *    plus "___<n>" classes for {% embed %}). Requesting or including it
     *    runs nothing, and the only class it can make PHP load is Twig's
     *    Template; its methods only run when WPML renders that template. A
     *    file dropped in under a new name is inert.
     * 3. A tripwire over the methods for anything Twig never generates
     *    (template_body_is_plain()).
     *
     * What this cannot catch: someone who overwrites one of WPML's real
     * templates with carefully written code. Twig's own helpers call methods
     * by name, so no token check can prove a template harmless; that file
     * then has the same standing as WPML's plugin files.
     */
    public static function is_wpml_twig_cache( string $rel, string $content ): bool {
        if ( 1 !== preg_match( '#^(?:sites/\d+/)?cache/wpml/twig/(?:[^/]+/)*[0-9a-f]{28,64}\.php\z#', $rel ) ) {
            return false;
        }
        if ( strlen( $content ) > self::MAX_TEMPLATE_BYTES || ! function_exists( 'token_get_all' ) ) {
            return false;
        }

        $tokens = [];
        foreach ( @token_get_all( $content ) as $t ) {
            if ( is_array( $t ) && in_array( $t[0], [ T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ], true ) ) {
                continue;
            }
            $tokens[] = is_array( $t ) ? [ $t[0], $t[1] ] : [ $t, $t ];
        }

        $bodies = self::twig_class_bodies( $tokens );
        if ( null === $bodies ) {
            return false;
        }
        foreach ( $bodies as [ $from, $to ] ) {
            if ( ! self::template_body_is_plain( $tokens, $from, $to ) ) {
                return false;
            }
        }
        return true;
    }

    /**
     * The class bodies, when the file is nothing but namespace and use lines
     * followed by compiled Twig template classes, the last one closing on the
     * file's last token.
     *
     * @param array<int, array{0: int|string, 1: string}> $t Significant tokens.
     * @return array<int, array{0: int, 1: int}>|null First and last token inside each class's braces.
     */
    private static function twig_class_bodies( array $t ): ?array {
        $n = count( $t );
        if ( $n < 6 || T_OPEN_TAG !== $t[0][0] ) {
            return null; // anything before "<?php" is printed output
        }

        $names     = [ T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE ];
        $namespace = '';
        $imports   = []; // lowercase alias => fully qualified class
        $i         = 1;
        while ( $i < $n && ( T_NAMESPACE === $t[ $i ][0] || T_USE === $t[ $i ][0] ) ) {
            $is_namespace = T_NAMESPACE === $t[ $i ][0];
            $kind_import  = ! $is_namespace && ! in_array( $t[ $i + 1 ][0] ?? null, [ T_FUNCTION, T_CONST ], true );
            $pending      = ''; // a class import waiting for "as", "," or ";"
            for ( $i++; $i < $n && ';' !== $t[ $i ][0]; $i++ ) {
                $id = $t[ $i ][0];
                if ( in_array( $id, $names, true ) ) {
                    $pending = ltrim( $t[ $i ][1], '\\' );
                    if ( $is_namespace ) {
                        $namespace = $pending;
                    }
                } elseif ( T_AS === $id ) {
                    if ( ! $kind_import || '' === $pending || T_STRING !== ( $t[ $i + 1 ][0] ?? null ) ) {
                        return null;
                    }
                    $imports[ strtolower( $t[ $i + 1 ][1] ) ] = $pending; // "as" replaces the default alias
                    $pending = '';
                    $i++;
                } elseif ( ',' === $id ) {
                    if ( $kind_import && '' !== $pending ) {
                        $imports[ strtolower( substr( (string) strrchr( '\\' . $pending, '\\' ), 1 ) ) ] = $pending;
                    }
                    $pending = '';
                } elseif ( ! in_array( $id, [ T_NS_SEPARATOR, T_FUNCTION, T_CONST ], true ) ) {
                    return null; // braced namespaces, group use and anything else
                }
            }
            if ( $kind_import && '' !== $pending ) {
                $imports[ strtolower( substr( (string) strrchr( '\\' . $pending, '\\' ), 1 ) ) ] = $pending;
            }
            $i++;
        }

        $bodies = [];
        while ( $i < $n ) {
            if ( ! isset( $t[ $i + 4 ] )
                || T_CLASS !== $t[ $i ][0]
                || T_STRING !== $t[ $i + 1 ][0] || 1 !== preg_match( '/^__TwigTemplate_[0-9a-f]{16,}(?:___\d+)?\z/', $t[ $i + 1 ][1] )
                || T_EXTENDS !== $t[ $i + 2 ][0]
                || ! in_array( $t[ $i + 3 ][0], $names, true )
                || 1 !== preg_match( self::TEMPLATE_PARENT, self::resolve_class( $t[ $i + 3 ][1], $namespace, $imports ) )
                || '{' !== $t[ $i + 4 ][0] ) {
                return null;
            }

            $depth = 0;
            $close = null;
            for ( $j = $i + 4; $j < $n; $j++ ) {
                $id = $t[ $j ][0];
                if ( '{' === $id || T_CURLY_OPEN === $id || T_DOLLAR_OPEN_CURLY_BRACES === $id ) {
                    $depth++;
                } elseif ( '}' === $id && 0 === --$depth ) {
                    $close = $j;
                    break;
                }
            }
            if ( null === $close ) {
                return null;
            }
            $bodies[] = [ $i + 5, $close - 1 ];
            $i        = $close + 1; // only another template class may follow
        }
        return $bodies ?: null;
    }

    /** A class name as PHP resolves it in that file (namespace and use lines applied). */
    private static function resolve_class( string $name, string $namespace, array $imports ): string {
        if ( str_starts_with( $name, '\\' ) ) {
            return ltrim( $name, '\\' );
        }
        if ( str_starts_with( strtolower( $name ), 'namespace\\' ) ) {
            $name = substr( $name, 10 );
            return '' === $namespace ? $name : $namespace . '\\' . $name;
        }
        $first = strstr( $name, '\\', true );
        $first = false === $first ? $name : $first;
        if ( isset( $imports[ strtolower( $first ) ] ) ) {
            return $imports[ strtolower( $first ) ] . substr( $name, strlen( $first ) );
        }
        return '' === $namespace ? $name : $namespace . '\\' . $name;
    }

    /**
     * Tripwire over a compiled template's methods: none of the constructs
     * Twig never generates. eval, include and require, backticks, global,
     * request variables, variable variables, functions or members picked at
     * run time, and a list of command, callback, decoding, file, network and
     * account calls. Catches a pasted-in payload; it is not a proof of safety
     * (see is_wpml_twig_cache()).
     *
     * @param array<int, array{0: int|string, 1: string}> $t Significant tokens.
     */
    private static function template_body_is_plain( array $t, int $from, int $to ): bool {
        // Matching brackets, to tell a closure called in place, "(function
        // () { ... })()", which Twig 3 generates, from "(expression)()".
        $open_of = [];
        $stack   = [];
        for ( $i = $from; $i <= $to; $i++ ) {
            $id = $t[ $i ][0];
            if ( '(' === $id || '[' === $id || '{' === $id || T_CURLY_OPEN === $id ) {
                $stack[] = $i;
            } elseif ( ')' === $id || ']' === $id || '}' === $id ) {
                if ( empty( $stack ) ) {
                    return false;
                }
                $open_of[ $i ] = array_pop( $stack );
            }
        }
        if ( ! empty( $stack ) ) {
            return false;
        }

        $names = [ T_STRING, T_NAME_QUALIFIED, T_NAME_FULLY_QUALIFIED, T_NAME_RELATIVE ];
        for ( $i = $from; $i <= $to; $i++ ) {
            [ $id, $text ] = $t[ $i ];
            $prev = $i > $from ? $t[ $i - 1 ][0] : null;
            $next = $i < $to ? $t[ $i + 1 ][0] : null;

            if ( in_array( $id, [ T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, T_HALT_COMPILER, T_GLOBAL,
                    T_OPEN_TAG, T_OPEN_TAG_WITH_ECHO, T_CLOSE_TAG, T_INLINE_HTML, T_DOLLAR_OPEN_CURLY_BRACES, '`', '$' ], true ) ) {
                return false;
            }
            if ( T_VARIABLE === $id && in_array( $text, self::REQUEST_VARIABLES, true ) ) {
                return false;
            }
            // A dangerous name written out as a string, for a callback.
            if ( T_CONSTANT_ENCAPSED_STRING === $id && in_array( strtolower( substr( $text, 1, -1 ) ), self::TEMPLATE_DENIED_NAMES, true ) ) {
                return false;
            }
            // Members and classes picked at run time: $o->$m, $o->{'m'}, X::$m, $class::m().
            if ( in_array( $id, [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ], true )
                && in_array( $next, [ T_VARIABLE, '{', '$' ], true ) ) {
                return false;
            }
            if ( T_DOUBLE_COLON === $id && T_VARIABLE === $prev ) {
                return false;
            }
            // "new" only for the classes Twig itself builds; never a class held in a variable.
            if ( T_NEW === $id
                && ( ! in_array( $next, $names, true )
                    || 1 !== preg_match( self::TEMPLATE_NEW_ALLOWED, substr( (string) strrchr( '\\' . $t[ $i + 1 ][1], '\\' ), 1 ) ) ) ) {
                return false;
            }
            // Inside a class, "use" either imports a trait (loading any class
            // it names) or lists a closure's variables, which Twig 3 does.
            if ( T_USE === $id && '(' !== $next ) {
                return false;
            }
            // Functions picked at run time: $f(), $a['f'](), 'name'(), (expression)().
            if ( '(' === $id ) {
                if ( in_array( $prev, [ T_VARIABLE, ']', '}', T_CONSTANT_ENCAPSED_STRING, '"' ], true ) ) {
                    return false;
                }
                if ( ')' === $prev && ! self::wraps_closure_literal( $t, $open_of, $open_of[ $i - 1 ], $i - 1 ) ) {
                    return false;
                }
            }
            if ( in_array( $id, $names, true ) && '(' === $next && T_FUNCTION !== $prev && T_NEW !== $prev ) {
                $call = strtolower( ltrim( (string) strrchr( '\\' . $text, '\\' ), '\\' ) );
                $is_member = in_array( $prev, [ T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON ], true );
                if ( in_array( $call, $is_member ? self::TEMPLATE_DENIED_METHODS : self::TEMPLATE_DENIED_CALLS, true ) ) {
                    return false;
                }
                // ob_start() buffers a {% set %} block; ob_start('name') runs a callback.
                if ( ! $is_member && 'ob_start' === $call && ')' !== ( $t[ $i + 2 ][0] ?? null ) ) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * True when the parentheses at $open..$close hold exactly one closure
     * literal: "function (...) use (...) { ... }" (optionally static) or an
     * arrow function, whose body the tripwire checks like any other code.
     *
     * @param array<int, array{0: int|string, 1: string}> $t
     * @param array<int, int>                             $open_of Closing bracket index => opening index.
     */
    private static function wraps_closure_literal( array $t, array $open_of, int $open, int $close ): bool {
        $k = $open + 1;
        if ( T_STATIC === ( $t[ $k ][0] ?? null ) ) {
            $k++;
        }
        $first = $t[ $k ][0] ?? null;
        if ( T_FN === $first ) {
            return true; // an arrow function's body runs to the closing parenthesis
        }
        if ( T_FUNCTION !== $first || '}' !== $t[ $close - 1 ][0] ) {
            return false;
        }
        // The last "}" must close the closure's own body, the first "{" after "function".
        for ( $j = $k + 1; $j < $close; $j++ ) {
            if ( '{' === $t[ $j ][0] ) {
                return ( $open_of[ $close - 1 ] ?? -1 ) === $j;
            }
        }
        return false;
    }

    /**
     * The listed-folder part of php_expected_in_uploads() alone, for callers
     * that cannot read the whole file (the Vulnerability Audit, for a large
     * one). It needs no content, so it must not be combined with an empty
     * string passed to php_expected_in_uploads(): that would pass as "no code".
     */
    public static function in_listed_uploads_folder( string $rel ): bool {
        return 1 === preg_match( '/\.php\z/i', $rel ) && self::in_listed_folder( $rel );
    }

    /** True when the file is inside a folder (or is a file) the site owner listed. */
    private static function in_listed_folder( string $rel ): bool {
        static $parsed = [ 'raw' => null, 'entries' => [] ];
        $raw = (string) get_option( self::OPT_UPLOADS_PHP_ALLOWED, '' );
        if ( $raw !== $parsed['raw'] ) {
            $parsed = [ 'raw' => $raw, 'entries' => self::parse_uploads_php_allowed( $raw ) ];
        }
        $entries = $parsed['entries'];
        if ( empty( $entries ) ) {
            return false;
        }

        $candidates = [ $rel ];
        if ( 1 === preg_match( '#^sites/\d+/(.+)\z#', $rel, $m ) ) {
            $candidates[] = $m[1]; // on multisite, each site's own uploads folder too
        }
        foreach ( $entries as $entry ) {
            foreach ( $candidates as $path ) {
                if ( $path === $entry || str_starts_with( $path, $entry . '/' ) ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Turn the folder list into clean uploads-relative entries such as
     * "cache/my-plugin". A path pasted with the uploads folder in front
     * ("wp-content/uploads/cache/my-plugin/") is shortened. Anything that is
     * not a plain relative path is dropped: "..", wildcards, and the uploads
     * folder itself (that would switch the check off everywhere).
     *
     * @return string[]
     */
    public static function parse_uploads_php_allowed( string $raw ): array {
        $prefixes = self::uploads_prefixes();
        $out      = [];

        foreach ( preg_split( '/\r\n|\r|\n/', $raw ) ?: [] as $line ) {
            $path  = (string) preg_replace( '#/+#', '/', trim( str_replace( '\\', '/', $line ) ) );
            $probe = ltrim( $path, '/' ) . '/';
            foreach ( $prefixes as $prefix ) {
                if ( str_starts_with( $probe, $prefix ) ) {
                    $path = substr( $probe, strlen( $prefix ) );
                    break;
                }
            }

            $path = trim( $path, "/ \t" );
            if ( '' === $path || strlen( $path ) > 200
                || 1 !== preg_match( '#^[\p{L}\p{N}._@+~ -]+(?:/[\p{L}\p{N}._@+~ -]+)*\z#u', $path ) ) {
                continue;
            }
            $segments = array_map( 'trim', explode( '/', $path ) );
            if ( in_array( '.', $segments, true ) || in_array( '..', $segments, true ) || in_array( '', $segments, true ) ) {
                continue;
            }

            $out[ implode( '/', $segments ) ] = true;
            if ( count( $out ) >= self::MAX_ENTRIES ) {
                break;
            }
        }
        return array_keys( $out );
    }

    /** The folder list as it is stored: one clean entry per line. */
    public static function normalize_uploads_php_allowed( string $raw ): string {
        return implode( "\n", self::parse_uploads_php_allowed( $raw ) );
    }

    /**
     * Forms of the uploads folder a pasted path may start with, without a
     * leading slash and with a trailing one: the absolute path and the path
     * relative to the WordPress folder ("wp-content/uploads/").
     *
     * @return string[]
     */
    private static function uploads_prefixes(): array {
        $u    = wp_upload_dir( null, false );
        $base = isset( $u['basedir'] ) ? untrailingslashit( wp_normalize_path( (string) $u['basedir'] ) ) : '';
        if ( '' === $base ) {
            return [];
        }

        $prefixes = [ ltrim( $base, '/' ) . '/' ];
        $abs      = untrailingslashit( wp_normalize_path( ABSPATH ) );
        if ( '' !== $abs && str_starts_with( $base . '/', $abs . '/' ) ) {
            $prefixes[] = substr( $base, strlen( $abs ) + 1 ) . '/';
        }
        return $prefixes;
    }
}

<?php defined( 'ABSPATH' ) || exit;
/**
 * "If you get locked out" - the one box every page that can lock an
 * administrator out includes. The steps are in the order they should be
 * tried; until 1.1.36 the Login Security page told people to rename a
 * plugin folder that does not exist (aswp-security) and never mentioned
 * Safe Mode at all.
 */
$aswp_lockout_plugin_dir = basename( dirname( ASWP_FILE ) );
?>
<details class="aswp-lockout-help">
    <summary><strong>&#128275; If you get locked out of wp-admin</strong></summary>
    <ol class="aswp-safety-list">
        <li>
            <strong>Safe Mode.</strong> Open <code>wp-config.php</code> over FTP, SFTP or your host's file manager and add this line above <code>/* That's all, stop editing! */</code>:
            <pre class="aswp-code-block" style="margin:6px 0">define( 'ASWP_SAFE_MODE', true );</pre>
            Every blocking feature pauses at once (firewall, login lockouts, IP blocks, the custom login URL, CAPTCHA) while your settings stay intact. Log in, fix what locked you out, then remove the line.
        </li>
        <li>
            <strong>Recovery link.</strong> If you saved the one-time recovery URL shown when the custom login URL was enabled, open it: it takes you to the real login form from any IP.
        </li>
        <li>
            <strong>Last resort.</strong> Rename the folder <code>wp-content/plugins/<?php echo esc_html( $aswp_lockout_plugin_dir ); ?></code> (for example to <code><?php echo esc_html( $aswp_lockout_plugin_dir ); ?>-off</code>). WordPress deactivates the plugin; rename it back after you have logged in and re-activate it. Settings are kept.
        </li>
    </ol>
</details>

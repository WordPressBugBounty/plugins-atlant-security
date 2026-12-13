<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

use FortressWP\modules\AICrawlers;

$block_all   = (bool) get_option( 'aswp_block_ai_crawlers', false );
$crawlers    = AICrawlers::get_crawler_definitions();
$rules       = AICrawlers::get_crawler_rules();
$stats       = AICrawlers::get_crawler_stats();
$robots_text = AICrawlers::get_robots_rules();
?>

    <div class="aswp-page-header">
        <div class="aswp-page-header__left">
            <span class="aswp-shield-icon">🤖</span>
            <div>
                <h1 class="aswp-page-title">AI Crawler Management</h1>
                <p class="aswp-page-sub">Control how AI training bots interact with your content</p>
            </div>
        </div>
    </div>

    <div class="aswp-page-content">
    <div class="aswp-main-grid aswp-main-grid--70-30">

        <!-- MAIN COLUMN -->
        <div class="aswp-col-main">

        <?php if ( file_exists( ABSPATH . 'robots.txt' ) ) : ?>
        <div class="aswp-notice aswp-notice--warn" style="margin-bottom:16px">
            <strong>A physical <code>robots.txt</code> file exists in your site root.</strong> WordPress only generates its virtual robots.txt (where Atlant adds the crawler rules below) when no physical file is present - so the robots.txt rules shown on this page are <em>not</em> being served. Either delete the physical file (WordPress and your SEO plugin will take over), or copy the rules from the "robots.txt Preview" panel into it by hand. The 403 blocking of crawlers by User-Agent works regardless.
        </div>
        <?php endif; ?>

        <!-- ══ GLOBAL SETTINGS ═════════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Global Settings</h2>
            </div>
            <div class="aswp-form-body">
                <div class="aswp-form-row aswp-form-row--toggle">
                    <div>
                        <strong>Block All AI Crawlers</strong>
                        <p class="aswp-desc">When enabled, all known AI training crawlers are blocked with a 403 response</p>
                    </div>
                    <label class="aswp-toggle">
                        <input type="checkbox"
                               id="aswp-block-all-ai"
                               name="aswp_block_ai_crawlers"
                               class="aswp-setting-input"
                               value="1"
                               <?php checked( $block_all ); ?> />
                        <span class="aswp-toggle__slider"></span>
                    </label>
                </div>
            </div>
        </div>

        <!-- ══ PER-CRAWLER CONTROLS ════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">Per-Crawler Controls</h2>
                <span class="aswp-badge aswp-badge--gray"><?php echo count( $crawlers ); ?> crawlers</span>
            </div>
            <div class="aswp-table-wrapper">
                <table class="aswp-table" id="ai-crawlers-table">
                    <thead>
                        <tr>
                            <th>Crawler</th>
                            <th>Company</th>
                            <th>Purpose</th>
                            <th>Status</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if ( empty( $crawlers ) ) : ?>
                            <tr><td colspan="5" class="aswp-empty-cell">No AI crawlers defined.</td></tr>
                        <?php else : ?>
                            <?php foreach ( $crawlers as $crawler ) :
                                $id          = $crawler['id'];
                                // What the module does with this crawler (one decision
                                // function for requests, robots.txt and this table).
                                $is_blocked  = 'block' === \FortressWP\modules\AICrawlers::crawler_action( $crawler, is_array( $rules ) ? $rules : [], $block_all );
                                $is_preview  = ! empty( $crawler['link_preview'] );
                            ?>
                                <tr id="crawler-row-<?php echo esc_attr( $id ); ?>">
                                    <td>
                                        <strong><?php echo esc_html( $crawler['name'] ); ?></strong><br>
                                        <code style="font-size:.75rem;color:#718096"><?php echo esc_html( $crawler['ua_pattern'] ); ?></code>
                                    </td>
                                    <td><?php echo esc_html( $crawler['company'] ); ?></td>
                                    <td><small><?php echo esc_html( $crawler['purpose'] ); ?><?php echo $is_preview ? ' Never blocked while "Block all" is on, whatever this row says: it builds the title and image shown when a link to your site is shared. To block it, switch "Block all" off and block this row.' : ''; ?></small></td>
                                    <td>
                                        <?php if ( $is_blocked ) : ?>
                                            <span class="aswp-badge aswp-badge--red">Blocked</span>
                                        <?php else : ?>
                                            <span class="aswp-badge aswp-badge--green">Allowed</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <label class="aswp-toggle">
                                            <input type="checkbox"
                                                   class="aswp-crawler-toggle"
                                                   data-crawler-id="<?php echo esc_attr( $id ); ?>"
                                                   <?php echo $is_preview ? 'data-link-preview="1"' : ''; ?>
                                                   <?php checked( ! $is_blocked ); ?> />
                                            <span class="aswp-toggle__slider"></span>
                                        </label>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
            <div class="aswp-form-body" style="border-top:1px solid #e2e8f0">
                <button class="aswp-btn aswp-btn--primary" id="btn-save-crawler-rules">💾 Save Rules</button>
                <div id="crawler-rules-result" class="aswp-form-result" style="display:none;"></div>
            </div>
        </div>

        <!-- ══ ROBOTS.TXT PREVIEW ══════════════════════════════════════════ -->
        <div class="aswp-panel">
            <div class="aswp-panel__header">
                <h2 class="aswp-panel__title">robots.txt Preview</h2>
            </div>
            <div class="aswp-form-body">
                <p class="aswp-desc">These rules are automatically injected into your WordPress robots.txt output based on the crawler settings above.</p>
                <?php if ( ! empty( $robots_text ) ) : ?>
                    <textarea class="aswp-input" readonly rows="10" style="font-family:monospace;font-size:.8rem;white-space:pre;resize:vertical"><?php echo esc_textarea( $robots_text ); ?></textarea>
                <?php else : ?>
                    <div class="aswp-notice aswp-notice--info">No robots.txt rules are currently being injected. Adjust the per-crawler settings above to generate rules.</div>
                <?php endif; ?>
            </div>
        </div>

        </div><!-- /col-main -->

        <!-- SIDEBAR -->
        <div class="aswp-col-side">

            <!-- ══ CRAWLER STATS ═══════════════════════════════════════════ -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">AI Crawler Stats (30 Days)</h2>
                </div>
                <?php if ( empty( $stats ) ) : ?>
                    <p class="aswp-empty-panel">No AI crawler visits recorded.</p>
                <?php else : ?>
                    <ul class="aswp-whitelist-list">
                        <?php foreach ( $stats as $stat ) : ?>
                            <li class="aswp-whitelist-item" style="justify-content:space-between">
                                <span><?php echo esc_html( $stat->crawler_name ); ?></span>
                                <span class="aswp-badge aswp-badge--blue"><?php echo esc_html( number_format( (int) $stat->total_visits ) ); ?> visits</span>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>

            <!-- ══ ABOUT AI CRAWLERS ═══════════════════════════════════════ -->
            <div class="aswp-panel">
                <div class="aswp-panel__header">
                    <h2 class="aswp-panel__title">About AI Crawlers</h2>
                </div>
                <div class="aswp-form-body">
                    <p class="aswp-desc">AI crawlers are automated bots operated by AI companies that scan and collect web content. They are used to:</p>
                    <ul class="aswp-desc" style="padding-left:18px;margin-top:8px;list-style:disc">
                        <li>Train large language models (LLMs)</li>
                        <li>Index content for AI search engines</li>
                        <li>Scrape data for AI-powered products</li>
                    </ul>
                    <div class="aswp-notice aswp-notice--warn" style="margin-top:12px">
                        Blocking via robots.txt is a polite request that compliant bots will respect. The WAF enforces blocking at the request level by returning a 403 to known AI user agents.
                    </div>
                </div>
            </div>

        </div><!-- /col-side -->

    </div><!-- /main-grid -->
    </div><!-- /.aswp-page-content -->

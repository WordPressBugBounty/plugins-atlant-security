<?php
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- template variables set by calling function
defined( 'ABSPATH' ) || exit;

$results  = get_option( 'aswp_vulnaudit_results', [] );
$summary  = get_option( 'aswp_vulnaudit_summary', [] );
$last_run = get_option( 'aswp_vulnaudit_last_run', '' );

$score = $summary['score'] ?? 0;
$grade = $summary['grade'] ?? '-';
$total = $summary['total'] ?? 0;
$pass  = $summary['pass']  ?? 0;
$crit  = $summary['critical'] ?? 0;
$high  = $summary['high']     ?? 0;
$med   = $summary['medium']   ?? 0;
$low   = $summary['low']      ?? 0;

// Group results by category.
$grouped = [];
foreach ( $results as $r ) {
	$cat = $r['category'] ?? 'Other';
	$grouped[ $cat ][] = $r;
}

// Grade colour.
$grade_color = '#c0392b';
if ( $score >= 90 ) $grade_color = '#1e8449';
elseif ( $score >= 75 ) $grade_color = '#27ae60';
elseif ( $score >= 60 ) $grade_color = '#e67e22';
elseif ( $score >= 40 ) $grade_color = '#d35400';
?>
<div class="aswp-page-header">
	<div class="aswp-page-header__left">
		<span class="aswp-shield-icon">🛡️</span>
		<div><h1 class="aswp-page-title">Vulnerability Audit</h1><p class="aswp-page-sub">Configuration, exposure &amp; integrity checks</p></div>
	</div>
	<div class="aswp-page-header__right">
		<button id="aswp-run-vuln-audit" class="aswp-btn aswp-btn--primary">
			<span class="aswp-btn__label">Run Full Audit</span>
			<span class="aswp-btn__spinner" style="display:none;">⟳ Running…</span>
		</button>
	</div>
</div>

<div class="aswp-page-content">

<!-- ── Score + stat cards ───────────────────────────────────────────── -->
<?php if ( $total > 0 ) : ?>
<div class="aswp-stat-cards" style="margin-bottom:20px;">
	<div class="aswp-stat-card" style="border-left:4px solid <?php echo esc_attr( $grade_color ); ?>;">
		<div class="aswp-stat-card__value" style="font-size:32px;color:<?php echo esc_attr( $grade_color ); ?>;"><?php echo esc_html( $grade ); ?></div>
		<div class="aswp-stat-card__label">Security Grade</div>
		<div class="aswp-stat-card__sub"><?php echo esc_html( $score ); ?>% - <?php echo esc_html( $pass ); ?>/<?php echo esc_html( $total ); ?> passed</div>
	</div>
	<div class="aswp-stat-card aswp-stat-card--red">
		<div class="aswp-stat-card__value"><?php echo esc_html( $crit ); ?></div>
		<div class="aswp-stat-card__label">Critical</div>
	</div>
	<div class="aswp-stat-card aswp-stat-card--orange">
		<div class="aswp-stat-card__value"><?php echo esc_html( $high ); ?></div>
		<div class="aswp-stat-card__label">High</div>
	</div>
	<div class="aswp-stat-card">
		<div class="aswp-stat-card__value"><?php echo esc_html( $med + $low ); ?></div>
		<div class="aswp-stat-card__label">Medium / Low</div>
	</div>
</div>

<div class="aswp-score-bar-wrap" style="margin-bottom:24px;">
	<div class="aswp-score-bar">
		<div class="aswp-score-bar__fill" style="width:<?php echo esc_attr( $score ); ?>%; background:<?php echo esc_attr( $grade_color ); ?>;"></div>
	</div>
	<span class="aswp-score-label"><?php echo esc_html( $pass ); ?>/<?php echo esc_html( $total ); ?> checks passed (<?php echo esc_html( $score ); ?>%)</span>
</div>
<?php else : ?>
<div class="aswp-panel" style="text-align:center;padding:48px 24px;">
	<p style="font-size:15px;color:var(--c-text-3);margin:0 0 16px;">No audit results yet. Click <strong>Run Full Audit</strong> to scan your site.</p>
</div>
<?php endif; ?>

<!-- ── Results grouped by category ──────────────────────────────────── -->
<?php if ( ! empty( $grouped ) ) : ?>
<?php foreach ( $grouped as $cat => $items ) :
	$cat_pass  = count( array_filter( $items, fn( $i ) => $i['pass'] ) );
	$cat_total = count( $items );
?>
<div class="aswp-panel" style="margin-bottom:16px;">
	<div class="aswp-panel__header">
		<h3 class="aswp-panel__title"><?php echo esc_html( $cat ); ?></h3>
		<span class="aswp-badge <?php echo ( $cat_pass === $cat_total ) ? 'aswp-badge--green' : 'aswp-badge--orange'; ?>">
			<?php echo esc_html( $cat_pass ); ?>/<?php echo esc_html( $cat_total ); ?>
		</span>
	</div>
	<div class="aswp-table-wrapper">
		<table class="aswp-table">
			<thead><tr><th style="width:32px;"></th><th>Check</th><th style="width:80px;">Severity</th><th>Details</th><th style="width:100px;">Action</th></tr></thead>
			<tbody>
			<?php foreach ( $items as $item ) :
				$sev_class = match ( $item['severity'] ) {
					'critical' => 'aswp-badge--red',
					'high'     => 'aswp-badge--orange',
					'medium'   => 'aswp-badge--orange',
					'low'      => 'aswp-badge--blue',
					default    => '',
				};
			?>
				<tr class="<?php echo $item['pass'] ? '' : 'aswp-row--warning'; ?>">
					<td style="text-align:center;font-size:15px;">
						<?php echo $item['pass'] ? '<span style="color:#1e8449;">✓</span>' : '<span style="color:#c0392b;">✗</span>'; ?>
					</td>
					<td class="aswp-td-wrap">
						<strong><?php echo esc_html( $item['label'] ); ?></strong>
					</td>
					<td class="aswp-td-badge">
						<?php if ( ! $item['pass'] ) : ?>
							<span class="aswp-badge <?php echo esc_attr( $sev_class ); ?>"><?php echo esc_html( ucfirst( $item['severity'] ) ); ?></span>
						<?php else : ?>
							<span class="aswp-badge aswp-badge--green">Pass</span>
						<?php endif; ?>
					</td>
					<td>
						<small><?php echo esc_html( $item['detail'] ); ?></small>
						<?php if ( ! $item['pass'] && empty( $item['option'] ) && ! empty( $item['fix'] ) ) : ?>
							<?php // In the wide Details column: in the 100px Action column the text was cut off (until 1.1.46). ?>
							<details class="aswp-howto">
								<summary>How to fix</summary>
								<pre><?php echo esc_html( $item['fix'] ); ?></pre>
							</details>
						<?php endif; ?>
					</td>
					<td>
						<?php if ( ! $item['pass'] && ! empty( $item['option'] ) ) : ?>
							<?php $aswp_warn = class_exists( '\FortressWP\HardeningCatalog' ) ? \FortressWP\HardeningCatalog::warning( $item['option'] ) : ''; ?>
							<button class="aswp-btn aswp-btn--sm aswp-btn--primary aswp-toggle-setting"
							        data-option="<?php echo esc_attr( $item['option'] ); ?>"
							        <?php if ( '' !== $aswp_warn ) : ?>data-confirm="<?php echo esc_attr( $aswp_warn ); ?>"<?php endif; ?>
							        data-rerun-audit="1"
							        data-value="1">Enable</button>
						<?php elseif ( ! $item['pass'] ) : ?>
							<span class="aswp-text-muted">Manual</span>
						<?php else : ?>
							<span class="aswp-text-muted">-</span>
						<?php endif; ?>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
	</div>
</div>
<?php endforeach; ?>
<?php endif; ?>

<!-- ── Settings for the checks ────────────────────────────────────────── -->
<div class="aswp-panel" style="margin-bottom:16px;">
	<div class="aswp-panel__header">
		<h2 class="aswp-panel__title">Audit Settings</h2>
	</div>
	<div class="aswp-form-body">
		<div class="aswp-form-row">
			<label class="aswp-label" for="aswp_scan_uploads_php_allowed">Folders in uploads that hold PHP on purpose</label>
			<textarea id="aswp_scan_uploads_php_allowed"
			          name="aswp_scan_uploads_php_allowed"
			          class="aswp-input aswp-setting-input"
			          rows="3"
			          spellcheck="false"
			          placeholder="cache/my-plugin&#10;my-plugin/templates"
			          style="width:100%;font-family:monospace;font-size:.85rem"><?php echo esc_textarea( (string) get_option( 'aswp_scan_uploads_php_allowed', '' ) ); ?></textarea>
			<p class="aswp-desc">One folder or file per line, relative to the uploads folder. PHP files there are not counted by "No PHP Files in Uploads Directory". Empty index.php placeholders and WPML's template cache are recognized without being listed. PHP uploaded through the media library is always removed.</p>
		</div>
		<div style="padding-top:4px">
			<button class="aswp-btn aswp-btn--primary aswp-save-settings-btn">💾 Save Audit Settings</button>
			<div class="aswp-form-result" style="display:none;margin-top:10px"></div>
		</div>
	</div>
</div>

<?php if ( $last_run ) : ?>
<p class="aswp-text-muted" style="text-align:center;margin-top:16px;font-size:12px;">
	Last audit: <?php echo esc_html( $last_run ); ?>
</p>
<?php endif; ?>

</div><!-- /.aswp-page-content -->

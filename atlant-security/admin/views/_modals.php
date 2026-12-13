<?php defined( 'ABSPATH' ) || exit; ?>

<!-- IP Detail Modal -->
<div class="aswp-modal-overlay" id="aswp-ip-modal" style="display:none;">
    <div class="aswp-modal aswp-modal--lg" role="dialog" aria-modal="true" aria-labelledby="modal-ip-title">
        <div class="aswp-modal__header">
            <h3 class="aswp-modal__title" id="modal-ip-title">IP Details</h3>
            <button type="button" class="aswp-modal__close" id="aswp-modal-close" aria-label="Close">✕</button>
        </div>
        <div class="aswp-modal__body" id="aswp-modal-body">
            <div class="aswp-spinner"></div>
        </div>
    </div>
</div>

<!-- Block IP Modal -->
<div class="aswp-modal-overlay" id="aswp-block-modal" style="display:none;">
    <div class="aswp-modal aswp-modal--sm" role="dialog" aria-modal="true" aria-labelledby="aswp-block-title">
        <div class="aswp-modal__header">
            <h3 class="aswp-modal__title" id="aswp-block-title">Block IP Address</h3>
            <button type="button" class="aswp-modal__close aswp-block-modal-close" aria-label="Close">✕</button>
        </div>
        <div class="aswp-modal__body">
            <p style="margin:0 0 14px;font-size:13px;color:var(--c-text-2)">Block: <strong id="block-modal-ip" style="font-family:var(--mono)"></strong></p>
            <div class="aswp-form-row">
                <label class="aswp-label">Reason</label>
                <input type="text" id="block-reason-input" class="aswp-input" value="Manually blocked" />
            </div>
            <div class="aswp-form-row">
                <label class="aswp-label">Duration</label>
                <select id="block-duration-select" class="aswp-input">
                    <option value="0">Permanent</option>
                    <option value="3600">1 Hour</option>
                    <option value="86400">24 Hours</option>
                    <option value="604800">7 Days</option>
                    <option value="2592000">30 Days</option>
                </select>
            </div>
        </div>
        <div class="aswp-modal__footer">
            <button class="aswp-btn aswp-btn--danger" id="confirm-block-btn">🚫 Block IP</button>
            <button class="aswp-btn aswp-btn--ghost aswp-block-modal-close">Cancel</button>
        </div>
    </div>
</div>

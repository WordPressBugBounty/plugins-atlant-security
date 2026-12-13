/**
 * Self-contained wizard controller - zero dependency on admin.js.
 * Handles: step navigation, progress bar, whitelist IP, save & complete.
 *
 * Expects aswpWizard global (localized via wp_localize_script):
 *   aswpWizard.ajax_url, aswpWizard.nonce, aswpWizard.admin_url
 */
(function() {
    'use strict';

    var TOTAL    = 7;
    var AJAX_URL = ( typeof aswpWizard !== 'undefined' ) ? aswpWizard.ajax_url : '';
    var NONCE    = ( typeof aswpWizard !== 'undefined' ) ? aswpWizard.nonce    : '';
    var ADMIN    = ( typeof aswpWizard !== 'undefined' ) ? aswpWizard.admin_url : '';

    /* ── Step navigation ─────────────────────────────────────────────── */
    function goTo(step) {
        if (step < 1 || step > TOTAL) return;
        var steps = document.querySelectorAll('.aswp-wizard__step');
        for (var i = 0; i < steps.length; i++) {
            steps[i].style.display = 'none';
            steps[i].classList.remove('aswp-wizard__step--active');
        }
        var target = document.querySelector('[data-wizard-step="' + step + '"]');
        if (target) {
            target.style.display = 'block';
            target.classList.add('aswp-wizard__step--active');
        }
        var dots = document.querySelectorAll('.aswp-wizard__step-dot');
        for (var j = 0; j < dots.length; j++) {
            var s = parseInt(dots[j].getAttribute('data-step'));
            dots[j].classList.remove('aswp-wizard__step-dot--active', 'aswp-wizard__step-dot--done');
            if (s < step) dots[j].classList.add('aswp-wizard__step-dot--done');
            else if (s === step) dots[j].classList.add('aswp-wizard__step-dot--active');
        }
        var fill = document.getElementById('wizard-progress-fill');
        if (fill) fill.style.width = (step / TOTAL * 100) + '%';
        var wrap = document.querySelector('.aswp-wizard-wrap');
        if (wrap) wrap.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    /* ── AJAX helper (vanilla, no jQuery) ────────────────────────────── */
    function post(action, extra) {
        var body = 'action=' + encodeURIComponent(action) + '&nonce=' + encodeURIComponent(NONCE);
        if (extra) body += '&' + extra;
        return fetch(AJAX_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
            body: body,
            credentials: 'same-origin'
        }).then(function(r) { return r.json(); });
    }

    /* ── Event delegation ────────────────────────────────────────────── */
    document.addEventListener('click', function(e) {
        var btn;

        // Next / Back step buttons
        btn = e.target.closest('.aswp-wizard__next-btn');
        if (btn) { goTo(parseInt(btn.getAttribute('data-next'))); return; }
        btn = e.target.closest('.aswp-wizard__back-btn');
        if (btn) { goTo(parseInt(btn.getAttribute('data-prev'))); return; }

        // Whitelist My IP
        if (e.target.closest('#wizard-whitelist-btn')) {
            var wlBtn = document.getElementById('wizard-whitelist-btn');
            var wlRes = document.getElementById('wizard-whitelist-result');
            wlBtn.textContent = 'Whitelisting\u2026';
            wlBtn.disabled = true;
            post('aswp_whitelist_my_ip', 'label=Setup+wizard').then(function(res) {
                if (res.success) {
                    wlBtn.textContent = '\u2705 IP Whitelisted!';
                    wlBtn.className = 'aswp-btn aswp-btn--ghost aswp-btn--lg';
                    wlRes.textContent = '\u2705 ' + (res.data.message || 'Your IP has been whitelisted.');
                    wlRes.className = 'aswp-wizard__whitelist-result aswp-wizard__whitelist-result--success';
                    wlRes.style.display = 'block';
                } else {
                    wlBtn.textContent = '\u2705 Whitelist My IP';
                    wlBtn.disabled = false;
                    wlRes.textContent = (res.data && res.data.message) || 'Error whitelisting IP.';
                    wlRes.className = 'aswp-wizard__whitelist-result aswp-wizard__whitelist-result--error';
                    wlRes.style.display = 'block';
                }
            }).catch(function() {
                wlBtn.textContent = '\u2705 Whitelist My IP';
                wlBtn.disabled = false;
                wlRes.textContent = 'Request failed. Please try again.';
                wlRes.className = 'aswp-wizard__whitelist-result aswp-wizard__whitelist-result--error';
                wlRes.style.display = 'block';
            });
            return;
        }

        // Apply Recommended Settings
        if (e.target.closest('#wizard-apply-recommended')) {
            var recBtn = document.getElementById('wizard-apply-recommended');
            var recRes = document.getElementById('wizard-recommended-result');
            // These are consequential - HSTS in particular is cached by
            // browsers for a year - so spell them out before applying.
            if (!window.confirm(
                'Apply the recommended preset?\n\n' +
                'This turns on:\n' +
                '\u2022 WAF tarpit mode (actively slows and blocks attacks - if a legitimate request is ever refused, switch the WAF to Log mode)\n' +
                '\u2022 Honeypot traps and the password policy\n' +
                '\u2022 HSTS - browsers will insist on HTTPS for this site for one year, so make sure your SSL certificate is working\n' +
                '\u2022 Content-Security-Policy in report-only mode\n' +
                '\u2022 AI training crawler blocking\n\n' +
                'It also whitelists your current IP. Everything can be changed later.'
            )) {
                return;
            }
            recBtn.textContent = '\u23F3 Applying\u2026';
            recBtn.disabled = true;

            post('aswp_apply_recommended').then(function(res) {
                if (res.success) {
                    recBtn.textContent = '\u2705 Recommended Settings Applied!';
                    recBtn.className = 'aswp-btn aswp-btn--ghost aswp-btn--lg';
                    recBtn.style.cssText = 'width:100%;padding:16px 24px;font-size:1rem';
                    recRes.textContent = '\uD83C\uDF89 ' + (res.data.message || 'Settings applied!') + ' Redirecting to dashboard\u2026';
                    recRes.style.display = 'block';
                    recRes.style.background = '#f0fdf4';
                    recRes.style.color = '#166534';
                    recRes.style.border = '1px solid #bbf7d0';
                    setTimeout(function() {
                        window.location.href = ADMIN + 'admin.php?page=aswp-security&setup=complete';
                    }, 1500);
                } else {
                    recBtn.textContent = '\u26A1 Apply Atlant Recommended Settings';
                    recBtn.disabled = false;
                    recRes.textContent = (res.data && res.data.message) || 'Error applying settings.';
                    recRes.style.display = 'block';
                    recRes.style.background = '#fef2f2';
                    recRes.style.color = '#991b1b';
                    recRes.style.border = '1px solid #fecaca';
                }
            }).catch(function() {
                recBtn.textContent = '\u26A1 Apply Atlant Recommended Settings';
                recBtn.disabled = false;
                recRes.textContent = 'Request failed. Please try again.';
                recRes.style.display = 'block';
                recRes.style.background = '#fef2f2';
                recRes.style.color = '#991b1b';
                recRes.style.border = '1px solid #fecaca';
            });
            return;
        }

        // Complete Setup
        if (e.target.closest('#wizard-complete-btn')) {
            var csBtn  = document.getElementById('wizard-complete-btn');
            var csRes  = document.getElementById('wizard-save-result');
            csBtn.textContent = '\u23F3 Saving\u2026';
            csBtn.disabled = true;

            // Collect all wizard inputs
            var pairs = [];
            var inputs = document.querySelectorAll('.aswp-wizard-input');
            for (var k = 0; k < inputs.length; k++) {
                var inp  = inputs[k];
                var name = inp.getAttribute('name');
                if (!name) continue;
                var val;
                if (inp.type === 'checkbox') {
                    val = inp.checked ? '1' : '0';
                } else {
                    val = inp.value;
                }
                pairs.push('settings[' + encodeURIComponent(name) + ']=' + encodeURIComponent(val));
            }

            // 1) Save settings
            post('aswp_save_settings', pairs.join('&')).then(function(res) {
                if (!res.success) {
                    csBtn.textContent = '\uD83D\uDE80 Complete Setup';
                    csBtn.disabled = false;
                    showResult(csRes, 'Error saving settings.', 'error');
                    return;
                }
                // 2) Mark setup complete
                return post('aswp_complete_setup');
            }).then(function(res) {
                if (!res) return;
                if (res.success) {
                    showResult(csRes, '\uD83C\uDF89 Setup complete! Redirecting to dashboard\u2026', 'success');
                    setTimeout(function() {
                        window.location.href = ADMIN + 'admin.php?page=aswp-security&setup=complete';
                    }, 1200);
                } else {
                    csBtn.textContent = '\uD83D\uDE80 Complete Setup';
                    csBtn.disabled = false;
                    showResult(csRes, 'Settings saved but could not mark setup complete.', 'error');
                }
            }).catch(function() {
                csBtn.textContent = '\uD83D\uDE80 Complete Setup';
                csBtn.disabled = false;
                showResult(csRes, 'Request failed. Please try again.', 'error');
            });
            return;
        }
    });

    function showResult(el, msg, type) {
        el.textContent = msg;
        el.className = 'aswp-wizard__save-result aswp-wizard__save-result--' + type;
        el.style.display = 'block';
    }

    // Init
    goTo(1);
})();

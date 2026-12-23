document.addEventListener('DOMContentLoaded', () => {
    const form        = document.getElementById('scan-form');
    const urlInput    = document.getElementById('url-input');
    const loading     = document.getElementById('loading');
    const results     = document.getElementById('results');
    const resultStatus   = document.getElementById('result-status');
    const scoreText      = document.getElementById('score-text');
    const categoryBars    = document.getElementById('category-bars');
    const liveChecksCard  = document.getElementById('live-checks-card');
    const liveChecksRows  = document.getElementById('live-checks-rows');
    const liveChecksNote  = document.getElementById('live-checks-note');
    const techDetailsCard = document.getElementById('tech-details-card');
    const analysisDetails = document.getElementById('analysis-details');
    const securityWarning = document.getElementById('security-warning');

    // Show inline error message below input
    function showInputError(message) {
        let errorEl = document.getElementById('url-error');
        if (!errorEl) {
            errorEl = document.createElement('p');
            errorEl.id = 'url-error';
            errorEl.style.cssText = 'color:#ff4d4d;font-size:0.85rem;margin-top:8px;text-align:left;padding-left:4px;';
            urlInput.parentElement.appendChild(errorEl);
        }
        errorEl.textContent = message;
        urlInput.style.borderColor = '#ff4d4d';
    }

    function clearInputError() {
        const errorEl = document.getElementById('url-error');
        if (errorEl) errorEl.textContent = '';
        urlInput.style.borderColor = '';
    }

    // Basic client-side URL format check (accepts http/https or bare domain.tld URLs)
    function isValidURL(string) {
        const trimmed = string.trim();
        if (!trimmed || /\s/.test(trimmed)) return false;
        const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
        if (!hasScheme && /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return false;
        const candidate = hasScheme ? trimmed : (trimmed.includes('.') ? `http://${trimmed}` : '');
        if (!candidate) return false;
        try {
            const url = new URL(candidate);
            return (url.protocol === 'http:' || url.protocol === 'https:') && url.hostname.includes('.');
        } catch (_) {
            return false;
        }
    }

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        clearInputError();
        results.classList.add('hidden');

        const url = urlInput.value.trim();

        // Client-side validation first
        if (!url) {
            showInputError('Please enter a URL.');
            return;
        }

        if (!isValidURL(url)) {
            showInputError('Please enter a valid URL (e.g., https://google.com or example.com/path)');
            return;
        }

        loading.classList.remove('hidden');

        try {
            const response = await fetch('/api/predict', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });

            loading.classList.add('hidden');

            if (response.status === 400) {
                const err = await response.json();
                showInputError(err.detail || 'Invalid URL. Please enter a valid URL like https://example.com');
                return;
            }

            if (response.status === 404) {
                const err = await response.json();
                showInputError(err.detail || 'This website does not exist. Please check the URL and try again.');
                return;
            }

            if (!response.ok) throw new Error('Server error');

            const data = await response.json();
            clearInputError();
            updateUI(data);

        } catch (error) {
            loading.classList.add('hidden');
            showInputError('Error connecting to server. Please try again.');
        }
    });

    // Clear error when user starts typing
    urlInput.addEventListener('input', () => {
        clearInputError();
        results.classList.add('hidden');
    });

    function updateUI(data) {
        const title = data.is_safe ? 'SAFE WEBSITE' : 'THREAT DETECTED';
        const desc  = data.is_safe
            ? 'No malicious activity detected.'
            : `Classified as ${data.prediction.toUpperCase()}.`;
        resultStatus.innerHTML = '';
        const h2 = document.createElement('h2');
        h2.textContent = title;
        const pDesc = document.createElement('p');
        pDesc.textContent = desc;
        resultStatus.appendChild(h2);
        resultStatus.appendChild(pDesc);
        if (data.note) {
            const pNote = document.createElement('p');
            pNote.className = 'scan-note';
            pNote.textContent = data.note;
            resultStatus.appendChild(pNote);
        }

        let displayScore = data.is_safe
            ? (data.class_probabilities['benign'] * 100)
            : data.threat_score;
        scoreText.textContent = `${displayScore.toFixed(1)}%`;

        categoryBars.innerHTML = '';
        const sortedClasses = Object.entries(data.class_probabilities)
            .sort((a, b) => b[1] - a[1]);

        sortedClasses.forEach(([cat, prob]) => {
            const percent = (prob * 100).toFixed(1);
            const row = document.createElement('div');
            row.className = 'category-row';
            const labelSpan = document.createElement('span');
            labelSpan.textContent = cat;
            const valSpan = document.createElement('span');
            valSpan.textContent = `${percent}%`;
            row.appendChild(labelSpan);
            row.appendChild(valSpan);
            categoryBars.appendChild(row);
        });

        function addCheckRow(label, value) {
            const row = document.createElement('div');
            row.className = 'check-row';
            const lbl = document.createElement('span');
            lbl.className = 'check-label';
            lbl.textContent = label;
            const val = document.createElement('span');
            val.className = 'check-value';
            val.textContent = value;
            row.appendChild(lbl);
            row.appendChild(val);
            liveChecksRows.appendChild(row);
        }

        // Clean, non-duplicative live site & online security checks
        liveChecksRows.innerHTML = '';
        liveChecksNote.textContent = '';
        liveChecksNote.classList.add('hidden');
        let hasCheckRows = false;

        if (data.site_info) {
            if (data.site_info.domain) {
                addCheckRow('Domain', data.site_info.domain);
                hasCheckRows = true;
            }
            if (data.site_info.domain_type) {
                addCheckRow('Domain Type', data.site_info.domain_type);
                hasCheckRows = true;
            }
            if (data.site_info.about_site) {
                addCheckRow('About Website', data.site_info.about_site);
                hasCheckRows = true;
            } else if (data.site_info.title) {
                addCheckRow('Page Title', data.site_info.title);
                hasCheckRows = true;
            }
            if (data.site_info.status_code !== null && data.site_info.status_code !== undefined) {
                const statusLabel = data.site_info.live_status === 'reachable'
                    ? `${data.site_info.status_code} (Live)`
                    : `${data.site_info.status_code}`;
                addCheckRow('HTTP Status', statusLabel);
                hasCheckRows = true;
            }
            if (data.site_info.redirected_domain && data.site_info.final_url) {
                addCheckRow('Redirects To', data.site_info.final_url);
                hasCheckRows = true;
            }
        }

        if (data.ai_check && Array.isArray(data.ai_check.checks)) {
            const okChecks = data.ai_check.checks.filter((c) => c.status === 'ok');
            okChecks.forEach((chk) => {
                if (chk.provider === 'openphish') {
                    const txt = chk.is_safe === false
                        ? 'LISTED — active phishing site'
                        : 'Not listed in active phishing feed';
                    addCheckRow('Phishing Feed', txt);
                    hasCheckRows = true;
                } else if (chk.provider === 'rdap' && (chk.registered_date || chk.registrar)) {
                    const ageTxt = chk.age_days !== null && chk.age_days !== undefined
                        ? (chk.age_days >= 365 ? `${Math.floor(chk.age_days / 365)} yrs` : `${chk.age_days} days (NEW)`)
                        : '';
                    const parts = [ageTxt, chk.registered_date ? `since ${chk.registered_date}` : '', chk.registrar ? `(${chk.registrar})` : '']
                        .filter(Boolean)
                        .join(' ');
                    addCheckRow('Domain Age', parts);
                    hasCheckRows = true;
                } else if (chk.provider === 'tls_ssl') {
                    let sslTxt = chk.is_safe === false ? 'Invalid / Untrusted' : 'Valid';
                    if (chk.issuer) sslTxt += ` (${chk.issuer}`;
                    if (chk.days_left !== null && chk.days_left !== undefined) {
                        sslTxt += chk.issuer ? `, ${chk.days_left}d left)` : ` (${chk.days_left}d left)`;
                    } else if (chk.issuer) {
                        sslTxt += ')';
                    }
                    addCheckRow('SSL Certificate', sslTxt);
                    hasCheckRows = true;
                } else if (chk.provider === 'google_safe_browsing') {
                    addCheckRow('Safe Browsing', chk.is_safe === false ? 'THREAT FLAGGED' : 'No threats found');
                    hasCheckRows = true;
                } else if (chk.provider === 'virustotal') {
                    addCheckRow('VirusTotal', chk.summary || (chk.is_safe === false ? 'Threat flagged' : 'Clean'));
                    hasCheckRows = true;
                } else if (chk.provider === 'gemini') {
                    const aiText = chk.site_type ? `${chk.site_type} — ${chk.summary || ''}` : (chk.summary || '');
                    addCheckRow('AI Opinion', aiText.trim());
                    hasCheckRows = true;
                }
            });
        }

        if (hasCheckRows) {
            liveChecksCard.classList.remove('hidden');
            if (!data.is_safe) {
                liveChecksNote.textContent = 'Note: An old domain or valid SSL certificate does not make downloads or links safe.';
                liveChecksNote.classList.remove('hidden');
            }
        } else {
            liveChecksCard.classList.add('hidden');
        }

        // Collapsible technical details (hidden by default to keep UI clean)
        analysisDetails.innerHTML = '';
        const detailsList = Array.isArray(data.analysis_details)
            ? data.analysis_details.filter((item) => !String(item).startsWith('Page title:') && !String(item).startsWith('Live HTTP status:'))
            : [];
        if (detailsList.length > 0) {
            detailsList.forEach((item) => {
                const li = document.createElement('li');
                li.textContent = item;
                analysisDetails.appendChild(li);
            });
            techDetailsCard.open = false;
            techDetailsCard.classList.remove('hidden');
        } else {
            techDetailsCard.classList.add('hidden');
        }

        securityWarning.textContent = data.is_safe
            ? 'SAFE TO BROWSE'
            : 'WARNING: PROCEEDING PUTS YOUR DATA AT RISK';

        results.classList.remove('hidden');
    }
});

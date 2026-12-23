document.addEventListener('DOMContentLoaded', () => {
    const form        = document.getElementById('scan-form');
    const urlInput    = document.getElementById('url-input');
    const loading     = document.getElementById('loading');
    const results     = document.getElementById('results');
    const resultStatus   = document.getElementById('result-status');
    const scoreText      = document.getElementById('score-text');
    const categoryBars   = document.getElementById('category-bars');
    const analysisDetails = document.getElementById('analysis-details');
    const aiCheckCard    = document.getElementById('ai-check-card');
    const aiCheckContent = document.getElementById('ai-check-content');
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

        analysisDetails.innerHTML = '';
        const detailsList = Array.isArray(data.analysis_details) ? data.analysis_details : [];
        if (data.site_info && data.site_info.description) {
            const descLi = document.createElement('li');
            descLi.textContent = `Description: ${data.site_info.description}`;
            analysisDetails.appendChild(descLi);
        }
        detailsList.forEach((item) => {
            const li = document.createElement('li');
            li.textContent = item;
            analysisDetails.appendChild(li);
        });

        aiCheckContent.innerHTML = '';
        if (data.ai_check) {
            const ai = data.ai_check;
            const okChecks = Array.isArray(ai.checks)
                ? ai.checks.filter((c) => c.status === 'ok' && c.summary)
                : [];
            if (ai.enabled) {
                const header = document.createElement('p');
                const providers = (ai.providers_used || []).join(', ') || 'online checks';
                const verdictText = ai.verdict ? ai.verdict.toUpperCase() : 'UNAVAILABLE';
                header.textContent = `Verdict (${providers}): ${verdictText}`;
                aiCheckContent.appendChild(header);
                if (ai.site_type) {
                    const typeP = document.createElement('p');
                    typeP.textContent = `Site Type: ${ai.site_type}`;
                    aiCheckContent.appendChild(typeP);
                }
                if (okChecks.length > 0) {
                    okChecks.forEach((chk) => {
                        const p = document.createElement('p');
                        p.textContent = `[${chk.provider.toUpperCase()}] ${chk.summary}`;
                        aiCheckContent.appendChild(p);
                    });
                } else if (ai.summary) {
                    const sumP = document.createElement('p');
                    sumP.textContent = ai.summary;
                    aiCheckContent.appendChild(sumP);
                }
            } else if (ai.summary) {
                const noteP = document.createElement('p');
                noteP.textContent = ai.summary;
                aiCheckContent.appendChild(noteP);
            }
            aiCheckCard.classList.remove('hidden');
        } else {
            aiCheckCard.classList.add('hidden');
        }

        securityWarning.textContent = data.is_safe
            ? 'SAFE TO BROWSE'
            : 'WARNING: PROCEEDING PUTS YOUR DATA AT RISK';

        results.classList.remove('hidden');
    }
});

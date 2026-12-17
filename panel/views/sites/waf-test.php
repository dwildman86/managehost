<?php
/**
 * WAF Request Simulator
 * Test requests against WAF rules without affecting live traffic
 */
?>

<section class="card" id="request-simulator">
    <header class="card-head">
        <h3><?= icon('flask') ?> Request Simulator</h3>
        <span class="muted small">Test requests against WAF rules (admin only)</span>
    </header>

    <?php if ($user['role'] === 'admin'): ?>
        <form id="waf-test-form" class="stack">
            <?= csrf_field() ?>
            <div class="grid-2">
                <label class="field">
                    <span>HTTP Method</span>
                    <select name="method" id="test-method">
                        <option value="GET">GET</option>
                        <option value="POST">POST</option>
                        <option value="PUT">PUT</option>
                        <option value="PATCH">PATCH</option>
                        <option value="DELETE">DELETE</option>
                        <option value="HEAD">HEAD</option>
                        <option value="OPTIONS">OPTIONS</option>
                    </select>
                </label>
                <label class="field">
                    <span>Request Path</span>
                    <input type="text" name="uri" id="test-uri" placeholder="/api/users" value="/api/users"
                           required>
                </label>
            </div>

            <label class="field">
                <span>Headers (one per line: Name: Value)</span>
                <textarea name="headers" id="test-headers" rows="3" class="plain textarea-code"
                          placeholder="Content-Type: application/json
User-Agent: Mozilla/5.0
Authorization: Bearer token"></textarea>
            </label>

            <label class="field">
                <span>Query Parameters (JSON)</span>
                <textarea name="args" id="test-args" rows="2" class="plain textarea-code"
                          placeholder='{"search": "test", "id": "123"}'></textarea>
                <small class="muted">Enter as JSON object, e.g., {"key": "value"}</small>
            </label>

            <label class="field">
                <span>Request Body</span>
                <textarea name="body" id="test-body" rows="5" class="plain textarea-code"
                          placeholder='{"name": "test", "bio": "Sample with quote"}'></textarea>
                <small class="muted">Max 100KB. JSON bodies are automatically parsed.</small>
            </label>

            <div class="grid-2">
                <label class="field">
                    <span>Test with Paranoia Level</span>
                    <select name="test_paranoia" id="test-paranoia">
                        <option value="1" <?= (int) $site['waf_paranoia'] === 1 ? 'selected' : '' ?>>1 - Few false positives (recommended)</option>
                        <option value="2" <?= (int) $site['waf_paranoia'] === 2 ? 'selected' : '' ?>>2 - Stricter</option>
                        <option value="3" <?= (int) $site['waf_paranoia'] === 3 ? 'selected' : '' ?>>3 - Strict, expect tuning</option>
                        <option value="4" <?= (int) $site['waf_paranoia'] === 4 ? 'selected' : '' ?>>4 - Very strict</option>
                    </select>
                </label>
                <div class="field">
                    <span>&nbsp;</span>
                    <button type="submit" class="btn btn-primary" id="test-submit">Test Request</button>
                </div>
            </div>
        </form>

        <div id="test-results" class="hidden mt">
            <div class="result-summary">
                <div class="stat-tile">
                    <div class="stat-label">Status</div>
                    <div class="stat-value" id="result-status">-</div>
                </div>
                <div class="stat-tile">
                    <div class="stat-label">Anomaly Score</div>
                    <div class="stat-value" id="result-score">-</div>
                    <div class="stat-sub">Threshold: <span id="result-threshold">-</span></div>
                </div>
                <div class="stat-tile">
                    <div class="stat-label">Rules Matched</div>
                    <div class="stat-value" id="result-matched">-</div>
                </div>
            </div>

            <div id="matched-rules-section" class="hidden mt">
                <h4>Matched Rules</h4>
                <div class="matched-rules" id="matched-rules-list">
                    <!-- Populated by JS -->
                </div>
            </div>

            <div id="suggestions-section" class="hidden mt">
                <h4>Suggested Exclusions</h4>
                <div class="suggestion-cards" id="suggestion-list">
                    <!-- Populated by JS -->
                </div>
            </div>

            <div class="test-request-summary mt">
                <h4>Request Summary</h4>
                <div id="request-summary" class="small muted">
                    <!-- Populated by JS -->
                </div>
            </div>
        </div>
    <?php else: ?>
        <p class="muted">Request simulator is available to administrators only.</p>
    <?php endif; ?>
</section>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('waf-test-form');
    if (!form) return;

    form.addEventListener('submit', async (e) => {
        e.preventDefault();

        const submitBtn = document.getElementById('test-submit');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Testing...';

        try {
            // Parse headers
            const headersText = document.getElementById('test-headers').value;
            const headers = {};
            headersText.split('\n').forEach(line => {
                const colonIndex = line.indexOf(':');
                if (colonIndex > 0) {
                    const name = line.substring(0, colonIndex).trim();
                    const value = line.substring(colonIndex + 1).trim();
                    if (name) headers[name] = value;
                }
            });

            // Parse args JSON
            let args = {};
            const argsText = document.getElementById('test-args').value.trim();
            if (argsText) {
                try {
                    args = JSON.parse(argsText);
                } catch (e) {
                    alert('Invalid JSON in Query Parameters');
                    return;
                }
            }

            const requestData = {
                method: document.getElementById('test-method').value,
                uri: document.getElementById('test-uri').value,
                headers: headers,
                args: args,
                body: document.getElementById('test-body').value,
                test_paranoia: parseInt(document.getElementById('test-paranoia').value)
            };

            const siteId = <?= (int) $site['id'] ?>;
            const csrfToken = document.querySelector('input[name="_csrf"]').value;
            const response = await fetch(`/sites/${siteId}/waf/test`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': csrfToken
                },
                body: JSON.stringify(requestData)
            });

            if (!response.ok) {
                const error = await response.json();
                alert('Error: ' + (error.error || 'Unknown error'));
                return;
            }

            const result = await response.json();
            displayResults(result, requestData);

        } catch (error) {
            console.error('Test failed:', error);
            alert('Test failed: ' + error.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Test Request';
        }
    });
});

function displayResults(result, requestData) {
    const resultsDiv = document.getElementById('test-results');
    resultsDiv.classList.remove('hidden');

    // Status
    const statusEl = document.getElementById('result-status');
    statusEl.textContent = result.blocked ? 'BLOCKED' : 'ALLOWED';
    statusEl.style.color = result.blocked ? 'var(--danger)' : 'var(--success)';

    // Score
    document.getElementById('result-score').textContent = result.total_score;
    document.getElementById('result-threshold').textContent = result.threshold;
    document.getElementById('result-matched').textContent = result.matched_rules.length;

    // Matched rules
    const matchedSection = document.getElementById('matched-rules-section');
    const matchedList = document.getElementById('matched-rules-list');

    if (result.matched_rules.length > 0) {
        matchedSection.classList.remove('hidden');
        matchedList.innerHTML = result.matched_rules.map(rule => `
            <div class="matched-rule">
                <div class="rule-info">
                    <code>${rule.id}</code>
                    <span class="tag">${rule.tag}</span>
                    <span class="severity severity-${rule.severity}">${rule.severity}</span>
                    <span class="rule-score">+${rule.score} points</span>
                </div>
                <div class="rule-description">${escapeHtml(rule.description)}</div>
            </div>
        `).join('');
    } else {
        matchedSection.classList.add('hidden');
    }

    // Suggestions
    const suggestionsSection = document.getElementById('suggestions-section');
    const suggestionList = document.getElementById('suggestion-list');

    if (result.suggestions && result.suggestions.length > 0) {
        suggestionsSection.classList.remove('hidden');
        suggestionList.innerHTML = result.suggestions.map((suggestion, index) => `
            <div class="suggestion-card">
                <div class="suggestion-header">
                    <strong>${escapeHtml(suggestion.description)}</strong>
                    <span class="confidence">${suggestion.confidence} confidence</span>
                </div>
                <div class="suggestion-details">
                    <code>Rules: ${suggestion.rule_ids}</code>
                    ${suggestion.path_prefix ? `<br><code>Path: ${suggestion.path_prefix}</code>` : ''}
                    ${suggestion.field_target ? `<br><code>Field: ${suggestion.field_target}</code>` : ''}
                </div>
                <div class="suggestion-reason">${escapeHtml(suggestion.reason)}</div>
                <button class="btn btn-sm" onclick="applySuggestion(${index})">Apply Exclusion</button>
            </div>
        `).join('');

        // Store suggestions for apply function
        window.lastSuggestions = result.suggestions;
    } else {
        suggestionsSection.classList.add('hidden');
    }

    // Request summary
    const summaryEl = document.getElementById('request-summary');
    summaryEl.innerHTML = `
        <strong>Method:</strong> ${requestData.method}<br>
        <strong>Path:</strong> ${escapeHtml(requestData.uri)}<br>
        <strong>Headers:</strong> ${Object.keys(requestData.headers).length} headers<br>
        <strong>Body size:</strong> ${requestData.body.length} bytes<br>
        <strong>Query params:</strong> ${Object.keys(requestData.args).length} parameters
    `;
}

function applySuggestion(index) {
    const suggestion = window.lastSuggestions[index];
    if (!suggestion) return;

    // Navigate to exclusions section and prefill
    const rulesInput = document.getElementById('exclusion-rules');
    const pathInput = document.getElementById('exclusion-path');
    const fieldInput = document.getElementById('exclusion-field');

    if (rulesInput) rulesInput.value = suggestion.rule_ids;
    if (pathInput && suggestion.path_prefix) pathInput.value = suggestion.path_prefix;
    if (fieldInput && suggestion.field_target) fieldInput.value = suggestion.field_target;

    // Scroll to exclusions section
    document.getElementById('exclusions').scrollIntoView({ behavior: 'smooth' });
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
</script>

<style>
.hidden {
    display: none !important;
}

.result-summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 1rem;
    margin-bottom: 1.5rem;
}

.matched-rules {
    display: grid;
    gap: 0.75rem;
}

.matched-rule {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem;
    background: var(--bg-secondary);
}

.rule-info {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.5rem;
    flex-wrap: wrap;
}

.rule-score {
    background: var(--danger-light);
    color: var(--danger);
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.875rem;
    font-weight: 600;
}

.rule-description {
    color: var(--text-secondary);
    font-size: 0.875rem;
}

.suggestion-cards {
    display: grid;
    gap: 1rem;
}

.suggestion-card {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem;
    background: var(--bg-secondary);
}

.suggestion-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.5rem;
}

.confidence {
    background: var(--success-light);
    color: var(--success);
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
}

.suggestion-details {
    margin: 0.5rem 0;
    font-size: 0.875rem;
}

.suggestion-details code {
    background: var(--bg-primary);
    padding: 0.125rem 0.25rem;
    border-radius: 3px;
}

.suggestion-reason {
    color: var(--text-secondary);
    font-size: 0.875rem;
    margin-bottom: 0.75rem;
}
</style>

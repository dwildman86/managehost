<?php
/**
 * WAF Rule Browser Modal
 * Displays categorized OWASP CRS rules for exclusion building
 */

use ManageHost\Waf\RuleCatalog;

$categories = RuleCatalog::getCategories();
$categoryCounts = RuleCatalog::getCategoryCounts();
?>

<div class="modal" id="rule-browser-modal" style="display: none;">
    <div class="modal-content modal-large">
        <div class="modal-header">
            <h3>Select WAF Rules to Exclude</h3>
            <button class="modal-close" onclick="closeRuleBrowser()">×</button>
        </div>

        <div class="rule-browser">
            <!-- Category Sidebar -->
            <aside class="rule-categories">
                <div class="category-list">
                    <button class="cat-btn active" data-category="all" onclick="filterByCategory('all')">
                        <span class="cat-name">All Rules</span>
                        <span class="cat-count"><?= array_sum($categoryCounts) ?></span>
                    </button>
                    <?php foreach ($categories as $catKey => $cat): ?>
                        <button class="cat-btn" data-category="<?= e($catKey) ?>" onclick="filterByCategory('<?= e($catKey) ?>')">
                            <span class="cat-icon"><?= icon($cat['icon']) ?></span>
                            <span class="cat-name"><?= e($cat['name']) ?></span>
                            <span class="cat-count"><?= (int) ($categoryCounts[$catKey] ?? 0) ?></span>
                        </button>
                    <?php endforeach; ?>
                </div>
            </aside>

            <!-- Rule List -->
            <main class="rule-list">
                <div class="rule-search">
                    <input type="search" id="rule-search" placeholder="Search by ID, tag, or description..."
                           onkeyup="debounceSearch()">
                    <select id="rule-severity" onchange="filterBySeverity()">
                        <option value="">All Severities</option>
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                    </select>
                </div>

                <div id="rule-cards" class="rule-cards">
                    <!-- Rules loaded via AJAX -->
                    <div class="loading">Loading rules...</div>
                </div>

                <div class="rule-actions">
                    <div class="selected-rules" id="selected-rules">
                        <span class="muted">No rules selected</span>
                    </div>
                    <button class="btn btn-primary" onclick="addSelectedRules()">Add Selected Rules</button>
                </div>
            </main>
        </div>
    </div>
</div>

<script>
let currentCategory = 'all';
let currentSeverity = '';
let currentSearch = '';
let selectedRules = new Set();
let searchTimeout;

function openRuleBrowser() {
    document.getElementById('rule-browser-modal').style.display = 'flex';
    loadRules();
}

function closeRuleBrowser() {
    document.getElementById('rule-browser-modal').style.display = 'none';
    selectedRules.clear();
    updateSelectedRules();
}

function filterByCategory(category) {
    currentCategory = category;
    document.querySelectorAll('.cat-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.category === category);
    });
    loadRules();
}

function filterBySeverity() {
    currentSeverity = document.getElementById('rule-severity').value;
    loadRules();
}

function debounceSearch() {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(() => {
        currentSearch = document.getElementById('rule-search').value;
        loadRules();
    }, 300);
}

async function loadRules() {
    const params = new URLSearchParams();
    if (currentCategory !== 'all') params.set('category', currentCategory);
    if (currentSeverity) params.set('severity', currentSeverity);
    if (currentSearch) params.set('search', currentSearch);

    const siteId = <?= (int) $site['id'] ?>;
    const response = await fetch(`/sites/${siteId}/waf/rules?${params}`);
    const data = await response.json();

    renderRules(data.rules);
}

function renderRules(rules) {
    const container = document.getElementById('rule-cards');

    if (!rules || rules.length === 0) {
        container.innerHTML = '<div class="empty"><p>No rules found matching your criteria.</p></div>';
        return;
    }

    container.innerHTML = rules.map(rule => `
        <div class="rule-card" data-rule="${rule.id}">
            <div class="rule-header">
                <div class="rule-id">
                    <input type="checkbox" class="rule-checkbox" data-rule="${rule.id}"
                           ${selectedRules.has(rule.id) ? 'checked' : ''}
                           onchange="toggleRule('${rule.id}')">
                    <code>${rule.id}</code>
                </div>
                <div class="rule-badges">
                    <span class="tag">${rule.tag}</span>
                    <span class="severity severity-${rule.severity}">${rule.severity}</span>
                </div>
            </div>
            <div class="rule-body">
                <p class="rule-description">${escapeHtml(rule.description)}</p>
                <div class="rule-meta">
                    <small>Paranoia: ${rule.paranoia_min}-${rule.paranoia_max}</small>
                    <small>Category: ${escapeHtml(rule.category)}</small>
                </div>
                ${rule.example_payloads && rule.example_payloads.length > 0 ? `
                    <details class="rule-examples">
                        <summary>Example payloads</summary>
                        <ul>
                            ${rule.example_payloads.slice(0, 3).map(p => `<li><code>${escapeHtml(p)}</code></li>`).join('')}
                        </ul>
                    </details>
                ` : ''}
                ${rule.common_fp_scenarios && rule.common_fp_scenarios.length > 0 ? `
                    <details class="rule-fp">
                        <summary>Common false positives</summary>
                        <ul>
                            ${rule.common_fp_scenarios.map(s => `<li>${escapeHtml(s)}</li>`).join('')}
                        </ul>
                    </details>
                ` : ''}
            </div>
        </div>
    `).join('');
}

function toggleRule(ruleId) {
    if (selectedRules.has(ruleId)) {
        selectedRules.delete(ruleId);
    } else {
        selectedRules.add(ruleId);
    }
    updateSelectedRules();
}

function updateSelectedRules() {
    const container = document.getElementById('selected-rules');
    if (selectedRules.size === 0) {
        container.innerHTML = '<span class="muted">No rules selected</span>';
    } else {
        container.innerHTML = Array.from(selectedRules).map(id =>
            `<span class="rule-tag">${id}<button onclick="toggleRule('${id}')">×</button></span>`
        ).join('');
    }
}

function addSelectedRules() {
    if (selectedRules.size === 0) {
        alert('Please select at least one rule.');
        return;
    }

    const rulesInput = document.getElementById('exclusion-rules');
    const currentValue = rulesInput.value.trim();
    const newRules = Array.from(selectedRules).join(',');

    if (currentValue) {
        rulesInput.value = currentValue + ',' + newRules;
    } else {
        rulesInput.value = newRules;
    }

    closeRuleBrowser();
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}
</script>

<style>
.rule-browser {
    display: grid;
    grid-template-columns: 250px 1fr;
    gap: 1rem;
    min-height: 500px;
}

.rule-categories {
    border-right: 1px solid var(--border);
    padding-right: 1rem;
}

.category-list {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
}

.cat-btn {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.5rem;
    border: none;
    background: none;
    text-align: left;
    cursor: pointer;
    border-radius: 4px;
}

.cat-btn:hover {
    background: var(--bg-hover);
}

.cat-btn.active {
    background: var(--primary-light);
    color: var(--primary);
}

.cat-name {
    flex: 1;
}

.cat-count {
    background: var(--bg-secondary);
    padding: 0.125rem 0.5rem;
    border-radius: 12px;
    font-size: 0.875rem;
}

.rule-list {
    display: flex;
    flex-direction: column;
}

.rule-search {
    display: flex;
    gap: 0.5rem;
    margin-bottom: 1rem;
}

.rule-search input[type="search"] {
    flex: 1;
}

.rule-cards {
    flex: 1;
    overflow-y: auto;
    max-height: 400px;
    display: grid;
    gap: 0.75rem;
}

.rule-card {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem;
    cursor: pointer;
}

.rule-card:hover {
    border-color: var(--primary);
}

.rule-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.5rem;
}

.rule-id {
    display: flex;
    align-items: center;
    gap: 0.5rem;
}

.rule-badges {
    display: flex;
    gap: 0.5rem;
}

.tag {
    background: var(--bg-secondary);
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-family: monospace;
}

.severity {
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-critical {
    background: #fee;
    color: #c00;
}

.severity-high {
    background: #fff3cd;
    color: #856404;
}

.severity-medium {
    background: #d1ecf1;
    color: #0c5460;
}

.severity-low {
    background: #d4edda;
    color: #155724;
}

.rule-description {
    margin: 0.5rem 0;
    color: var(--text-secondary);
}

.rule-meta {
    display: flex;
    gap: 1rem;
    font-size: 0.875rem;
    color: var(--text-muted);
    margin-top: 0.5rem;
}

.rule-examples,
.rule-fp {
    margin-top: 0.5rem;
    font-size: 0.875rem;
}

.rule-actions {
    border-top: 1px solid var(--border);
    padding-top: 1rem;
    margin-top: 1rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
}

.selected-rules {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem;
    flex: 1;
}

.rule-tag {
    background: var(--primary-light);
    color: var(--primary);
    padding: 0.25rem 0.5rem;
    border-radius: 4px;
    font-size: 0.875rem;
    display: flex;
    align-items: center;
    gap: 0.25rem;
}

.rule-tag button {
    background: none;
    border: none;
    color: inherit;
    cursor: pointer;
    font-size: 1rem;
    line-height: 1;
    padding: 0;
}
</style>

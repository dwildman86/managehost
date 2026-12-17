<?php
/**
 * WAF Rule Browser Modal
 * Displays categorized OWASP CRS rules for exclusion building
 */

use ManageHost\Waf\RuleCatalog;

$categories = RuleCatalog::getCategories();
$categoryCounts = RuleCatalog::getCategoryCounts();
?>

<div class="modal" id="rule-browser-modal" style="display: none !important;">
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

<?php /** @var array $site @var array $user */
$siteId = (int) $site['id'];
?>
<?= \ManageHost\Core\View::capture('partials/site-head', ['site' => $site, 'subtitle' => 'Visual rule browser for OWASP CRS rules']) ?>
<?= \ManageHost\Core\View::capture('partials/site-tabs', ['site' => $site, 'active' => 'waf-rules']) ?>

<section class="card">
  <header class="card-head">
    <h3><?= icon('shield') ?> CRS Rule Browser</h3>
    <button class="btn btn-sm" onclick="window.location.href='/sites/<?= $siteId ?>/waf'">← Back to Firewall</button>
  </header>

  <div class="rule-browser-container">
    <!-- Filters -->
    <div class="rule-filters">
      <div class="filter-group">
        <label class="field">
          <span>Category</span>
          <select id="category-filter" onchange="filterRules()">
            <option value="">All Categories</option>
            <option value="attack-sqli">SQL Injection</option>
            <option value="attack-xss">Cross-Site Scripting</option>
            <option value="attack-rce">Remote Code Execution</option>
            <option value="attack-lfi">Local File Inclusion</option>
            <option value="attack-rfi">Remote File Inclusion</option>
            <option value="attack-scan">Scanner Detection</option>
            <option value="attack-injection">Injection Attacks</option>
            <option value="protocol-attack">Protocol Attacks</option>
          </select>
        </label>
      </div>

      <div class="filter-group">
        <label class="field">
          <span>Severity</span>
          <select id="severity-filter" onchange="filterRules()">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </label>
      </div>

      <div class="filter-group">
        <label class="field">
          <span>Search</span>
          <input type="text" id="search-input" placeholder="Search by ID, tag, or description..." onkeyup="filterRules()">
        </label>
      </div>
    </div>

    <!-- Selected rules -->
    <div id="selected-rules" class="selected-rules" style="display: none;">
      <div class="selected-header">
        <h4>Selected Rules (<span id="selected-count">0</span>)</h4>
        <div class="selected-actions">
          <button class="btn btn-sm" onclick="createExclusion()">Create Exclusion</button>
          <button class="btn btn-sm btn-secondary" onclick="clearSelection()">Clear</button>
        </div>
      </div>
      <div id="selected-rules-list" class="selected-rules-list"></div>
    </div>

    <!-- Rules list -->
    <div id="rules-list" class="rules-list">
      <div class="loading">Loading rules...</div>
    </div>
  </div>
</section>

<script>
let allRules = [];
let selectedRules = new Set();
let currentCategory = '';
let currentSeverity = '';
let currentSearch = '';

document.addEventListener('DOMContentLoaded', () => {
  loadRules();
});

async function loadRules() {
  try {
    const response = await fetch(`/sites/<?= $siteId ?>/waf/rules`);
    const data = await response.json();

    if (data.success) {
      allRules = data.rules;
      renderRules();
    } else {
      showError('Failed to load rules: ' + (data.error || 'Unknown error'));
    }
  } catch (error) {
    showError('Error loading rules: ' + error.message);
  }
}

function filterRules() {
  currentCategory = document.getElementById('category-filter').value;
  currentSeverity = document.getElementById('severity-filter').value;
  currentSearch = document.getElementById('search-input').value.toLowerCase();
  renderRules();
}

function renderRules() {
  const container = document.getElementById('rules-list');
  const filtered = allRules.filter(rule => {
    const categoryMatch = !currentCategory || rule.category === currentCategory;
    const severityMatch = !currentSeverity || rule.severity === currentSeverity;
    const searchMatch = !currentSearch ||
      rule.id.toLowerCase().includes(currentSearch) ||
      rule.description.toLowerCase().includes(currentSearch) ||
      rule.tags.some(tag => tag.toLowerCase().includes(currentSearch));

    return categoryMatch && severityMatch && searchMatch;
  });

  if (filtered.length === 0) {
    container.innerHTML = '<div class="empty-state">No rules match your filters</div>';
    return;
  }

  // Group by category
  const grouped = {};
  filtered.forEach(rule => {
    if (!grouped[rule.category]) {
      grouped[rule.category] = [];
    }
    grouped[rule.category].push(rule);
  });

  let html = '';
  Object.keys(grouped).sort().forEach(category => {
    html += `<div class="rule-category">
      <h4 class="category-title">${escapeHtml(category)}</h4>
      <div class="rule-grid">`;

    grouped[category].forEach(rule => {
      const isSelected = selectedRules.has(rule.id);
      html += `
        <div class="rule-card ${isSelected ? 'selected' : ''}" onclick="toggleRule('${rule.id}')">
          <div class="rule-header">
            <input type="checkbox" ${isSelected ? 'checked' : ''} onclick="event.stopPropagation(); toggleRule('${rule.id}')">
            <code class="rule-id">${escapeHtml(rule.id)}</code>
            <span class="severity-badge severity-${rule.severity}">${escapeHtml(rule.severity)}</span>
          </div>
          <div class="rule-description">${escapeHtml(rule.description)}</div>
          <div class="rule-tags">${rule.tags.map(tag => `<span class="tag">${escapeHtml(tag)}</span>`).join('')}</div>
        </div>
      `;
    });

    html += `</div></div>`;
  });

  container.innerHTML = html;
}

function toggleRule(ruleId) {
  if (selectedRules.has(ruleId)) {
    selectedRules.delete(ruleId);
  } else {
    selectedRules.add(ruleId);
  }
  updateSelectedRules();
  renderRules();
}

function updateSelectedRules() {
  const container = document.getElementById('selected-rules');
  const count = document.getElementById('selected-count');
  const list = document.getElementById('selected-rules-list');

  count.textContent = selectedRules.size;

  if (selectedRules.size > 0) {
    container.style.display = 'block';
    const selectedArray = Array.from(selectedRules);
    list.innerHTML = selectedArray.map(id => {
      const rule = allRules.find(r => r.id === id);
      return `<span class="selected-rule-tag">${escapeHtml(id)} <button onclick="toggleRule('${id}')" class="remove-btn">×</button></span>`;
    }).join('');
  } else {
    container.style.display = 'none';
  }
}

function clearSelection() {
  selectedRules.clear();
  updateSelectedRules();
  renderRules();
}

async function createExclusion() {
  if (selectedRules.size === 0) {
    alert('Please select at least one rule');
    return;
  }

  const ruleIds = Array.from(selectedRules).join(', ');

  // Navigate back to WAF page with prefilled exclusion form
  window.location.href = `/sites/<?= $siteId ?>/waf?ex_rule_ids=${encodeURIComponent(ruleIds)}#exclusions`;
}

function showError(message) {
  document.getElementById('rules-list').innerHTML = `<div class="alert alert-danger">${escapeHtml(message)}</div>`;
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
</script>

<style>
.rule-browser-container {
  padding: 1rem;
}

.rule-filters {
  display: flex;
  gap: 1rem;
  margin-bottom: 1.5rem;
  flex-wrap: wrap;
}

.filter-group {
  flex: 1;
  min-width: 200px;
}

.selected-rules {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 1rem;
  margin-bottom: 1.5rem;
}

.selected-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 0.75rem;
}

.selected-header h4 {
  margin: 0;
}

.selected-actions {
  display: flex;
  gap: 0.5rem;
}

.selected-rules-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.selected-rule-tag {
  background: var(--primary-soft);
  color: var(--primary);
  padding: 0.25rem 0.5rem;
  border-radius: 4px;
  font-size: 0.875rem;
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
}

.remove-btn {
  background: none;
  border: none;
  color: inherit;
  cursor: pointer;
  font-size: 1rem;
  padding: 0;
  line-height: 1;
}

.rules-list {
  max-height: 600px;
  overflow-y: auto;
}

.rule-category {
  margin-bottom: 2rem;
}

.category-title {
  margin-bottom: 1rem;
  padding-bottom: 0.5rem;
  border-bottom: 2px solid var(--border);
}

.rule-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
  gap: 1rem;
}

.rule-card {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 1rem;
  cursor: pointer;
  transition: all 0.2s ease;
  background: var(--surface);
}

.rule-card:hover {
  border-color: var(--primary);
  box-shadow: var(--shadow);
}

.rule-card.selected {
  border-color: var(--primary);
  background: var(--primary-soft);
}

.rule-header {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin-bottom: 0.5rem;
}

.rule-id {
  font-weight: 600;
  color: var(--primary);
}

.severity-badge {
  margin-left: auto;
  padding: 0.125rem 0.5rem;
  border-radius: 4px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
}

.severity-critical {
  background: var(--danger-soft);
  color: var(--danger);
}

.severity-high {
  background: var(--warning-soft);
  color: var(--warning);
}

.severity-medium {
  background: var(--info-soft);
  color: var(--info);
}

.severity-low {
  background: var(--success-soft);
  color: var(--success);
}

.rule-description {
  font-size: 0.875rem;
  color: var(--text);
  margin-bottom: 0.5rem;
}

.rule-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
}

.tag {
  background: var(--surface-2);
  padding: 0.125rem 0.375rem;
  border-radius: 3px;
  font-size: 0.75rem;
  color: var(--muted);
}

.loading, .empty-state {
  text-align: center;
  padding: 3rem;
  color: var(--muted);
}
</style>

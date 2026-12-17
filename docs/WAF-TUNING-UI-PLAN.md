# WAF Tuning UI Implementation Plan

## Executive Summary

This plan outlines the implementation of a visual Web Application Firewall (WAF) tuning interface for ManageHost. The goal is to make WAF management more accessible, reduce false positives, and provide actionable insights based on actual traffic patterns.

## Current State Analysis

### Existing WAF Features
- **Mode Control:** Off, Detect, Block
- **Paranoia Level:** 1-4 (numeric selection)
- **Blocking Threshold:** 2-100 (numeric input)
- **Auto-ban:** Toggle for repeat offenders
- **Rule Exclusions:** Manual text input for rule IDs/ranges/tags with optional path/field scoping
- **Events Log:** Filterable by IP and rule ID
- **Statistics:** Overview of blocked/detected requests, top rules, top IPs
- **Additional Features:** PHP lock, code lock, probe monitor, egress allowlist

### Current UI Limitations
1. Exclusions require knowledge of OWASP CRS rule IDs (e.g., `942100`, `attack-sqli`)
2. No visual feedback on what a rule actually matches
3. No way to test a request against WAF rules before deployment
4. Threshold tuning is trial-and-error (no preview of impact)
5. No rule categorization or severity visualization
6. No recommendations based on traffic patterns
7. Manual correlation between events and needed exclusions

---

## Proposed Features

### Phase 1: Visual Rule Browser & Exclusion Builder

#### 1.1 Rule Catalog with Categories
**Goal:** Make rules discoverable without knowing IDs

**UI Components:**
- Categorized rule browser (SQL Injection, XSS, RCE, File Inclusion, etc.)
- Search/filter by rule ID, tag, description, severity
- Rule detail panel showing:
  - Rule ID and CRS tag
  - Description and example payloads
  - Paranoia level requirements
  - Severity score
  - Typical false positive scenarios

**Data Structure:**
```php
// panel/src/Waf/RuleCatalog.php
class RuleCatalog
{
    public const CATEGORIES = [
        'sqli' => ['name' => 'SQL Injection', 'icon' => 'database', 'severity' => 'critical'],
        'xss' => ['name' => 'Cross-Site Scripting', 'icon' => 'code', 'severity' => 'high'],
        'rce' => ['name' => 'Remote Code Execution', 'icon' => 'terminal', 'severity' => 'critical'],
        'file_inclusion' => ['name' => 'File Inclusion', 'icon' => 'file', 'severity' => 'high'],
        'php' => ['name' => 'PHP Injection', 'icon' => 'php', 'severity' => 'critical'],
        'session' => ['name' => 'Session Fixation', 'icon' => 'lock', 'severity' => 'medium'],
        'protocol' => ['name' => 'Protocol Violations', 'icon' => 'network', 'severity' => 'low'],
    ];

    // Map CRS rule IDs to metadata
    public static function getRuleInfo(string $ruleId): array;
    public static function getRulesByCategory(string $category): array;
    public static function searchRules(string $query): array;
}
```

**Database Migration:**
```sql
CREATE TABLE waf_rule_catalog (
    id VARCHAR(20) PRIMARY KEY,           -- e.g., '942100'
    tag VARCHAR(50),                      -- e.g., 'attack-sqli'
    category VARCHAR(50),                 -- e.g., 'sqli'
    severity ENUM('critical','high','medium','low'),
    description TEXT,
    example_payloads JSON,                -- ["' OR '1'='1", "UNION SELECT"]
    paranoia_min INT DEFAULT 1,
    paranoia_max INT DEFAULT 4,
    common_fp_scenarios JSON,             -- ["WordPress search with quotes", "JSON body"]
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_waf_catalog_tag ON waf_rule_catalog(tag);
CREATE INDEX idx_waf_catalog_category ON waf_rule_catalog(category);
```

**View:**
```php
// panel/views/sites/waf-rules.php
<div class="waf-rule-browser">
  <aside class="rule-categories">
    <button class="cat-btn active" data-cat="all">All Rules</button>
    <button class="cat-btn" data-cat="sqli">SQL Injection</button>
    <button class="cat-btn" data-cat="xss">XSS</button>
    <!-- ... -->
  </aside>
  <main class="rule-list">
    <input type="search" placeholder="Search rules by ID, tag, or description...">
    <div class="rule-cards">
      <div class="rule-card" data-rule="942100">
        <div class="rule-header">
          <code>942100</code>
          <span class="tag">attack-sqli</span>
          <span class="severity critical">Critical</span>
        </div>
        <p>Detects SQL injection patterns in request arguments</p>
        <div class="rule-details">
          <small>Paranoia: 1-4</small>
          <small>False positives: Quotes in search, JSON bodies</small>
        </div>
        <button class="btn-exclude">Add Exclusion</button>
      </div>
      <!-- ... -->
    </div>
  </main>
</div>
```

#### 1.2 Visual Exclusion Builder
**Goal:** Build exclusions without typing rule IDs

**UI Flow:**
1. User clicks "Add Exclusion" from rule card or events table
2. Modal opens with multi-step form:
   - **Step 1:** Select rules (with category filter, search, and rule preview)
   - **Step 2:** Scope to path (optional, with path autocomplete from recent events)
   - **Step 3:** Scope to field (optional, with field picker from request inspection)
   - **Step 4:** Add note and preview generated ModSecurity directive

**Enhanced Exclusion Form:**
```php
// panel/views/sites/waf-exclusion-modal.php
<div class="exclusion-builder">
  <div class="step-indicator">
    <div class="step active" data-step="1">Select Rules</div>
    <div class="step" data-step="2">Path Scope</div>
    <div class="step" data-step="3">Field Scope</div>
    <div class="step" data-step="4">Review</div>
  </div>

  <!-- Step 1: Rule Selection -->
  <div class="step-content active" data-step="1">
    <div class="rule-selector">
      <div class="selected-rules">
        <div class="rule-tag" data-rule="942100">
          <code>942100</code> SQL Injection
          <button class="remove">×</button>
        </div>
      </div>
      <div class="rule-browser-mini">
        <!-- Embedded rule browser for adding rules -->
      </div>
    </div>
  </div>

  <!-- Step 2: Path Scope -->
  <div class="step-content" data-step="2">
    <label class="check">
      <input type="checkbox" name="scope_path" checked>
      <span>Apply to specific path only</span>
    </label>
    <input type="text" name="path_prefix" placeholder="/api/upload"
           list="recent-paths">
    <datalist id="recent-paths">
      <option value="/api/upload">
      <option value="/wp-admin/admin-ajax.php">
      <!-- Populated from recent events -->
    </datalist>
    <div class="path-usage-stats">
      <small>This path triggered these rules 42 times in the last 7 days</small>
    </div>
  </div>

  <!-- Step 3: Field Scope -->
  <div class="step-content" data-step="3">
    <label class="check">
      <input type="checkbox" name="scope_field">
      <span>Apply to specific request field only</span>
    </label>
    <div class="field-picker">
      <select name="field_collection">
        <option value="">Whole request</option>
        <option value="ARGS">POST/GET arguments</option>
        <option value="ARGS_GET">GET arguments</option>
        <option value="ARGS_POST">POST arguments</option>
        <option value="REQUEST_COOKIES">Cookies</option>
        <option value="REQUEST_HEADERS">Headers</option>
        <option value="XML">XML body</option>
      </select>
      <input type="text" name="field_name" placeholder="e.g., body, user[bio]"
             list="recent-fields">
      <datalist id="recent-fields">
        <option value="body">
        <option value="content">
        <!-- Populated from recent events -->
      </datalist>
    </div>
  </div>

  <!-- Step 4: Review -->
  <div class="step-content" data-step="4">
    <div class="exclusion-preview">
      <h4>Generated Exclusion</h4>
      <pre class="code-block">
SecRule REQUEST_FILENAME "@beginsWith /api/upload"
      "id:11001,phase:1,pass,nolog,t:none,
       ctl:ruleRemoveTargetById=942100;ARGS:body"
      </pre>
    </div>
    <label class="field">
      <span>Note</span>
      <input type="text" name="note" placeholder="Why this exclusion is needed">
    </label>
  </div>
</div>
```

**Controller Updates:**
```php
// panel/src/Controllers/WafController.php
public function ruleCatalog(Request $request): Response
{
    $category = $request->string('category');
    $search = $request->string('search');
    $rules = \ManageHost\Waf\RuleCatalog::search($search, $category);
    return Response::json($rules);
}

public function exclusionPreview(Request $request): Response
{
    $site = Access::site((int) $request->param('id'));
    $rules = $request->input('rules', []);
    $path = $request->string('path');
    $field = $request->string('field');
    $preview = Waf::renderExclusionPreview($rules, $path, $field);
    return Response::json(['preview' => $preview]);
}
```

---

### Phase 2: Rule Testing Interface

#### 2.1 Request Simulator
**Goal:** Test requests against WAF rules before applying changes

**UI Components:**
- Request builder with method, URL, headers, body
- "Test" button that simulates WAF evaluation
- Results showing:
  - Which rules would match
  - Total anomaly score
  - Whether request would be blocked at current threshold
  - Suggested exclusions if blocked

**Data Flow:**
```
[UI] → POST /sites/{id}/waf/test
       → WafTester::simulate($request, $siteConfig)
       → Returns {matched_rules, score, blocked, suggestions}
```

**Implementation:**
```php
// panel/src/Waf/WafTester.php
class WafTester
{
    /**
     * Simulate WAF evaluation without actually running ModSecurity
     * Uses rule patterns and heuristics based on CRS documentation
     */
    public static function simulate(array $request, array $siteConfig): array
    {
        $matchedRules = [];
        $score = 0;

        // Extract request components
        $method = $request['method'];
        $uri = $request['uri'];
        $headers = $request['headers'];
        $body = $request['body'];
        $args = $request['args'] ?? [];

        // Check against rule patterns (simplified simulation)
        foreach (self::getRulePatterns() as $ruleId => $pattern) {
            if (self::matchesPattern($pattern, $uri, $args, $headers, $body)) {
                $ruleInfo = RuleCatalog::getRuleInfo($ruleId);
                if ($ruleInfo['paranoia_min'] <= $siteConfig['paranoia']) {
                    $matchedRules[] = [
                        'id' => $ruleId,
                        'tag' => $ruleInfo['tag'],
                        'severity' => $ruleInfo['severity'],
                        'score' => self::severityToScore($ruleInfo['severity']),
                    ];
                    $score += self::severityToScore($ruleInfo['severity']);
                }
            }
        }

        $blocked = $score >= $siteConfig['threshold'];

        // Generate suggestions based on matches
        $suggestions = [];
        if ($blocked) {
            $suggestions = self::generateSuggestions($matchedRules, $request);
        }

        return [
            'matched_rules' => $matchedRules,
            'total_score' => $score,
            'blocked' => $blocked,
            'threshold' => $siteConfig['threshold'],
            'suggestions' => $suggestions,
        ];
    }

    private static function getRulePatterns(): array
    {
        // Return regex patterns for CRS rules
        // This is a simplified version - full implementation would use
        // actual CRS rule files or a ModSecurity library
        return [
            '942100' => ['pattern' => '/(?i)\bunion\b.*\bselect\b/i', 'field' => 'args'],
            '941100' => ['pattern' => '/(?i)<script[^>]*>/i', 'field' => 'args'],
            // ... more rules
        ];
    }
}
```

**UI:**
```php
// panel/views/sites/waf-test.php
<section class="card">
  <header class="card-head"><h3><?= icon('flask') ?> Request Simulator</h3></header>
  <form id="waf-test-form" class="stack">
    <div class="grid-2">
      <label class="field">
        <span>Method</span>
        <select name="method">
          <option value="GET">GET</option>
          <option value="POST">POST</option>
          <option value="PUT">PUT</option>
          <option value="PATCH">PATCH</option>
          <option value="DELETE">DELETE</option>
        </select>
      </label>
      <label class="field">
        <span>Path</span>
        <input type="text" name="uri" placeholder="/api/users" value="/api/users">
      </label>
    </div>
    <label class="field">
      <span>Headers (one per line: Name: Value)</span>
      <textarea name="headers" rows="3" class="plain textarea-code"
                placeholder="Content-Type: application/json
Authorization: Bearer token"></textarea>
    </label>
    <label class="field">
      <span>Request Body</span>
      <textarea name="body" rows="5" class="plain textarea-code"
                placeholder='{"name": "test", "bio": "Sample with quote"}'></textarea>
    </label>
    <div class="grid-2">
      <label class="field">
        <span>Query Parameters (JSON)</span>
        <textarea name="args" rows="2" class="plain textarea-code"
                  placeholder='{"search": "test"}'></textarea>
      </label>
      <label class="field">
        <span>Test with Paranoia Level</span>
        <select name="test_paranoia">
          <option value="1">1 (few false positives)</option>
          <option value="2">2 (stricter)</option>
          <option value="3">3 (strict)</option>
          <option value="4">4 (very strict)</option>
        </select>
      </label>
    </div>
    <button type="submit" class="btn btn-primary">Test Request</button>
  </form>

  <div id="test-results" class="hidden">
    <div class="result-summary">
      <div class="stat-tile">
        <div class="stat-label">Status</div>
        <div class="stat-value" id="result-status">Blocked</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Score</div>
        <div class="stat-value" id="result-score">15</div>
        <div class="stat-sub">Threshold: 5</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Rules Matched</div>
        <div class="stat-value" id="result-matched">3</div>
      </div>
    </div>

    <h4>Matched Rules</h4>
    <div class="matched-rules" id="matched-rules-list">
      <!-- Populated by JS -->
    </div>

    <div id="suggestions" class="suggestions hidden">
      <h4>Suggested Exclusions</h4>
      <div class="suggestion-cards" id="suggestion-list">
        <!-- Populated by JS -->
      </div>
    </div>
  </div>
</section>
```

**Controller:**
```php
// panel/src/Controllers/WafController.php
public function testRequest(Request $request): Response
{
    $site = Access::site((int) $request->param('id'));
    $testRequest = [
        'method' => $request->string('method'),
        'uri' => $request->string('uri'),
        'headers' => self::parseHeaders($request->string('headers')),
        'body' => $request->string('body'),
        'args' => json_decode($request->string('args', '{}'), true) ?: [],
    ];
    $testParanoia = $request->int('test_paranoia', (int) $site['waf_paranoia']);

    $config = [
        'paranoia' => $testParanoia,
        'threshold' => (int) $site['waf_threshold'],
    ];

    $result = \ManageHost\Waf\WafTester::simulate($testRequest, $config);
    return Response::json($result);
}
```

---

### Phase 3: Interactive Threshold Tuning

#### 3.1 Threshold Impact Preview
**Goal:** See what would be blocked at different threshold levels

**UI Components:**
- Slider for threshold (2-100)
- Real-time chart showing blocked vs allowed requests at each level
- Heatmap of rules that would trigger at current threshold
- "Apply" button to save new threshold

**Data Analysis:**
```php
// panel/src/Waf/ThresholdAnalyzer.php
class ThresholdAnalyzer
{
    /**
     * Analyze historical events to show impact of different thresholds
     */
    public static function analyze(int $siteId, int $days = 7): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);

        // Get all events with their scores
        $events = Database::connection()->all(
            'SELECT rule_ids, anomaly_score, uri, action
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ?',
            [$siteId, $since]
        );

        // Build distribution of scores
        $scoreDistribution = [];
        foreach ($events as $event) {
            $score = (int) $event['anomaly_score'];
            $scoreDistribution[$score] = ($scoreDistribution[$score] ?? 0) + 1;
        }

        // Calculate what would be blocked at each threshold
        $impact = [];
        $totalRequests = array_sum($scoreDistribution);
        $cumulativeBlocked = 0;

        ksort($scoreDistribution);
        foreach ($scoreDistribution as $score => $count) {
            $cumulativeBlocked += $count;
            $impact[$score] = [
                'threshold' => $score,
                'blocked_count' => $cumulativeBlocked,
                'blocked_percent' => round($cumulativeBlocked / $totalRequests * 100, 2),
                'allowed_count' => $totalRequests - $cumulativeBlocked,
                'allowed_percent' => round(($totalRequests - $cumulativeBlocked) / $totalRequests * 100, 2),
            ];
        }

        // Get top rules contributing to high scores
        $highScoreEvents = array_filter($events, fn($e) => (int) $e['anomaly_score'] >= 10);
        $ruleContribution = [];
        foreach ($highScoreEvents as $event) {
            foreach (explode(',', (string) $event['rule_ids']) as $ruleId) {
                $ruleContribution[$ruleId] = ($ruleContribution[$ruleId] ?? 0) + 1;
            }
        }
        arsort($ruleContribution);

        return [
            'distribution' => $scoreDistribution,
            'impact' => $impact,
            'top_contributors' => array_slice($ruleContribution, 0, 10, true),
            'current_threshold' => (int) Database::connection()->scalar(
                'SELECT waf_threshold FROM sites WHERE id = ?', [$siteId]
            ),
        ];
    }
}
```

**UI:**
```php
// panel/views/sites/waf-threshold.php
<section class="card">
  <header class="card-head"><h3><?= icon('sliders') ?> Threshold Tuning</h3></header>
  <div class="threshold-tuner">
    <div class="slider-container">
      <label class="field">
        <span>Blocking Threshold: <strong id="threshold-value">5</strong></span>
        <input type="range" id="threshold-slider" min="2" max="100" value="5"
               data-current="<?= (int) $site['waf_threshold'] ?>">
      </label>
      <div class="threshold-presets">
        <button class="btn btn-sm" data-value="3">Very Strict (3)</button>
        <button class="btn btn-sm" data-value="5">Default (5)</button>
        <button class="btn btn-sm" data-value="10">Lenient (10)</button>
        <button class="btn btn-sm" data-value="20">Very Lenient (20)</button>
      </div>
    </div>

    <div class="impact-chart">
      <canvas id="threshold-impact-chart"></canvas>
    </div>

    <div class="impact-summary">
      <div class="stat-tile">
        <div class="stat-label">Would Block</div>
        <div class="stat-value" id="blocked-count">127</div>
        <div class="stat-sub" id="blocked-percent">2.3% of traffic</div>
      </div>
      <div class="stat-tile">
        <div class="stat-label">Would Allow</div>
        <div class="stat-value" id="allowed-count">5,423</div>
        <div class="stat-sub" id="allowed-percent">97.7% of traffic</div>
      </div>
    </div>

    <h4>Top Rules at High Scores</h4>
    <div class="rule-contributors">
      <?php foreach ($topContributors as $ruleId => $count): ?>
        <div class="contributor-row">
          <code><?= e($ruleId) ?></code>
          <div class="bar" style="width: <?= ($count / max($topContributors) * 100) ?>%"></div>
          <span><?= $count ?> events</span>
          <button class="btn-exclude btn-sm">Exclude</button>
        </div>
      <?php endforeach; ?>
    </div>

    <div class="actions">
      <button id="apply-threshold" class="btn btn-primary">Apply New Threshold</button>
      <button id="reset-threshold" class="btn">Reset to Current</button>
    </div>
  </div>
</section>
```

**JavaScript:**
```javascript
// panel/public/assets/waf-threshold.js
document.addEventListener('DOMContentLoaded', () => {
  const slider = document.getElementById('threshold-slider');
  const valueDisplay = document.getElementById('threshold-value');
  const impactData = <?= json_encode($thresholdAnalysis['impact']) ?>;

  function updateDisplay(threshold) {
    valueDisplay.textContent = threshold;
    const impact = impactData[threshold] || impactData[Math.max(...Object.keys(impactData).map(Number))];
    document.getElementById('blocked-count').textContent = impact.blocked_count;
    document.getElementById('blocked-percent').textContent = impact.blocked_percent + '% of traffic';
    document.getElementById('allowed-count').textContent = impact.allowed_count;
    document.getElementById('allowed-percent').textContent = impact.allowed_percent + '% of traffic';
    updateChart(threshold);
  }

  slider.addEventListener('input', (e) => {
    updateDisplay(parseInt(e.target.value));
  });

  document.querySelectorAll('.threshold-presets button').forEach(btn => {
    btn.addEventListener('click', () => {
      slider.value = btn.dataset.value;
      updateDisplay(parseInt(btn.dataset.value));
    });
  });

  document.getElementById('apply-threshold').addEventListener('click', () => {
    fetch(`/sites/<?= $id ?>/waf/threshold`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({threshold: slider.value})
    }).then(r => r.json()).then(data => {
      if (data.success) {
        window.location.reload();
      }
    });
  });
});
```

---

### Phase 4: Smart Recommendations

#### 4.1 Traffic-Based Exclusion Suggestions
**Goal:** Automatically suggest exclusions based on repeated false positive patterns

**Analysis Logic:**
```php
// panel/src/Waf/ExclusionRecommender.php
class ExclusionRecommender
{
    /**
     * Analyze WAF events to find patterns that might need exclusions
     */
    public static function recommend(int $siteId, int $days = 7): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);

        // Find rules that frequently trigger on specific paths
        $pathRulePatterns = Database::connection()->all(
            'SELECT
                SUBSTRING_INDEX(uri, "?", 1) as path,
                rule_ids,
                COUNT(*) as trigger_count,
                COUNT(DISTINCT client_ip) as unique_ips,
                MIN(occurred_at) as first_seen,
                MAX(occurred_at) as last_seen
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ? AND action = "blocked"
             GROUP BY path, rule_ids
             HAVING trigger_count >= 10
             ORDER BY trigger_count DESC
             LIMIT 50',
            [$siteId, $since]
        );

        $recommendations = [];

        foreach ($pathRulePatterns as $pattern) {
            $rules = explode(',', (string) $pattern['rule_ids']);

            // Check if this looks like a false positive pattern
            foreach ($rules as $ruleId) {
                $ruleInfo = RuleCatalog::getRuleInfo($ruleId);
                if (!$ruleInfo) continue;

                // High frequency from diverse IPs suggests false positive
                if ($pattern['unique_ips'] >= 5 && $pattern['trigger_count'] >= 20) {
                    // Check if path looks like an API endpoint or legitimate form
                    if (self::isLikelyLegitimatePath((string) $pattern['path'])) {
                        $recommendations[] = [
                            'type' => 'path_exclusion',
                            'rule_id' => $ruleId,
                            'rule_tag' => $ruleInfo['tag'],
                            'path' => (string) $pattern['path'],
                            'confidence' => self::calculateConfidence($pattern),
                            'evidence' => [
                                'trigger_count' => (int) $pattern['trigger_count'],
                                'unique_ips' => (int) $pattern['unique_ips'],
                                'first_seen' => $pattern['first_seen'],
                                'last_seen' => $pattern['last_seen'],
                            ],
                            'suggested_exclusion' => [
                                'rule_ids' => $ruleId,
                                'path_prefix' => (string) $pattern['path'],
                                'reason' => "High frequency ({$pattern['trigger_count']} triggers) from diverse IPs ({$pattern['unique_ips']}) on legitimate endpoint",
                            ],
                        ];
                    }
                }
            }
        }

        // Find field-specific patterns
        $fieldPatterns = Database::connection()->all(
            'SELECT
                rule_ids,
                JSON_EXTRACT(messages, "$[*].field") as fields,
                COUNT(*) as trigger_count
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ? AND action = "blocked"
             GROUP BY rule_ids, fields
             HAVING trigger_count >= 15
             ORDER BY trigger_count DESC
             LIMIT 30',
            [$siteId, $since]
        );

        // ... similar analysis for field patterns

        return array_slice($recommendations, 0, 10);
    }

    private static function isLikelyLegitimatePath(string $path): bool
    {
        // Check if path looks like an API endpoint, admin panel, etc.
        $legitimatePatterns = [
            '/api/',
            '/wp-admin/admin-ajax.php',
            '/graphql',
            '/webhook',
            '/upload',
        ];

        foreach ($legitimatePatterns as $pattern) {
            if (str_starts_with($path, $pattern)) {
                return true;
            }
        }

        return false;
    }

    private static function calculateConfidence(array $pattern): float
    {
        // Higher confidence with more unique IPs and sustained traffic
        $ipScore = min(1.0, (int) $pattern['unique_ips'] / 10);
        $frequencyScore = min(1.0, (int) $pattern['trigger_count'] / 50);

        return round(($ipScore + $frequencyScore) / 2, 2);
    }
}
```

**UI for Recommendations:**
```php
// panel/views/sites/waf-recommendations.php
<section class="card" id="recommendations">
  <header class="card-head">
    <h3><?= icon('lightbulb') ?> Smart Recommendations</h3>
    <span class="muted small">Based on last 7 days of traffic</span>
  </header>

  <?php if ($recommendations): ?>
    <div class="recommendation-list">
      <?php foreach ($recommendations as $rec): ?>
        <div class="recommendation-card" data-confidence="<?= $rec['confidence'] ?>">
          <div class="rec-header">
            <span class="rec-type"><?= e(ucwords(str_replace('_', ' ', $rec['type']))) ?></span>
            <span class="confidence">
              Confidence: <?= ($rec['confidence'] * 100) ?>%
            </span>
          </div>
          <div class="rec-content">
            <p><strong>Rule:</strong> <code><?= e($rec['rule_id']) ?></code>
               (<?= e($rec['rule_tag']) ?>)</p>
            <?php if ($rec['type'] === 'path_exclusion'): ?>
              <p><strong>Path:</strong> <code><?= e($rec['path']) ?></code></p>
            <?php endif; ?>
            <p class="rec-reason"><?= e($rec['suggested_exclusion']['reason']) ?></p>
            <div class="rec-evidence">
              <small>
                <?= $rec['evidence']['trigger_count'] ?> triggers from
                <?= $rec['evidence']['unique_ips'] ?> unique IPs
                between <?= time_ago($rec['evidence']['first_seen']) ?> and
                <?= time_ago($rec['evidence']['last_seen']) ?>
              </small>
            </div>
          </div>
          <div class="rec-actions">
            <button class="btn btn-sm btn-primary apply-rec"
                    data-exclusion="<?= htmlspecialchars(json_encode($rec['suggested_exclusion'])) ?>">
              Apply Exclusion
            </button>
            <button class="btn btn-sm dismiss-rec">Dismiss</button>
            <button class="btn btn-sm view-events">View Events</button>
          </div>
        </div>
      <?php endforeach; ?>
    </div>
  <?php else: ?>
    <div class="empty">
      <p>No recommendations yet. The system analyzes traffic patterns and suggests exclusions when it detects likely false positives.</p>
    </div>
  <?php endif; ?>
</section>
```

---

### Phase 5: Enhanced Events Visualization

#### 5.1 Events Heatmap
**Goal:** Visual representation of rule matches across paths and time

**UI Components:**
- Heatmap showing rule density by path
- Timeline view of rule matches over time
- Drill-down into specific time ranges

**Data Query:**
```php
// panel/src/Waf/EventsAnalyzer.php
class EventsAnalyzer
{
    public static function getHeatmapData(int $siteId, int $days = 7): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - $days * 86400);

        // Group events by path and rule
        $data = Database::connection()->all(
            'SELECT
                SUBSTRING_INDEX(uri, "?", 1) as path,
                rule_ids,
                DATE(occurred_at) as day,
                COUNT(*) as count
             FROM waf_events
             WHERE site_id = ? AND occurred_at >= ?
             GROUP BY path, rule_ids, day
             ORDER BY day DESC, count DESC',
            [$siteId, $since]
        );

        // Build matrix for heatmap
        $heatmap = [];
        $paths = [];
        $rules = [];
        $days_list = [];

        foreach ($data as $row) {
            $path = (string) $row['path'];
            $ruleIds = explode(',', (string) $row['rule_ids']);
            $day = $row['day'];

            $paths[$path] = true;
            $days_list[$day] = true;

            foreach ($ruleIds as $ruleId) {
                $rules[$ruleId] = true;
                $heatmap[$path][$ruleId][$day] = ($heatmap[$path][$ruleId][$day] ?? 0) + (int) $row['count'];
            }
        }

        return [
            'heatmap' => $heatmap,
            'paths' => array_keys($paths),
            'rules' => array_keys($rules),
            'days' => array_keys($days_list),
        ];
    }
}
```

**UI:**
```php
// panel/views/sites/waf-heatmap.php
<section class="card">
  <header class="card-head">
    <h3><?= icon('grid') ?> Events Heatmap</h3>
    <div class="heatmap-controls">
      <select id="heatmap-period">
        <option value="7">Last 7 days</option>
        <option value="30">Last 30 days</option>
      </select>
    </div>
  </header>
  <div class="heatmap-container">
    <div class="heatmap-legend">
      <span class="legend-item"><span class="color" style="background: #fff3cd"></span> Low</span>
      <span class="legend-item"><span class="color" style="background: #ffc107"></span> Medium</span>
      <span class="legend-item"><span class="color" style="background: #fd7e14"></span> High</span>
      <span class="legend-item"><span class="color" style="background: #dc3545"></span> Critical</span>
    </div>
    <div id="waf-heatmap"></div>
  </div>
</section>
```

---

## Database Schema Changes

```sql
-- WAF rule catalog
CREATE TABLE waf_rule_catalog (
    id VARCHAR(20) PRIMARY KEY,
    tag VARCHAR(50) NOT NULL,
    category VARCHAR(50) NOT NULL,
    severity ENUM('critical','high','medium','low') NOT NULL,
    description TEXT,
    example_payloads JSON,
    paranoia_min INT DEFAULT 1,
    paranoia_max INT DEFAULT 4,
    common_fp_scenarios JSON,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_tag (tag),
    INDEX idx_category (category)
);

-- Store exclusion recommendations
CREATE TABLE waf_recommendations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    site_id INT NOT NULL,
    recommendation_type ENUM('path_exclusion','field_exclusion','threshold') NOT NULL,
    rule_id VARCHAR(20),
    path_prefix VARCHAR(255),
    field_target VARCHAR(128),
    confidence DECIMAL(3,2),
    evidence JSON,
    status ENUM('pending','applied','dismissed') DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE,
    INDEX idx_site_status (site_id, status)
);

-- Store WAF test results for audit
CREATE TABLE waf_tests (
    id INT AUTO_INCREMENT PRIMARY KEY,
    site_id INT NOT NULL,
    tested_by INT NOT NULL,
    request_data JSON NOT NULL,
    result JSON NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE,
    FOREIGN KEY (tested_by) REFERENCES users(id),
    INDEX idx_site (site_id),
    INDEX idx_tested_by (tested_by)
);
```

---

## Implementation Roadmap

### Sprint 1: Foundation (Week 1-2)
- [ ] Create `waf_rule_catalog` table and seed with CRS rule data
- [ ] Implement `RuleCatalog` class with rule metadata
- [ ] Add rule catalog API endpoint
- [ ] Build rule browser UI (Phase 1.1)

### Sprint 2: Exclusion Builder (Week 3-4)
- [ ] Implement visual exclusion builder modal
- [ ] Add path/field autocomplete from events
- [ ] Create exclusion preview endpoint
- [ ] Integrate with existing exclusion flow (Phase 1.2)

### Sprint 3: Request Simulator (Week 5-6)
- [ ] Implement `WafTester` with rule pattern matching
- [ ] Build request simulator UI
- [ ] Add test results visualization
- [ ] Implement suggestion generation from test results (Phase 2)

### Sprint 4: Threshold Tuning (Week 7-8)
- [ ] Implement `ThresholdAnalyzer` for historical analysis
- [ ] Build threshold slider with impact preview
- [ ] Add impact chart using Chart.js or similar
- [ ] Implement rule contribution visualization (Phase 3)

### Sprint 5: Smart Recommendations (Week 9-10)
- [ ] Implement `ExclusionRecommender` with pattern analysis
- [ ] Build recommendations UI with confidence scores
- [ ] Add one-click apply for recommendations
- [ ] Implement recommendation dismissal tracking (Phase 4)

### Sprint 6: Events Visualization (Week 11-12)
- [ ] Implement `EventsAnalyzer` for heatmap data
- [ ] Build heatmap visualization using D3.js or similar
- [ ] Add timeline view for events
- [ ] Implement drill-down functionality (Phase 5)

---

## Technical Considerations

### Performance
- Rule catalog data should be cached (APCu or Redis)
- Threshold analysis aggregates large datasets - consider pre-computation
- Events heatmap queries should be optimized with proper indexes
- Consider materialized views for complex aggregations

### Security
- Request simulator should not actually execute code
- Test results should be logged for audit
- Recommendation system should have confidence thresholds
- All exclusion changes should be logged in audit trail

### CRS Rule Data
- Initial seed data can be sourced from OWASP CRS documentation
- Consider automated updates when CRS version changes
- Rule metadata should be versioned alongside CRS version

### Testing
- Unit tests for rule pattern matching
- Integration tests for recommendation logic
- UI tests for exclusion builder flow
- Performance tests for threshold analysis

---

## Future Enhancements

### Machine Learning Integration
- Train model on false positive patterns
- Predictive recommendations based on traffic trends
- Anomaly detection for unusual rule spikes

### A/B Testing for Thresholds
- Test different thresholds on staging sites
- Compare false positive vs true positive rates
- Recommend optimal threshold per site

### Community Rules
- Share custom exclusion patterns between sites
- Community-curated rule exclusions for popular apps
- Vote on rule effectiveness

### Integration with Cloudflare WAF
- Sync ModSecurity exclusions with Cloudflare WAF rules
- Unified view of edge and origin WAF events
- Correlate edge blocks with origin blocks

---

## Success Metrics

- **Reduction in false positive exclusions time:** From ~15 minutes to ~2 minutes per exclusion
- **Increase in WAF adoption:** More sites enabling block mode
- **Reduction in support tickets:** Fewer WAF-related issues
- **User satisfaction:** Survey score for WAF usability
- **Rule coverage:** Percentage of rules with catalog metadata

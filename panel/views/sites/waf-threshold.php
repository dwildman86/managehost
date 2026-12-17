<?php
/**
 * WAF Threshold Tuning Interface
 * Interactive slider with impact preview
 */

use ManageHost\Waf\ThresholdAnalyzer;

$siteId = (int) $site['id'];
$analysis = ThresholdAnalyzer::analyze($siteId, 7);
$impact = $analysis['impact_by_threshold'];
$currentThreshold = (int) $site['waf_threshold'];
?>

<section class="card" id="threshold-tuning">
    <header class="card-head">
        <h3><?= icon('sliders') ?> Threshold Tuning</h3>
        <span class="muted small">Last 7 days of traffic analysis</span>
    </header>

    <?php if ($user['role'] === 'admin'): ?>
        <div class="threshold-tuner">
            <div class="slider-container">
                <label class="field">
                    <span>Blocking Threshold: <strong id="threshold-value"><?= $currentThreshold ?></strong></span>
                    <input type="range" id="threshold-slider" min="2" max="100"
                           value="<?= $currentThreshold ?>"
                           data-current="<?= $currentThreshold ?>">
                    <div class="threshold-labels">
                        <span>2 (Very Strict)</span>
                        <span>50</span>
                        <span>100 (Very Lenient)</span>
                    </div>
                </label>

                <div class="threshold-presets">
                    <button class="btn btn-sm" data-value="3">Very Strict (3)</button>
                    <button class="btn btn-sm" data-value="5">Default (5)</button>
                    <button class="btn btn-sm" data-value="10">Lenient (10)</button>
                    <button class="btn btn-sm" data-value="20">Very Lenient (20)</button>
                </div>
            </div>

            <div class="impact-chart">
                <canvas id="threshold-impact-chart" width="600" height="200"></canvas>
            </div>

            <div class="impact-summary">
                <div class="stat-tile">
                    <div class="stat-label">Would Block</div>
                    <div class="stat-value" id="blocked-count">-</div>
                    <div class="stat-sub" id="blocked-percent">- of traffic</div>
                </div>
                <div class="stat-tile">
                    <div class="stat-label">Would Allow</div>
                    <div class="stat-value" id="allowed-count">-</div>
                    <div class="stat-sub" id="allowed-percent">- of traffic</div>
                </div>
                <div class="stat-tile">
                    <div class="stat-label">Total Events</div>
                    <div class="stat-value"><?= number_format($analysis['total_events']) ?></div>
                    <div class="stat-sub">of <?= number_format($analysis['total_requests']) ?> requests</div>
                </div>
            </div>

            <?php if (!empty($analysis['top_contributors'])): ?>
                <div class="mt">
                    <h4>Top Rules at High Scores</h4>
                    <p class="muted small">Rules contributing most to high anomaly scores</p>
                    <div class="rule-contributors">
                        <?php
                        $ruleInfo = ThresholdAnalyzer::getRuleInfo(array_keys($analysis['top_contributors']));
                        $maxCount = max($analysis['top_contributors']);
                        foreach ($analysis['top_contributors'] as $ruleId => $count):
                            $rule = $ruleInfo[$ruleId] ?? null;
                            $percent = ($count / $maxCount) * 100;
                        ?>
                            <div class="contributor-row">
                                <div class="contributor-info">
                                    <code><?= e($ruleId) ?></code>
                                    <?php if ($rule): ?>
                                        <span class="muted small"><?= e($rule['description']) ?></span>
                                    <?php endif; ?>
                                </div>
                                <div class="contributor-bar">
                                    <div class="bar" style="width: <?= $percent ?>%"></div>
                                </div>
                                <div class="contributor-count"><?= number_format($count) ?> events</div>
                                <button class="btn btn-sm btn-exclude" data-rule="<?= e($ruleId) ?>">Exclude</button>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            <?php endif; ?>

            <div class="threshold-actions mt">
                <button id="apply-threshold" class="btn btn-primary">Apply New Threshold</button>
                <button id="reset-threshold" class="btn">Reset to Current</button>
                <span id="threshold-status" class="muted small"></span>
            </div>
        </div>
    <?php else: ?>
        <div class="stat-tiles">
            <div class="stat-tile">
                <div class="stat-label">Current Threshold</div>
                <div class="stat-value"><?= $currentThreshold ?></div>
            </div>
            <div class="stat-tile">
                <div class="stat-label">Total Events (7 days)</div>
                <div class="stat-value"><?= number_format($analysis['total_events']) ?></div>
            </div>
            <div class="stat-tile">
                <div class="stat-label">Total Requests (7 days)</div>
                <div class="stat-value"><?= number_format($analysis['total_requests']) ?></div>
            </div>
        </div>
        <p class="muted mt">Threshold tuning is available to administrators only.</p>
    <?php endif; ?>
</section>

<script>
const impactData = <?= json_encode($impact) ?>;
const currentThreshold = <?= $currentThreshold ?>;
const siteId = <?= $siteId ?>;

// Initialize slider
const slider = document.getElementById('threshold-slider');
const valueDisplay = document.getElementById('threshold-value');

function updateDisplay(threshold) {
    valueDisplay.textContent = threshold;

    // Find closest threshold in impact data
    const thresholds = Object.keys(impactData).map(Number).sort((a, b) => a - b);
    let closestThreshold = thresholds[0];
    let minDiff = Math.abs(threshold - closestThreshold);

    for (const t of thresholds) {
        const diff = Math.abs(threshold - t);
        if (diff < minDiff) {
            minDiff = diff;
            closestThreshold = t;
        }
    }

    const impact = impactData[closestThreshold];
    if (impact) {
        document.getElementById('blocked-count').textContent = impact.blocked_count.toLocaleString();
        document.getElementById('blocked-percent').textContent = impact.blocked_percent + '% of events';
        document.getElementById('allowed-count').textContent = impact.allowed_count.toLocaleString();
        document.getElementById('allowed-percent').textContent = impact.allowed_percent + '% of events';
    }

    updateChart(threshold);
}

function updateChart(threshold) {
    const canvas = document.getElementById('threshold-impact-chart');
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    const thresholds = Object.keys(impactData).map(Number).sort((a, b) => a - b);
    const maxBlocked = Math.max(...thresholds.map(t => impactData[t].blocked_count));

    // Clear canvas
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // Draw bars
    const barWidth = canvas.width / thresholds.length;
    const barHeight = canvas.height - 40;

    thresholds.forEach((t, index) => {
        const impact = impactData[t];
        const height = (impact.blocked_count / maxBlocked) * barHeight;
        const x = index * barWidth + barWidth * 0.1;
        const y = canvas.height - 20 - height;

        // Color based on whether threshold is current or selected
        ctx.fillStyle = t === currentThreshold ? '#007bff' : (t === parseInt(slider.value) ? '#28a745' : '#dee2e6');
        ctx.fillRect(x, y, barWidth * 0.8, height);

        // Draw threshold label
        ctx.fillStyle = '#6c757d';
        ctx.font = '10px sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(t.toString(), x + barWidth * 0.4, canvas.height - 5);
    });

    // Draw current threshold line
    const currentIndex = thresholds.indexOf(currentThreshold);
    if (currentIndex >= 0) {
        const x = currentIndex * barWidth + barWidth * 0.5;
        ctx.strokeStyle = '#007bff';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, canvas.height - 20);
        ctx.stroke();
    }
}

// Event listeners
slider.addEventListener('input', (e) => {
    updateDisplay(parseInt(e.target.value));
});

document.querySelectorAll('.threshold-presets button').forEach(btn => {
    btn.addEventListener('click', () => {
        slider.value = btn.dataset.value;
        updateDisplay(parseInt(btn.dataset.value));
    });
});

document.getElementById('apply-threshold').addEventListener('click', async () => {
    const newThreshold = parseInt(slider.value);
    const statusEl = document.getElementById('threshold-status');

    if (newThreshold === currentThreshold) {
        statusEl.textContent = 'Threshold unchanged';
        return;
    }

    if (!confirm(`Apply threshold ${newThreshold}? This will affect all WAF blocking for this site.`)) {
        return;
    }

    try {
        const csrfToken = document.querySelector('input[name="_csrf"]').value;
        const response = await fetch(`/sites/${siteId}/waf/threshold`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': csrfToken
            },
            body: JSON.stringify({ threshold: newThreshold })
        });

        const data = await response.json();

        if (data.success) {
            statusEl.textContent = 'Threshold updated successfully';
            statusEl.style.color = 'var(--success)';
            setTimeout(() => window.location.reload(), 1500);
        } else {
            statusEl.textContent = 'Error: ' + (data.error || 'Unknown error');
            statusEl.style.color = 'var(--danger)';
        }
    } catch (error) {
        statusEl.textContent = 'Error: ' + error.message;
        statusEl.style.color = 'var(--danger)';
    }
});

document.getElementById('reset-threshold').addEventListener('click', () => {
    slider.value = currentThreshold;
    updateDisplay(currentThreshold);
});

// Exclude rule buttons
document.querySelectorAll('.btn-exclude').forEach(btn => {
    btn.addEventListener('click', () => {
        const ruleId = btn.dataset.rule;
        const rulesInput = document.getElementById('exclusion-rules');
        if (rulesInput) {
            rulesInput.value = ruleId;
            document.getElementById('exclusions').scrollIntoView({ behavior: 'smooth' });
        }
    });
});

// Initialize
updateDisplay(currentThreshold);
updateChart(currentThreshold);
</script>

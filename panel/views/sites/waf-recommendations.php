<?php
/**
 * WAF Exclusion Recommendations
 * Smart suggestions based on traffic analysis
 */

use ManageHost\Waf\ExclusionRecommender;

$recommendations = ExclusionRecommender::getPending((int) $site['id']);
?>

<section class="card" id="recommendations">
    <header class="card-head">
        <h3><?= icon('lightbulb') ?> Smart Recommendations</h3>
        <div class="card-actions">
            <button class="btn btn-sm" onclick="refreshRecommendations()">Refresh Analysis</button>
            <span class="muted small">Based on traffic patterns</span>
        </div>
    </header>

    <?php if (!empty($recommendations)): ?>
        <div class="recommendation-list">
            <?php foreach ($recommendations as $rec): ?>
                <div class="recommendation-card" data-rec-id="<?= (int) $rec['id'] ?>">
                    <div class="rec-header">
                        <div class="rec-type">
                            <span class="badge"><?= e(ucwords(str_replace('_', ' ', $rec['recommendation_type']))) ?></span>
                            <span class="confidence">
                                <?= round((float) $rec['confidence'] * 100) ?>% confidence
                            </span>
                        </div>
                        <div class="rec-actions">
                            <button class="btn btn-sm btn-primary apply-rec"
                                    data-rec="<?= (int) $rec['id'] ?>">
                                Apply
                            </button>
                            <button class="btn btn-sm dismiss-rec"
                                    data-rec="<?= (int) $rec['id'] ?>">
                                Dismiss
                            </button>
                        </div>
                    </div>

                    <div class="rec-content">
                        <?php if ($rec['rule_id']): ?>
                            <p><strong>Rule:</strong> <code><?= e($rec['rule_id']) ?></code>
                               <?php if ($rec['rule_tag']): ?>
                                   (<code><?= e($rec['rule_tag']) ?></code>)
                               <?php endif; ?>
                            </p>
                        <?php endif; ?>

                        <?php if ($rec['path_prefix']): ?>
                            <p><strong>Path:</strong> <code><?= e($rec['path_prefix']) ?></code></p>
                        <?php endif; ?>

                        <?php if ($rec['field_target']): ?>
                            <p><strong>Field:</strong> <code><?= e($rec['field_target']) ?></code></p>
                        <?php endif; ?>

                        <?php if ($rec['recommendation_type'] === 'threshold'): ?>
                            <p><strong>Current Threshold:</strong> <?= (int) ($rec['suggested_exclusion']['current_threshold'] ?? 0) ?></p>
                            <p><strong>Suggested Threshold:</strong> <?= (int) ($rec['suggested_exclusion']['suggested_threshold'] ?? 0) ?></p>
                        <?php endif; ?>

                        <p class="rec-reason"><?= e($rec['suggested_exclusion']['reason'] ?? 'Based on traffic analysis') ?></p>
                    </div>

                    <?php if (!empty($rec['evidence'])): ?>
                        <div class="rec-evidence">
                            <small class="muted">
                                <?php if (isset($rec['evidence']['trigger_count'])): ?>
                                    <?= (int) $rec['evidence']['trigger_count'] ?> triggers from
                                    <?= (int) $rec['evidence']['unique_ips'] ?> unique IPs
                                <?php endif; ?>
                                <?php if (isset($rec['evidence']['first_seen'])): ?>
                                    between <?= time_ago($rec['evidence']['first_seen']) ?> and
                                    <?= time_ago($rec['evidence']['last_seen']) ?>
                                <?php endif; ?>
                            </small>
                        </div>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>
    <?php else: ?>
        <div class="empty">
            <p>No recommendations yet.</p>
            <p class="muted small">The system analyzes WAF events to detect likely false positives and suggests exclusions. Recommendations appear when patterns are detected.</p>
        </div>
    <?php endif; ?>
</section>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const siteId = <?= (int) $site['id'] ?>;

    // Apply recommendation
    document.querySelectorAll('.apply-rec').forEach(btn => {
        btn.addEventListener('click', async () => {
            const recId = btn.dataset.rec;
            if (!confirm('Apply this recommendation? This will modify your WAF exclusions.')) {
                return;
            }

            try {
                const csrfToken = document.querySelector('input[name="_csrf"]').value;
                const response = await fetch(`/sites/${siteId}/waf/recommendations/${recId}/apply`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-TOKEN': csrfToken
                    }
                });

                const data = await response.json();

                if (data.success) {
                    btn.closest('.recommendation-card').style.opacity = '0.5';
                    btn.disabled = true;
                    btn.textContent = 'Applied';
                    setTimeout(() => window.location.reload(), 1000);
                } else {
                    alert('Error: ' + (data.error || 'Unknown error'));
                }
            } catch (error) {
                alert('Error: ' + error.message);
            }
        });
    });

    // Dismiss recommendation
    document.querySelectorAll('.dismiss-rec').forEach(btn => {
        btn.addEventListener('click', async () => {
            const recId = btn.dataset.rec;

            try {
                const csrfToken = document.querySelector('input[name="_csrf"]').value;
                const response = await fetch(`/sites/${siteId}/waf/recommendations/${recId}/dismiss`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-TOKEN': csrfToken
                    }
                });

                const data = await response.json();

                if (data.success) {
                    btn.closest('.recommendation-card').style.display = 'none';
                } else {
                    alert('Error: ' + (data.error || 'Unknown error'));
                }
            } catch (error) {
                alert('Error: ' + error.message);
            }
        });
    });

    // Refresh recommendations
    window.refreshRecommendations = async () => {
        try {
            const response = await fetch(`/sites/${siteId}/waf/recommendations`);
            const data = await response.json();

            if (data.recommendations && data.recommendations.length > 0) {
                window.location.reload();
            } else {
                alert('No new recommendations found. Analysis may take time to detect patterns.');
            }
        } catch (error) {
            alert('Error refreshing recommendations: ' + error.message);
        }
    };
});
</script>

<style>
.recommendation-list {
    display: grid;
    gap: 1rem;
}

.recommendation-card {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 1rem;
    background: var(--bg-secondary);
    transition: opacity 0.3s ease;
}

.rec-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.75rem;
}

.rec-type {
    display: flex;
    align-items: center;
    gap: 0.5rem;
}

.badge {
    background: var(--primary-light);
    color: var(--primary);
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
}

.confidence {
    background: var(--success-light);
    color: var(--success);
    padding: 0.125rem 0.5rem;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: 600;
}

.rec-actions {
    display: flex;
    gap: 0.5rem;
}

.rec-content {
    margin-bottom: 0.75rem;
}

.rec-content p {
    margin: 0.25rem 0;
}

.rec-content code {
    background: var(--bg-primary);
    padding: 0.125rem 0.25rem;
    border-radius: 3px;
    font-size: 0.875rem;
}

.rec-reason {
    color: var(--text-secondary);
    font-size: 0.875rem;
    margin-top: 0.5rem;
    font-style: italic;
}

.rec-evidence {
    border-top: 1px solid var(--border);
    padding-top: 0.5rem;
    margin-top: 0.5rem;
}
</style>

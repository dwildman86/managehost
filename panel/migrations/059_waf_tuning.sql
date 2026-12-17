-- WAF Tuning UI: Rule catalog, recommendations, and test results
-- Version: 0.50.0

-- Rule catalog for browser and exclusion builder
CREATE TABLE waf_rule_catalog (
    id VARCHAR(20) PRIMARY KEY,
    tag VARCHAR(50) NOT NULL,
    category VARCHAR(50) NOT NULL,
    severity ENUM('critical','high','medium','low') NOT NULL,
    description TEXT,
    example_payloads JSON,
    paranoia_min TINYINT UNSIGNED NOT NULL DEFAULT 1,
    paranoia_max TINYINT UNSIGNED NOT NULL DEFAULT 4,
    common_fp_scenarios JSON,
    crs_version VARCHAR(20),
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_waf_catalog_tag (tag),
    INDEX idx_waf_catalog_category (category),
    INDEX idx_waf_catalog_severity (severity)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Store exclusion recommendations with confidence scoring
CREATE TABLE waf_recommendations (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id INT UNSIGNED NOT NULL,
    recommendation_type ENUM('path_exclusion','field_exclusion','threshold','paranoia') NOT NULL,
    rule_id VARCHAR(20),
    rule_tag VARCHAR(50),
    path_prefix VARCHAR(255),
    field_target VARCHAR(128),
    confidence DECIMAL(3,2) NOT NULL,
    evidence JSON,
    suggested_exclusion JSON,
    status ENUM('pending','applied','dismissed','expired') DEFAULT 'pending',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE,
    INDEX idx_waf_recs_site_status (site_id, status),
    INDEX idx_waf_recs_confidence (confidence DESC),
    INDEX idx_waf_recs_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Audit log for WAF request simulations
CREATE TABLE waf_tests (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    site_id INT UNSIGNED NOT NULL,
    tested_by INT UNSIGNED NOT NULL,
    request_data JSON NOT NULL,
    result JSON NOT NULL,
    test_paranoia TINYINT UNSIGNED NOT NULL,
    created_at DATETIME NOT NULL,
    FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE,
    FOREIGN KEY (tested_by) REFERENCES users (id) ON DELETE CASCADE,
    INDEX idx_waf_tests_site (site_id, created_at),
    INDEX idx_waf_tests_user (tested_by, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Cache for threshold analysis results (pre-computed aggregates)
CREATE TABLE waf_threshold_cache (
    site_id INT UNSIGNED NOT NULL,
    analysis_date DATE NOT NULL,
    score_distribution JSON NOT NULL,
    impact_by_threshold JSON NOT NULL,
    top_contributors JSON NOT NULL,
    total_events INT UNSIGNED NOT NULL,
    total_requests INT UNSIGNED NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (site_id, analysis_date),
    FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

# WAF Tuning UI Documentation

## Overview

The WAF Tuning UI (version 0.50.0) provides advanced tools for managing and optimizing the Web Application Firewall. These features help administrators reduce false positives, tune security levels based on actual traffic patterns, and make informed decisions about WAF configuration.

## Features

### 1. Visual Rule Browser

**Purpose:** Browse and select OWASP Core Rule Set (CRS) rules without memorizing rule IDs.

**How to Use:**
1. Navigate to a site's Firewall tab
2. In the Exclusions section, click "Browse Rules" next to the rule IDs input
3. Browse rules by category (SQL Injection, XSS, RCE, etc.) or search by ID/description
4. Filter by severity level (Critical, High, Medium, Low)
5. Select rules you want to exclude
6. Click "Add Selected Rules" to populate the exclusion form

**Categories:**
- **SQL Injection (sqli)**: Database injection attacks
- **Cross-Site Scripting (xss)**: JavaScript injection attacks
- **Remote Code Execution (rce)**: Command injection attacks
- **PHP Injection (php)**: PHP code injection attacks
- **File Inclusion (file_inclusion)**: Local/remote file inclusion
- **Protocol Violations (protocol)**: HTTP protocol attacks
- **Session Management (session)**: Session fixation and hijacking
- **Scanning & Recon (scanning)**: Vulnerability scanners and probes
- **Miscellaneous (misc)**: Other attack patterns

**Security:**
- All rule data is validated and sanitized
- SQL injection prevention through parameterized queries
- XSS protection through output escaping
- Admin-only access

### 2. Request Simulator

**Purpose:** Test requests against WAF rules without affecting live traffic.

**How to Use:**
1. Navigate to a site's Firewall tab
2. Scroll to the "Request Simulator" section
3. Configure the test request:
   - HTTP method (GET, POST, PUT, etc.)
   - Request path (e.g., /api/users)
   - Headers (one per line: Name: Value)
   - Query parameters (JSON format)
   - Request body
   - Paranoia level to test against
4. Click "Test Request"
5. Review results:
   - Whether request would be blocked
   - Anomaly score vs threshold
   - Matched rules with descriptions
   - Suggested exclusions (if blocked)

**Use Cases:**
- Test if a legitimate request would be blocked
- Verify WAF rules are working as expected
- Debug false positives
- Test different paranoia levels

**Security:**
- Request data is validated and sanitized
- Body size limited to 100KB
- No actual code execution
- Test results logged for audit
- Admin-only access

### 3. Threshold Tuning

**Purpose:** Visualize and adjust the anomaly score threshold with impact preview.

**How to Use:**
1. Navigate to a site's Firewall tab
2. Scroll to the "Threshold Tuning" section
3. Use the slider to adjust threshold (2-100)
4. View real-time impact:
   - Number of requests that would be blocked
   - Percentage of traffic affected
   - Chart showing distribution
5. Review top contributing rules
6. Click "Apply New Threshold" to save changes

**Understanding Thresholds:**
- **Lower threshold (2-5)**: Stricter, more requests blocked, more false positives
- **Default (5)**: CRS recommended balance
- **Higher threshold (10-20)**: More lenient, fewer false positives, may miss attacks
- **Very high (50+)**: Only blocks obvious attacks

**Impact Preview:**
- Shows how many historical events would have been blocked at each threshold
- Helps find optimal balance between security and usability
- Displays top rules contributing to high scores

**Security:**
- Threshold changes require admin access
- Changes are audited
- Historical analysis uses actual traffic data
- Threshold cache cleared on update

### 4. Smart Recommendations

**Purpose:** Automatically suggest exclusions based on traffic patterns.

**How to Use:**
1. Navigate to a site's Firewall tab
2. Scroll to "Smart Recommendations"
3. Review suggestions with confidence scores
4. Click "Apply" to accept or "Dismiss" to ignore
5. Click "Refresh Analysis" to regenerate recommendations

**Recommendation Types:**
- **Path Exclusions**: Exclude rules for specific paths (e.g., /api/)
- **Field Exclusions**: Exclude rules for specific fields (e.g., ARGS:body)
- **Threshold Adjustments**: Suggest optimal threshold based on traffic

**Confidence Scoring:**
- Based on trigger frequency
- Number of unique IPs affected
- Path legitimacy analysis
- Rule severity considerations
- Minimum confidence threshold: 60%

**How It Works:**
1. Analyzes last 7 days of WAF events
2. Identifies patterns of repeated false positives
3. Checks if paths look legitimate (API endpoints, admin panels)
4. Calculates confidence based on evidence
5. Generates exclusion suggestions
6. Stores recommendations for review

**Security:**
- Recommendations are advisory only
- Human review required before applying
- All applications are audited
- Minimum confidence threshold prevents low-quality suggestions
- Admin-only access

## API Endpoints

All endpoints require admin authentication and are under `/sites/{id}/waf/`:

### Rule Catalog
- `GET /rules` - List rules with optional filters
  - Query params: `search`, `category`, `severity`
- `GET /rules/{rule}` - Get single rule details
- `GET /categories` - Get available categories with counts

### Request Testing
- `POST /test` - Test a request against WAF rules
  - Body: `{method, uri, headers, body, args, test_paranoia}`
  - Returns: `{matched_rules, total_score, blocked, threshold, suggestions}`

### Threshold Analysis
- `GET /threshold-analysis` - Get threshold impact data
  - Query params: `days` (1-30, default 7)
- `POST /threshold` - Update threshold
  - Body: `{threshold}` (2-100)

### Recommendations
- `GET /recommendations` - Get pending recommendations
- `POST /recommendations/{rec}/apply` - Apply a recommendation
- `POST /recommendations/{rec}/dismiss` - Dismiss a recommendation

### Exclusion Preview
- `POST /exclusion-preview` - Preview ModSecurity directive
  - Body: `{rules, path, field}`
  - Returns: `{preview}` (formatted ModSecurity syntax)

## Database Schema

### waf_rule_catalog
Stores metadata for OWASP CRS rules:
- `id`: Rule ID (e.g., 942100)
- `tag`: CRS tag (e.g., attack-sqli)
- `category`: Attack category
- `severity`: critical, high, medium, low
- `description`: Human-readable description
- `example_payloads`: JSON array of example attacks
- `paranoia_min/max`: Paranoia level range
- `common_fp_scenarios`: JSON array of common false positives
- `crs_version`: CRS version this metadata applies to

### waf_recommendations
Stores exclusion recommendations:
- `site_id`: Associated site
- `recommendation_type`: path_exclusion, field_exclusion, threshold
- `rule_id`, `rule_tag`: Rule information
- `path_prefix`, `field_target`: Scope of exclusion
- `confidence`: Confidence score (0.0-1.0)
- `evidence`: JSON with supporting data
- `suggested_exclusion`: JSON with exclusion parameters
- `status`: pending, applied, dismissed, expired

### waf_tests
Audit log for request simulations:
- `site_id`: Tested site
- `tested_by`: User who ran the test
- `request_data`: JSON of test request
- `result`: JSON of test results
- `test_paranoia`: Paranoia level used

### waf_threshold_cache
Cached threshold analysis results:
- `site_id`, `analysis_date`: Primary key
- `score_distribution`: JSON of score histogram
- `impact_by_threshold`: JSON of impact calculations
- `top_contributors`: JSON of top rules
- `total_events`, `total_requests`: Aggregate counts

## Seeding Rule Catalog

To populate the rule catalog with CRS metadata:

```bash
php panel/bin/mh waf seed-rules
```

This command:
- Inserts or updates rule metadata
- Uses parameterized queries for security
- Can be run multiple times safely (upserts)
- Should be run after migrations

## Security Considerations

### Input Validation
- All user inputs validated and sanitized
- Rule IDs must match format: `^\d{1,7}(?:-\d{1,7})?$`
- Paths validated against allowed characters
- Field targets validated against ModSecurity syntax
- Search queries sanitized to prevent SQL injection

### Output Encoding
- All dynamic content escaped with `e()` function
- JSON responses properly encoded
- ModSecurity previews validated before display

### Authorization
- All endpoints require admin role
- Site access verified via `Access::site()`
- CSRF tokens required for state-changing operations
- Audit logging for all actions

### Data Protection
- Request bodies limited to 100KB in simulator
- Test results logged but not exposed to customers
- Recommendations require human review
- No sensitive data stored in rule catalog

### SQL Injection Prevention
- All database queries use prepared statements
- PDO with `ATTR_EMULATE_PREPARES = false`
- Parameter binding for all user inputs
- No string concatenation in SQL

### XSS Prevention
- Output escaping with `e()` function
- JavaScript uses `escapeHtml()` for dynamic content
- CSP headers enforced
- No `innerHTML` with unsanitized data

## Performance

### Caching
- Rule catalog cached for 1 hour
- Threshold analysis cached daily
- Recommendations cached until refreshed

### Database Optimization
- Indexes on frequently queried columns
- Aggregation queries limited to 50,000 events
- Pagination for large result sets

### Frontend Optimization
- Lazy loading of rule browser
- Debounced search input
- Canvas-based chart rendering
- Minimal JavaScript dependencies

## Troubleshooting

### Rule Browser Shows No Rules
- Ensure rule catalog is seeded: `php panel/bin/mh waf seed-rules`
- Check database connection
- Verify `waf_rule_catalog` table exists

### Request Simulator Returns Errors
- Check request body size (max 100KB)
- Verify JSON format for query parameters
- Ensure admin privileges

### Threshold Analysis Shows No Data
- Site needs WAF events in last 7 days
- Check `waf_events` table has data
- Verify site ID is correct

### Recommendations Not Appearing
- Requires sufficient WAF event data
- Minimum 10 triggers and 5 unique IPs needed
- Confidence threshold is 60%
- Try "Refresh Analysis" button

## Version History

### 0.50.0 (Current)
- Initial release of WAF Tuning UI
- Visual rule browser with categories
- Request simulator with pattern matching
- Threshold tuner with impact preview
- Smart exclusion recommendations
- Comprehensive security tests

## Future Enhancements

- Machine learning for pattern detection
- A/B testing for threshold optimization
- Community-shared exclusion patterns
- Integration with Cloudflare WAF
- Automated rule updates from CRS releases

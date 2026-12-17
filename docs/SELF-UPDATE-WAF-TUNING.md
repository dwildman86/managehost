# WAF Tuning UI - Self-Update Guide

## Overview

The WAF Tuning UI (v0.50.0) has been committed and pushed to GitHub. You can now deploy these changes to your production servers using the standard `mh self-update` command.

## What Was Deployed

**Commit:** `6f73758` - WAF Tuning UI: visual rule browser, request simulator, threshold tuner, and smart recommendations (v0.50.0)

**Version:** 0.49.4 → 0.50.0

**Files Changed:** 23 files, 6,452 insertions, 7 deletions

## Deployment Steps

### 1. On Your Production Server

SSH into your ManageHost server and run:

```bash
sudo mh self-update
```

This will:
1. Fetch the latest code from GitHub (including commit 6f73758)
2. Detect version change from 0.49.4 to 0.50.0
3. Create a snapshot of the current installation
4. Deploy the new code
5. Run database migrations (including migration 059_waf_tuning.sql)
6. Reload services
7. Run health checks
8. Automatically rollback if anything fails

### 2. Seed the Rule Catalog

After the update completes, seed the WAF rule catalog with CRS metadata:

```bash
sudo mh waf seed-rules
```

This populates the `waf_rule_catalog` table with 30+ OWASP CRS rules including:
- Rule IDs and tags
- Categories (SQL Injection, XSS, RCE, etc.)
- Severity levels
- Descriptions and example payloads
- Paranoia level ranges
- Common false positive scenarios

Expected output:
```
Rule catalog seeded: 30 inserted, 0 updated
Total rules: 30
```

### 3. Verify the Installation

1. **Check the panel version:**
   ```bash
   mh version
   ```
   Should show: `0.50.0`

2. **Access the WAF page:**
   - Navigate to any site → Firewall tab
   - You should see new sections:
     - Request Simulator
     - Threshold Tuning
     - Smart Recommendations

3. **Test the rule browser:**
   - In the Exclusions section, click "Browse Rules"
   - Verify rules load by category
   - Test search functionality

4. **Run security tests:**
   ```bash
   php panel/tests/run.php
   ```
   Should see 40+ new WAF tuning tests pass

## What Happens During Self-Update

The `mh self-update` command runs `installer/update.sh` which:

1. **Pre-flight checks:**
   - Verifies root privileges
   - Checks for clean git checkout
   - Validates PHP syntax of new code
   - Ensures no backup is running

2. **Snapshot creation:**
   - Dumps panel database
   - Archives current code
   - Saves system configuration
   - Stores in `/var/backups/managehost/updates/<timestamp>/`

3. **Maintenance mode:**
   - Panel enters maintenance mode
   - Worker is stopped
   - Hosted sites continue running

4. **Code deployment:**
   - Pulls latest code from GitHub
   - Updates panel files
   - Re-renders system configuration
   - Validates nginx/PHP-FPM configs

5. **Database migrations:**
   - Runs migration `059_waf_tuning.sql`
   - Creates 4 new tables:
     - `waf_rule_catalog`
     - `waf_recommendations`
     - `waf_tests`
     - `waf_threshold_cache`

6. **Service reload:**
   - Restarts panel and worker
   - Reloads nginx if needed

7. **Health check:**
   - Verifies panel is responding
   - Checks database connectivity
   - Validates services are running

8. **Rollback on failure:**
   - If any step fails, automatically restores snapshot
   - Panel returns to previous version
   - Error details logged for debugging

## Rollback Procedure

If you need to rollback after a successful update:

```bash
# Find the snapshot
ls -la /var/backups/managehost/updates/

# The update script handles rollback automatically on failure
# For manual rollback, contact support or restore from backup
```

## New Features Available After Update

### For Administrators

1. **Visual Rule Browser** (`/sites/{id}/waf`)
   - Browse rules by category
   - Search by ID or description
   - Filter by severity
   - Multi-select for bulk exclusions

2. **Request Simulator** (`/sites/{id}/waf`)
   - Test requests without affecting live traffic
   - See which rules would match
   - Get exclusion suggestions
   - Audit log of all tests

3. **Threshold Tuner** (`/sites/{id}/waf`)
   - Interactive slider (2-100)
   - Real-time impact preview
   - Historical traffic analysis
   - One-click apply

4. **Smart Recommendations** (`/sites/{id}/waf`)
   - AI-powered exclusion suggestions
   - Confidence scoring
   - One-click apply/dismiss
   - Based on actual traffic patterns

### API Endpoints

11 new admin-only API endpoints under `/sites/{id}/waf/`:
- Rule catalog and categories
- Request testing
- Threshold analysis and updates
- Recommendation management
- Exclusion preview

### CLI Commands

```bash
# Seed rule catalog (required after update)
mh waf seed-rules

# Existing WAF commands still work
mh waf list <site>
mh waf mode <site> <off|detect|block>
mh waf exclude <site> <rules>
```

## Database Changes

### New Tables

1. **waf_rule_catalog**
   - Stores CRS rule metadata
   - 30+ rules seeded by default
   - Indexed for fast searching

2. **waf_recommendations**
   - Stores exclusion suggestions
   - Confidence scoring
   - Status tracking (pending/applied/dismissed)

3. **waf_tests**
   - Audit log of request simulations
   - Tracks who tested what and when

4. **waf_threshold_cache**
   - Cached threshold analysis results
   - Improves performance
   - Auto-invalidated on config changes

### Migration Details

Migration file: `panel/migrations/059_waf_tuning.sql`
- Non-destructive (only creates new tables)
- Can be run multiple times safely
- Automatically applied by `mh self-update`

## Troubleshooting

### Update Fails

If `mh self-update` fails:
1. Check error message in terminal output
2. Review snapshot at `/var/backups/managehost/updates/<timestamp>/`
3. Check logs: `journalctl -u managehost-panel -n 100`
4. Verify git checkout is clean: `cd /opt/managehost && git status`

### Rule Catalog Empty

If rule browser shows no rules:
```bash
# Re-run seeder
sudo mh waf seed-rules

# Verify table exists
mysql managehost -e "SELECT COUNT(*) FROM waf_rule_catalog;"
```

### Recommendations Not Appearing

Recommendations require:
- At least 10 WAF events in last 7 days
- At least 5 unique IPs triggering rules
- 60%+ confidence score

Try clicking "Refresh Analysis" on the recommendations section.

### Threshold Analysis Shows No Data

Threshold analysis needs:
- WAF events in `waf_events` table
- Site must have WAF enabled (detect or block mode)
- At least 7 days of traffic data

## Security Notes

All new features follow secure development practices:

✅ **Input Validation**: All parameters validated and sanitized
✅ **SQL Injection Prevention**: Prepared statements with parameter binding
✅ **XSS Protection**: Output escaping and CSP headers
✅ **Authorization**: Admin-only access with CSRF tokens
✅ **Audit Logging**: All actions logged for accountability
✅ **Data Protection**: Request bodies limited to 100KB
✅ **Rate Limiting**: Inherited from existing panel security

## Support

For issues or questions:
1. Check `docs/WAF-TUNING.md` for feature documentation
2. Review `docs/WAF-TUNING-IMPLEMENTATION.md` for technical details
3. Check panel logs for errors
4. Contact support with error details and snapshot location

## Version History

- **0.49.4**: Previous version (before WAF tuning UI)
- **0.50.0**: Current version with WAF Tuning UI

## Next Steps

After successful deployment:
1. Seed rule catalog (if not done automatically)
2. Test rule browser on a site
3. Run request simulator with test data
4. Review threshold analysis for your sites
5. Check recommendations after 7 days of traffic

The WAF Tuning UI is now live and ready to help optimize your firewall configuration! 🎉

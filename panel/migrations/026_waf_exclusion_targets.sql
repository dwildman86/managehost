-- A WAF exclusion can name several fields (space-separated), and a CRS rule
-- family (attack-sqli, attack-xss, ...) as well as rule ids.
ALTER TABLE waf_exclusions
    MODIFY COLUMN target VARCHAR(512) NULL;

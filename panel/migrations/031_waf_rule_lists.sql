-- A WAF exclusion can switch off several rule families at once (attack-xss,attack-sqli,...),
-- and be limited to some values of one query parameter (/api.php?a=send,draft).
ALTER TABLE waf_exclusions
    MODIFY COLUMN rule_ids VARCHAR(255) NOT NULL;

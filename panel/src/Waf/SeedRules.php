<?php
/**
 * Seed WAF rule catalog with OWASP CRS 4.x rule metadata
 * Run via: php panel/bin/mh waf seed-rules
 */

declare(strict_types=1);

use ManageHost\Core\Database;

// This file is loaded by mh CLI which already has bootstrap loaded
// No need to require bootstrap.php here

$rules = [
    // SQL Injection (category: sqli)
    ['id' => '942100', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'SQL injection attack: SQL operator detected',
     'example_payloads' => ["' OR '1'='1", "UNION SELECT", "admin'--"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Quotes in search queries', 'JSON body with SQL-like content']],

    ['id' => '942110', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'SQL injection attack: SQL operator detected',
     'example_payloads' => ["1 OR 1=1", "' AND '1'='1"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Mathematical expressions in calculators', 'Comparison operators in filters']],

    ['id' => '942120', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'SQL injection attack: SQL comment sequence detected',
     'example_payloads' => ["admin'--", "1; DROP TABLE users"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Double hyphens in text', 'Semicolons in code snippets']],

    ['id' => '942150', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'SQL injection attack: SQL hex encoding detected',
     'example_payloads' => ["0x61646d696e", "CHAR(97,100,109,105,110)"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Hex-encoded data in APIs', 'Binary content']],

    ['id' => '942160', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'Detects basic SQL authentication bypass attempts 1/3',
     'example_payloads' => ["admin' OR '1'='1'--", "' OR 1=1#"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Login forms with SQL-like input', 'Testing authentication']],

    ['id' => '942170', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'Detects basic SQL authentication bypass attempts 2/3',
     'example_payloads' => ["admin' OR '1'='1", "' OR '1'='1'/*"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Login forms', 'Search forms with quotes']],

    ['id' => '942180', 'tag' => 'attack-sqli', 'category' => 'sqli', 'severity' => 'critical',
     'description' => 'Detects basic SQL authentication bypass attempts 3/3',
     'example_payloads' => ["' OR ''='", "admin'--"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Form submissions with apostrophes']],

    // Cross-Site Scripting (category: xss)
    ['id' => '941100', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: HTML Injection',
     'example_payloads' => ['<script>alert(1)</script>', '<img src=x onerror=alert(1)>'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['WYSIWYG editors', 'CMS content management', 'Code snippets in documentation']],

    ['id' => '941110', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: HTML tag detection',
     'example_payloads' => ['<script>', '<iframe>', '<object>'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['HTML content in APIs', 'Email templates']],

    ['id' => '941120', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: HTML event handler detected',
     'example_payloads' => ['onerror=', 'onclick=', 'onload='],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['HTML attributes in content', 'JavaScript code in text fields']],

    ['id' => '941130', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: HTML tag/attribute detected',
     'example_payloads' => ['<div onclick=', 'javascript:alert(1)'],
     'paranoia_min' => 2, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['HTML in user-generated content', 'Email signatures']],

    ['id' => '941140', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: IE Javascript in tag detected',
     'example_payloads' => ['<script language="javascript">'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Old HTML content', 'Email templates']],

    ['id' => '941150', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'XSS Attack: Unicode encoded XSS detected',
     'example_payloads' => ['%3Cscript%3E', '\\u003cscript\\u003e'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Unicode content', 'International text']],

    ['id' => '941160', 'tag' => 'attack-xss', 'category' => 'xss', 'severity' => 'high',
     'description' => 'NoScript XSS Injection Checker: Attribute Name XSS',
     'example_payloads' => ['<div onmouseover="alert(1)">'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['HTML attributes in content']],

    // Remote Code Execution (category: rce)
    ['id' => '932100', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Unix Command Injection',
     'example_payloads' => ['; cat /etc/passwd', '| id', '$(whoami)'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Shell commands in documentation', 'Code examples in tutorials']],

    ['id' => '932105', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Unix Command Injection',
     'example_payloads' => ['& ping -c 1 127.0.0.1', '&& whoami'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Command examples in documentation', 'Shell tutorials']],

    ['id' => '932106', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Unix Command Injection',
     'example_payloads' => ['|| nc -e /bin/sh', ';;; ls'],
     'paranoia_min' => 2, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Double pipes in code', 'Semicolons in text']],

    ['id' => '932110', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Windows Command Injection',
     'example_payloads' => ['& dir', '| type C:\\windows\\system32\\drivers\\etc\\hosts'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Windows commands in documentation', 'Batch file examples']],

    ['id' => '932115', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Windows Command Injection',
     'example_payloads' => ['%COMSPEC%', '&& ipconfig'],
     'paranoia_min' => 2, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Environment variables in code', 'Windows batch examples']],

    ['id' => '932120', 'tag' => 'attack-rce', 'category' => 'rce', 'severity' => 'critical',
     'description' => 'Remote Command Execution: Unix Shell Expression',
     'example_payloads' => ['`whoami`', '$(id)', '${PATH}'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Shell variables in scripts', 'Template engines']],

    // PHP Injection (category: php)
    ['id' => '933100', 'tag' => 'attack-php', 'category' => 'php', 'severity' => 'critical',
     'description' => 'PHP Injection Attack: High-Risk PHP Function Name Found',
     'example_payloads' => ['eval(', 'system(', 'exec(', 'passthru(', 'shell_exec('],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['PHP code in documentation', 'Code snippets in content management', 'API responses with PHP code']],

    ['id' => '933110', 'tag' => 'attack-php', 'category' => 'php', 'severity' => 'critical',
     'description' => 'PHP Injection Attack: Variables Found',
     'example_payloads' => ['$_GET[', '$_POST[', '$_REQUEST[', '$GLOBALS['],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['PHP code in documentation', 'Code examples', 'API documentation']],

    ['id' => '933120', 'tag' => 'attack-php', 'category' => 'php', 'severity' => 'critical',
     'description' => 'PHP Injection Attack: Variable Function Call Found',
     'example_payloads' => ['$func()', '${"func"}()'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Dynamic function calls in code', 'JavaScript code with similar patterns']],

    // File Inclusion (category: file_inclusion)
    ['id' => '930100', 'tag' => 'attack-lfi', 'category' => 'file_inclusion', 'severity' => 'high',
     'description' => 'OS File Access Attempt',
     'example_payloads' => ['/etc/passwd', 'C:\\Windows\\System32', '../../../etc/passwd'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['File paths in documentation', 'Configuration examples', 'Log file viewers']],

    ['id' => '930110', 'tag' => 'attack-lfi', 'category' => 'file_inclusion', 'severity' => 'high',
     'description' => 'OS File Access Attempt: ../',
     'example_payloads' => ['../../etc/passwd', '..\\..\\windows\\system32'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Path traversal in file browsers', 'Documentation with relative paths']],

    ['id' => '930120', 'tag' => 'attack-lfi', 'category' => 'file_inclusion', 'severity' => 'high',
     'description' => 'OS File Access Attempt: Absolute Path',
     'example_payloads' => ['/var/www/html/index.php', 'C:\\inetpub\\wwwroot\\index.html'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['File paths in logs', 'Configuration files', 'Deployment scripts']],

    // Protocol Violations (category: protocol)
    ['id' => '921100', 'tag' => 'protocol-attack', 'category' => 'protocol', 'severity' => 'medium',
     'description' => 'HTTP Request Smuggling Attack',
     'example_payloads' => ['Transfer-Encoding: chunked', 'Content-Length: 0'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Large file uploads', 'Streaming APIs', 'WebSocket connections']],

    ['id' => '921110', 'tag' => 'protocol-attack', 'category' => 'protocol', 'severity' => 'medium',
     'description' => 'HTTP Request Smuggling Attack: CL.TE',
     'example_payloads' => ['Content-Length: 6', 'Transfer-Encoding: chunked'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Proxy configurations', 'Load balancer setups']],

    ['id' => '921120', 'tag' => 'protocol-attack', 'category' => 'protocol', 'severity' => 'medium',
     'description' => 'HTTP Request Smuggling Attack: TE.CL',
     'example_payloads' => ['Transfer-Encoding: chunked', 'Content-Length: 4'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Reverse proxies', 'CDN configurations']],

    ['id' => '921130', 'tag' => 'protocol-attack', 'category' => 'protocol', 'severity' => 'medium',
     'description' => 'HTTP Response Splitting Attack',
     'example_payloads' => ["%0d%0aContent-Length: 0", "%0d%0aSet-Cookie: test=1"],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['URL parameters with encoded newlines', 'Redirect URLs']],

    ['id' => '921140', 'tag' => 'protocol-attack', 'category' => 'protocol', 'severity' => 'medium',
     'description' => 'HTTP Response Splitting Attack: Header Injection',
     'example_payloads' => ['%0d%0aLocation: http://evil.com', '%0aContent-Type: text/html'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['URL shorteners', 'Redirect parameters']],

    // Session Management (category: session)
    ['id' => '943100', 'tag' => 'attack-session', 'category' => 'session', 'severity' => 'medium',
     'description' => 'Session Fixation Attack',
     'example_payloads' => ['PHPSESSID=attacker', 'sessionid=malicious'],
     'paranoia_min' => 2, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Session cookies in testing', 'Development environments']],

    ['id' => '943110', 'tag' => 'attack-session', 'category' => 'session', 'severity' => 'medium',
     'description' => 'Session Fixation Attack: Cookie Injection',
     'example_payloads' => ['Set-Cookie: session=abc123'],
     'paranoia_min' => 2, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Cookie-based authentication testing', 'API testing']],

    // Scanning and Reconnaissance (category: scanning)
    ['id' => '913100', 'tag' => 'scan', 'category' => 'scanning', 'severity' => 'low',
     'description' => 'User Agent: Suspicious Scanning Tool',
     'example_payloads' => ['nikto', 'nmap', 'masscan', 'sqlmap'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Security testing tools', 'Vulnerability scanners', 'Uptime monitors']],

    ['id' => '913110', 'tag' => 'scan', 'category' => 'scanning', 'severity' => 'low',
     'description' => 'User Agent: Suspicious Scanning Tool: User Agent contains suspicious word',
     'example_payloads' => ['Nessus', 'OpenVAS', 'Acunetix'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Security scanners', 'Penetration testing', 'Bug bounty hunters']],

    // Miscellaneous Attack Detection
    ['id' => '949110', 'tag' => 'attack-detected', 'category' => 'misc', 'severity' => 'critical',
     'description' => 'Inbound Anomaly Score Exceeded (Total Score: X)',
     'example_payloads' => ['Multiple attack patterns combined'],
     'paranoia_min' => 1, 'paranoia_max' => 4,
     'common_fp_scenarios' => ['Complex legitimate requests', 'API calls with special characters']],
];

$db = Database::connection();
$now = gmdate('Y-m-d H:i:s');
$inserted = 0;
$updated = 0;

foreach ($rules as $rule) {
    $exists = $db->first('SELECT id FROM waf_rule_catalog WHERE id = ?', [$rule['id']]);

    if ($exists) {
        $db->query(
            'UPDATE waf_rule_catalog SET
                tag = ?,
                category = ?,
                severity = ?,
                description = ?,
                example_payloads = ?,
                paranoia_min = ?,
                paranoia_max = ?,
                common_fp_scenarios = ?,
                crs_version = ?,
                updated_at = ?
             WHERE id = ?',
            [
                $rule['tag'],
                $rule['category'],
                $rule['severity'],
                $rule['description'],
                json_encode($rule['example_payloads']),
                $rule['paranoia_min'],
                $rule['paranoia_max'],
                json_encode($rule['common_fp_scenarios']),
                '4.0.0', // CRS version
                $now,
                $rule['id'],
            ]
        );
        $updated++;
    } else {
        $db->query(
            'INSERT INTO waf_rule_catalog
                (id, tag, category, severity, description, example_payloads, paranoia_min, paranoia_max, common_fp_scenarios, crs_version, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [
                $rule['id'],
                $rule['tag'],
                $rule['category'],
                $rule['severity'],
                $rule['description'],
                json_encode($rule['example_payloads']),
                $rule['paranoia_min'],
                $rule['paranoia_max'],
                json_encode($rule['common_fp_scenarios']),
                '4.0.0',
                $now,
                $now,
            ]
        );
        $inserted++;
    }
}

echo "Rule catalog seeded: {$inserted} inserted, {$updated} updated\n";
echo "Total rules: " . $db->scalar('SELECT COUNT(*) FROM waf_rule_catalog') . "\n";

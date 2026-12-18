<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Services\AccessService;
use ManageHost\Services\DatabaseService;
use ManageHost\Services\DeployService;
use ManageHost\Services\JobQueue;
use ManageHost\Services\WordPressService;

/**
 * Incident response for one site, from the panel: the runbook's steps
 * (docs/INCIDENT-RESPONSE.md) as actions. An incident has a name
 * (INC-<date>-<site>), the time of the first alert, and a log of what was
 * done and when, which becomes the timeline of the written report.
 *
 * The actions run the commands the runbook gives: keeping the evidence on
 * every server holding the site (Evidence), reinstalling WordPress from
 * WordPress.org, and rotating every secret the intruder could have read.
 */
final class Incidents
{
    /** The secrets rotate() can change, in the runbook's order. */
    public const ROTATE = [
        'databases' => 'Database passwords (the site\'s settings get the new ones)',
        'wordpress_salts' => 'WordPress salts (everyone signs in again)',
        'ssh_keys' => 'Remove every SSH key',
        'sftp_password' => 'Turn off the SFTP password (keys only)',
        'deploy_key' => 'New deploy key (add it at GitHub/GitLab, delete the old one there)',
        'webhook' => 'New deploy webhook secret (update it at GitHub/GitLab)',
        'backup_key' => 'New backup encryption key for the customer',
    ];

    public function __construct(private readonly Database $db, private readonly JobQueue $jobs)
    {
    }

    /** The site's open incident, if any. @param array<string, mixed> $site @return array<string, mixed>|null */
    public function current(array $site): ?array
    {
        return $this->db->first("SELECT * FROM incidents WHERE site_id = ? AND status = 'open' ORDER BY id DESC LIMIT 1", [$site['id']]);
    }

    /**
     * Open an incident (or return the site's open one).
     * @param array<string, mixed> $site
     * @return array<string, mixed>
     */
    public function open(array $site, string $firstAlert, ?int $actor): array
    {
        if (($existing = $this->current($site)) !== null) {
            return $existing;
        }
        $at = self::time($firstAlert) ?? throw new ValidationException(['first_alert_at' => 'A date and time in UTC, such as 2026-12-18 03:40.']);
        if ($at > time() + 300) {
            throw new ValidationException(['first_alert_at' => 'The first alert can\'t be in the future.']);
        }
        $base = 'INC-' . gmdate('Y-m-d') . '-' . strtolower((string) $site['domain']);
        $name = $base;
        for ($n = 2; $this->db->scalar('SELECT 1 FROM incidents WHERE name = ?', [$name]); $n++) {
            $name = "{$base}-{$n}";
        }
        Evidence::folder($name); // checks it is a safe folder name
        $id = (int) $this->db->insert('incidents', [
            'site_id' => $site['id'], 'name' => $name, 'first_alert_at' => gmdate('Y-m-d H:i:s', $at),
            'status' => 'open', 'created_by' => $actor, 'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
        $this->log($id, $actor, 'note', 'Incident opened. First alert ' . gmdate('Y-m-d H:i', $at) . ' UTC.'
            . (!empty($site['compromised_reason']) ? " Reported: {$site['compromised_reason']}." : ''));
        return $this->db->first('SELECT * FROM incidents WHERE id = ?', [$id]) ?? [];
    }

    public function log(int $incidentId, ?int $actor, string $kind, string $text): void
    {
        $this->db->insert('incident_log', ['incident_id' => $incidentId, 'at' => gmdate('Y-m-d H:i:s'), 'user_id' => $actor, 'kind' => mb_substr($kind, 0, 32), 'text' => mb_substr($text, 0, 20000)]);
    }

    /** Log an action against the site's open incident, if there is one. @param array<string, mixed> $site */
    public function note(array $site, ?int $actor, string $kind, string $text): void
    {
        if (($i = $this->current($site)) !== null) {
            $this->log((int) $i['id'], $actor, $kind, $text);
        }
    }

    /**
     * Step 3: keep the evidence, on every server holding the site and on the control server.
     * @param array<string, mixed> $incident
     */
    public function collectEvidence(array $incident, ?int $actor): void
    {
        if ($incident['evidence_status'] === 'collecting') {
            throw new ValidationException(['evidence' => 'Evidence is already being collected.']);
        }
        $servers = array_map('intval', array_column($this->db->all(
            "SELECT DISTINCT p.server_id FROM site_placements p JOIN servers s ON s.id = p.server_id WHERE p.site_id = ? AND p.status IN ('active','pending','installing')",
            [$incident['site_id']],
        ), 'server_id'));
        $this->db->query('DELETE FROM incident_parts WHERE incident_id = ?', [$incident['id']]); // a fresh collection
        $since = gmdate('Y-m-d H:i:s', strtotime((string) $incident['first_alert_at'] . ' UTC') - 48 * 3600);
        $now = gmdate('Y-m-d H:i:s');
        $this->db->insert('incident_parts', ['incident_id' => $incident['id'], 'server_id' => 0, 'status' => 'queued', 'started_at' => $now]);
        foreach ($servers as $sid) {
            $this->db->insert('incident_parts', ['incident_id' => $incident['id'], 'server_id' => $sid, 'status' => 'queued', 'started_at' => $now]);
            // Ahead of everything else on that server: what's running now is the first thing to go.
            $this->jobs->dispatch('incident.collect', ['incident_id' => (int) $incident['id'], 'name' => $incident['name'], 'site_id' => (int) $incident['site_id'], 'since' => $since],
                $actor, (int) $incident['site_id'], null, $sid, null, 0, 100);
        }
        $this->jobs->dispatch('incident.evidence', ['incident_id' => (int) $incident['id']], $actor, (int) $incident['site_id'], null, null, null, 0, 50);
        $this->db->update('incidents', ['evidence_status' => 'collecting', 'evidence_error' => null], 'id = ?', [$incident['id']]);
        $this->log((int) $incident['id'], $actor, 'evidence', 'Collecting evidence from ' . $since . ' UTC on the control server and ' . count($servers) . ' server(s) holding the site.');
    }

    /**
     * Step 5 for WordPress: core files, then every plugin and theme reinstalled from WordPress.org into empty
     * folders (anything planted inside them goes). Those not on WordPress.org are listed, not touched.
     * @param array<string, mixed> $site
     */
    public function reinstallWordPress(array $site, int $actor): void
    {
        (new WordPressService($this->db, $this->jobs))->action($site, 'reinstall', [], $actor);
        $this->note($site, $actor, 'rebuild', 'WordPress core, every plugin and every theme reinstalled from WordPress.org (clean copies, into empty folders).');
    }

    /**
     * Step 6: rotate the secrets chosen. Returns [what was done, new passwords to show once].
     * @param array<string, mixed> $site
     * @param list<string> $what keys of ROTATE
     * @return array{list<string>, list<array{title: string, user: string, password: string}>}
     */
    public function rotate(array $site, array $what, int $actor): array
    {
        $what = array_values(array_intersect(array_keys(self::ROTATE), $what));
        if ($what === []) {
            throw new ValidationException(['rotate' => 'Choose what to change.']);
        }
        $done = [];
        $secrets = [];
        $skipped = [];
        foreach ($what as $k) {
            try {
                switch ($k) {
                    case 'databases':
                        $dbs = new DatabaseService($this->db, $this->jobs);
                        foreach ($this->db->all("SELECT * FROM `databases` WHERE site_id = ? AND status = 'active' ORDER BY id", [$site['id']]) as $d) {
                            $password = $dbs->resetPassword($d, $actor);
                            $changed = $dbs->passwordToSite($d, $password, $actor);
                            if ($changed !== []) {
                                $done[] = "database {$d['name']}: new password, put in the site's " . implode(' and ', $changed);
                            } else {
                                $done[] = "database {$d['name']}: new password (not in the site's settings: put it where the app keeps it)";
                                $secrets[] = ['title' => "Database {$d['name']}", 'user' => (string) $d['db_user'], 'password' => $password];
                            }
                        }
                        break;
                    case 'wordpress_salts':
                        (new WordPressService($this->db, $this->jobs))->newSalts($site, $actor);
                        $done[] = 'new WordPress salts';
                        break;
                    case 'ssh_keys':
                        $n = (new AccessService($this->db, $this->jobs))->removeAllKeys($site, $actor);
                        $done[] = "removed {$n} SSH key(s)";
                        break;
                    case 'sftp_password':
                        (new AccessService($this->db, $this->jobs))->removePassword($site, $actor);
                        $done[] = 'SFTP password turned off (keys only)';
                        break;
                    case 'deploy_key':
                        if (empty($site['deploy_repo'])) {
                            $skipped[] = 'deploy key (not deployed from git)';
                            break;
                        }
                        (new DeployService($this->db, $this->jobs))->rotateKey($site);
                        $done[] = 'new deploy key: add it at the Git host and delete the old one there';
                        break;
                    case 'webhook':
                        if (empty($site['deploy_repo'])) {
                            $skipped[] = 'webhook secret (not deployed from git)';
                            break;
                        }
                        (new DeployService($this->db, $this->jobs))->rotateWebhookSecret($site);
                        $done[] = 'new deploy webhook secret: update it at the Git host';
                        break;
                    case 'backup_key':
                        (new \ManageHost\Backup\BackupKeys($this->db))->rotate((int) $site['user_id']);
                        $done[] = 'new backup encryption key for the customer (older backups still open with the old one)';
                        break;
                }
            } catch (ValidationException $e) {
                $skipped[] = self::ROTATE[$k] . ': ' . implode(' ', $e->errors);
            }
        }
        $this->note($site, $actor, 'rotate', 'Rotated: ' . implode('; ', $done) . ($skipped ? '. Not done: ' . implode('; ', $skipped) : '') . '.');
        return [array_merge($done, array_map(static fn ($s) => "not done: {$s}", $skipped)), $secrets];
    }

    /** @param array<string, mixed> $incident */
    public function close(array $incident, ?int $actor): void
    {
        $this->db->update('incidents', ['status' => 'closed', 'closed_at' => gmdate('Y-m-d H:i:s')], 'id = ?', [$incident['id']]);
        $this->log((int) $incident['id'], $actor, 'reopen', 'Incident closed.');
    }

    /**
     * Step 9: the written report, filled in from the incident's log. The parts only people know (how they got
     * in, what they reached) are left as prompts.
     * @param array<string, mixed> $incident
     * @param array<string, mixed> $site
     */
    public function report(array $incident, array $site, ?string $preparedBy = null): string
    {
        $timeline = [];
        foreach ($this->db->all('SELECT l.*, u.name AS user_name FROM incident_log l LEFT JOIN users u ON u.id = l.user_id WHERE l.incident_id = ? ORDER BY l.id', [$incident['id']]) as $l) {
            $timeline[] = '   ' . substr((string) $l['at'], 0, 16) . '  ' . str_replace("\n", ' ', (string) $l['text']);
        }
        return "Security incident report: {$site['domain']}                      Reference: {$incident['name']}\n"
            . 'Prepared by: ' . ($preparedBy ?? '<name>') . ', ' . gmdate('Y-m-d') . '                            Status: ' . ($incident['status'] === 'closed' ? 'closed' : 'still open') . "\n\n"
            . "1. Summary\n   <In two or three sentences: what happened, what was affected, and that it's resolved.>\n\n"
            . "2. Timeline (UTC)\n   " . substr((string) $incident['first_alert_at'], 0, 16) . "  First sign\n" . implode("\n", $timeline) . "\n\n"
            . "3. How they got in\n   <the way in, or \"not established\", and what we did because of that>\n\n"
            . "4. What they could reach\n   <files, databases, settings and services within reach; whether personal data was within reach>\n\n"
            . "5. What we did\n   See the timeline above.\n\n"
            . "6. Data\n   <restored to <moment>, or not needed>\n\n"
            . "7. What changes so it doesn't happen again\n   On our side: <…>\n   On yours: <…>\n\n"
            . "8. What you may need to do\n   ICO notification (personal data), your acquirer (card data), resetting your users' passwords, telling your own customers. We'll help with each.\n\n"
            . "Contact: <name, phone, email>\n";
    }

    /** "2026-12-18 03:40" (UTC) or "2026-12-18T03:40" (a datetime-local field) to a timestamp. */
    public static function time(string $s): ?int
    {
        $s = trim(str_replace('T', ' ', $s));
        if (!preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?$/D', $s)) {
            return null;
        }
        $t = strtotime("{$s} UTC");
        return $t === false ? null : $t;
    }
}

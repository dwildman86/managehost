<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Database;
use ManageHost\Provisioning\System;
use ManageHost\Security\Firewall;
use ManageHost\Services\JobQueue;

/**
 * Every minute on the control server: what the edges reported goes into the
 * security tables and bans, servers get the edges' current addresses, and Let's
 * Encrypt certificates are renewed a month before they expire.
 */
final class EdgeTick
{
    public function __construct(private readonly Database $db, private readonly JobQueue $jobs, private readonly System $system)
    {
    }

    /** @return list<string> */
    public function run(?Firewall $firewall, ?int $now = null): array
    {
        $now ??= time();
        $log = (new EdgeReports($this->db))->tick($firewall, $now);
        if (($n = (new EdgeSwitch($this->db, $this->jobs, $this->system))->syncTrust()) > 0) {
            $log[] = "sent the edge servers' addresses to {$n} server(s)";
        }
        // Edges that stop answering leave DNS; if every one does, sites go onto Cloudflare.
        try {
            foreach ((new EdgeFailover($this->db, $this->jobs, $this->system))->tick($now) as $line) {
                $log[] = $line;
            }
        } catch (\Throwable $e) {
            $log[] = "fallback check failed: {$e->getMessage()}";
        }
        // Edges updated in place, one at a time, out of DNS while it happens.
        try {
            foreach ((new EdgeUpdates($this->db, $this->jobs, $this->system))->tick($now) as $line) {
                $log[] = $line;
            }
        } catch (\Throwable $e) {
            $log[] = "edge update failed: {$e->getMessage()}";
        }
        // Katapult edges in the edges' security group, not the site servers' (every 10 minutes).
        if ((int) gmdate('i', $now) % 10 === 0) {
            try {
                foreach ((new EdgeCloud($this->db, $this->jobs, $this->system))->reconcileGroups() as $line) {
                    $log[] = $line;
                }
            } catch (\Throwable $e) {
                $log[] = "edge security groups: {$e->getMessage()}";
            }
        }
        // Sites on their owners' own DNS: still pointing at the edge?
        try {
            foreach ((new OwnDns())->tick($this->db, $now) as $line) {
                $log[] = $line;
            }
        } catch (\Throwable $e) {
            $log[] = "own-DNS check failed: {$e->getMessage()}";
        }
        foreach ($this->renewals($now) as $line) {
            $log[] = $line;
        }
        return $log;
    }

    /** @return list<string> */
    public function renewals(int $now): array
    {
        $log = [];
        $due = $this->db->all(
            "SELECT id, domain FROM sites WHERE cert_issuer IN ('letsencrypt','platform') AND status IN ('active','suspended')
                AND cert_expires_at IS NOT NULL AND cert_expires_at < ? ORDER BY cert_expires_at LIMIT 5",
            [gmdate('Y-m-d H:i:s', $now + LetsEncrypt::RENEW_DAYS * 86400)],
        );
        // A certificate the edges should serve but the panel has no copy of (issued before it kept one
        // for every site): get it again, a few at a time.
        $missing = 0;
        foreach ($this->db->all("SELECT * FROM sites WHERE cert_issuer = 'letsencrypt' AND status IN ('active','suspended') AND (edge <> 'cloudflare' OR edge_fallback_at IS NOT NULL) ORDER BY id") as $s) {
            if ($missing < 5 && EdgeCerts::load((int) $s['id']) === null && !in_array((int) $s['id'], array_map('intval', array_column($due, 'id')), true)) {
                $due[] = ['id' => $s['id'], 'domain' => $s['domain']];
                $missing++;
            }
        }
        foreach ($due as $site) {
            // One attempt at a time, and after a failure one every 6 hours.
            $recent = $this->db->scalar(
                "SELECT 1 FROM jobs WHERE type = 'site.reissue_certificate' AND site_id = ?
                    AND (status IN ('queued','running') OR created_at >= ?) LIMIT 1",
                [$site['id'], gmdate('Y-m-d H:i:s', $now - 6 * 3600)],
            );
            if ($recent) {
                continue;
            }
            $this->jobs->dispatch('site.reissue_certificate', ['site_id' => (int) $site['id']], null, (int) $site['id']);
            $log[] = "renewing the Let's Encrypt certificate of {$site['domain']}";
        }
        return $log;
    }
}

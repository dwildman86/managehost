<?php
declare(strict_types=1);

namespace ManageHost\Edge;

use ManageHost\Core\Config;
use ManageHost\Core\Database;
use ManageHost\Core\ValidationException;
use ManageHost\Cloud\CloudNodes;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Updates edge servers in place: a new WILDYE Firewall build, a restart of the
 * server (kernel updates), or both, without building a new server. The edge
 * keeps its addresses, so customers' own DNS never needs changing.
 *
 * One edge at a time, and only while another one serves:
 *
 *  1. draining: it leaves DNS, and resolvers get time to let go (twice the TTL).
 *  2. updating: its config carries the request. The edge downloads the build
 *     package, and a root-only unit on it checks ManageHost's signature, installs
 *     it and puts the old program back if the new one doesn't stay up.
 *  3. checking: it reports the new build (or a fresh boot), and the fallback
 *     check must reach sites through it.
 *  4. Back into DNS.
 *
 * Anything that fails or takes too long puts it back into DNS if it still
 * answers (it runs its old build), records why, and raises an alert.
 *
 * Packages are signed with the platform's update key (Ed25519), kept root-only in
 * paths.edge_update_key. Each edge holds the public half, written when it's built.
 */
final class EdgeUpdates
{
    public const FEATURE = 'self_update';
    /** States in which the edge is out of DNS. */
    public const OUT_OF_DNS = ['draining', 'updating', 'checking'];
    public const ACTIVE = ['queued', 'draining', 'updating', 'checking'];

    public function __construct(
        private readonly Database $db,
        private readonly JobQueue $jobs,
        private readonly System $system,
    ) {
    }

    /** @return array{auto: bool, drain_seconds: int, timeout_minutes: int, check_minutes: int} */
    public static function settings(): array
    {
        $c = EdgeNodes::config();
        $u = (array) ($c['updates'] ?? []);
        return [
            'auto' => (bool) ($u['auto'] ?? false),
            'drain_seconds' => max(30, (int) ($u['drain_seconds'] ?? 2 * (int) ($c['ttl'] ?? 120))),
            'timeout_minutes' => max(3, (int) ($u['timeout_minutes'] ?? 15)),
            'check_minutes' => max(2, (int) ($u['check_minutes'] ?? 10)),
        ];
    }

    // ------------------------------------------------------------ the key and the package

    public static function keyDir(): string
    {
        return rtrim((string) Config::get('paths.edge_update_key', '/etc/managehost/edge-update'), '/');
    }

    /** The public key edges check packages with (base64), or null before the control server made one. */
    public static function publicKey(): ?string
    {
        // The panel's pages can't read the key's directory on older installs (open_basedir): the worker
        // keeps a copy where they can.
        foreach ([self::keyDir() . '/sign.pub', self::publicCopy()] as $path) {
            $v = @file_get_contents($path);
            if (is_string($v) && trim($v) !== '') {
                return trim($v);
            }
        }
        return null;
    }

    /** Where the worker copies the public key for the panel's pages. */
    public static function publicCopy(): string
    {
        return \ManageHost\Cloud\CloudNodes::enrolDir() . '/edge-update.pub';
    }

    /** Makes the key pair the first time (on the control server, as root). Returns the public key. */
    public static function ensureKey(): string
    {
        $dir = self::keyDir();
        if (is_file("{$dir}/sign.key") && ($pub = trim((string) @file_get_contents("{$dir}/sign.pub"))) !== '') {
            self::copyPublic($pub);
            return $pub;
        }
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new ProvisioningException("Can't create {$dir} for the edge update key");
        }
        $pair = sodium_crypto_sign_keypair();
        $old = umask(0077);
        try {
            if (file_put_contents("{$dir}/sign.key", base64_encode(sodium_crypto_sign_secretkey($pair)) . "\n") === false) {
                throw new ProvisioningException("Can't write the edge update key in {$dir}");
            }
        } finally {
            umask($old);
        }
        @chmod("{$dir}/sign.key", 0600);
        $pub = base64_encode(sodium_crypto_sign_publickey($pair));
        file_put_contents("{$dir}/sign.pub", $pub . "\n");
        @chmod("{$dir}/sign.pub", 0644);
        self::copyPublic($pub);
        return $pub;
    }

    private static function copyPublic(string $pub): void
    {
        $path = self::publicCopy();
        if (trim((string) @file_get_contents($path)) !== $pub && is_dir(dirname($path))) {
            @file_put_contents($path, $pub . "\n");
            @chmod($path, 0644);
        }
    }

    public static function packagePath(): string
    {
        return CloudNodes::enrolDir() . '/edge-update.tar.gz';
    }

    /** @return array{version: string, sha256: string, signed_at: int, signature: string}|null the package edges can fetch */
    public static function package(): ?array
    {
        $m = json_decode((string) @file_get_contents(CloudNodes::enrolDir() . '/edge-update.json'), true);
        if (!is_array($m) || !isset($m['version'], $m['sha256'], $m['signed_at'], $m['signature']) || !is_file(self::packagePath())) {
            return null;
        }
        return ['version' => (string) $m['version'], 'sha256' => (string) $m['sha256'], 'signed_at' => (int) $m['signed_at'], 'signature' => (string) $m['signature']];
    }

    /**
     * The signed package of the newest build on the control server (made when the build
     * changes). Null when there's no build. Runs on the control server, as root.
     * @return array{version: string, sha256: string, signed_at: int, signature: string}|null
     */
    public function preparePackage(?int $now = null): ?array
    {
        $build = EdgeMetrics::currentBuild();
        if ($build === null) {
            return null;
        }
        $have = self::package();
        if ($have !== null && $have['version'] === $build && hash_file('sha256', self::packagePath()) === $have['sha256']) {
            return $have;
        }
        $dir = EdgeCloud::settings()['build_dir'];
        if (!is_file("{$dir}/dist/wfw-linux-amd64") || !is_file("{$dir}/deploy/install.sh")) {
            return null;
        }
        self::ensureKey();
        $secret = base64_decode(trim((string) file_get_contents(self::keyDir() . '/sign.key')), true);
        if ($secret === false || strlen($secret) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new ProvisioningException('The edge update key in ' . self::keyDir() . ' is damaged');
        }
        $enrol = CloudNodes::enrolDir();
        $group = (string) Config::get('katapult.web_group', 'managehost');
        $this->system->ensureDir($enrol, 0750, 'root', $group);
        $tmp = $enrol . '/.edge-update.tar.gz';
        $this->system->run(['tar', '-czf', $tmp, '-C', $dir, 'dist/wfw-linux-amd64', 'deploy']);
        $sha = (string) hash_file('sha256', $tmp);
        $signedAt = $now ?? time();
        $meta = [
            'version' => $build, 'sha256' => $sha, 'signed_at' => $signedAt,
            'signature' => base64_encode(sodium_crypto_sign_detached(self::message($build, $sha, $signedAt), $secret)),
        ];
        sodium_memzero($secret);
        @chmod($tmp, 0640);
        @chgrp($tmp, $group);
        rename($tmp, self::packagePath());
        file_put_contents($enrol . '/edge-update.json', json_encode($meta, JSON_UNESCAPED_SLASHES));
        @chmod($enrol . '/edge-update.json', 0640);
        @chgrp($enrol . '/edge-update.json', $group);
        return $meta;
    }

    /** What the edge checks the signature over (wildye-firewall internal/update.Message). */
    public static function message(string $version, string $sha256, int $signedAt): string
    {
        return "wildye-firewall-update\n{$version}\n" . strtolower($sha256) . "\n{$signedAt}";
    }

    // ------------------------------------------------------------ what an edge can do

    /** @param array<string, mixed> $node */
    public static function supports(array $node): bool
    {
        $r = json_decode((string) ($node['report'] ?? ''), true);
        return is_array($r) && in_array(self::FEATURE, (array) ($r['features'] ?? []), true);
    }

    /** @param array<string, mixed> $node */
    public static function outdated(array $node, ?string $build = null): bool
    {
        $build ??= EdgeMetrics::currentBuild();
        return $build !== null && !self::same((string) ($node['version'] ?? ''), $build);
    }

    /** Builds are named by their source commit, sometimes shortened. */
    public static function same(string $a, string $b): bool
    {
        return $a !== '' && $b !== '' && (str_starts_with($a, $b) || str_starts_with($b, $a));
    }

    /** @param array<string, mixed> $node */
    public static function needsRestart(array $node): bool
    {
        $r = json_decode((string) ($node['report'] ?? ''), true);
        return is_array($r) && !empty($r['system']['reboot_required']);
    }

    /** Why this edge can't be updated in place now, or null. @param array<string, mixed> $node */
    public static function cannot(array $node): ?string
    {
        return match (true) {
            $node['status'] !== 'active' => 'Only edges in service are updated in place.',
            !self::supports($node) => 'Its build is too old to update itself: replace it with a fresh build once, and it can from then on.',
            in_array($node['update_state'] ?? null, self::ACTIVE, true) => 'It is already being updated.',
            default => null,
        };
    }

    // ------------------------------------------------------------ asking for one

    /** Queue an update (the newest build if it's behind) and/or a restart. */
    public function request(int $nodeId, bool $reboot, ?int $now = null): void
    {
        $node = $this->db->first('SELECT * FROM edge_nodes WHERE id = ?', [$nodeId]) ?? throw new ValidationException(['edge' => 'No such edge server.']);
        if (($why = self::cannot($node)) !== null) {
            throw new ValidationException(['edge' => $why]);
        }
        if (!$reboot && !self::outdated($node)) {
            throw new ValidationException(['edge' => 'It already runs the newest build.']);
        }
        $this->db->update('edge_nodes', [
            'update_state' => 'queued', 'update_reboot' => $reboot ? 1 : 0, 'update_id' => null, 'update_target' => null,
            'update_started_at' => gmdate('Y-m-d H:i:s', $now ?? time()), 'update_step_at' => null, 'update_message' => 'Waiting its turn',
        ], 'id = ?', [$nodeId]);
    }

    /** Every edge that's behind or needs a restart, one at a time. @return int how many were queued */
    public function requestAll(?int $now = null): int
    {
        $n = 0;
        foreach ($this->db->all("SELECT * FROM edge_nodes WHERE status = 'active' ORDER BY id") as $node) {
            if (self::cannot($node) === null && (self::outdated($node) || self::needsRestart($node))) {
                $this->request((int) $node['id'], self::needsRestart($node), $now);
                $n++;
            }
        }
        return $n;
    }

    /** Stop one that hasn't started, or clear a failure. */
    public function cancel(int $nodeId): void
    {
        $this->db->query("UPDATE edge_nodes SET update_state = NULL, update_message = NULL WHERE id = ? AND update_state IN ('queued','failed')", [$nodeId]);
    }

    // ------------------------------------------------------------ the request in an edge's config

    /** @param array<string, mixed> $node @return array<string, mixed>|null */
    public static function configFor(array $node): ?array
    {
        if (($node['update_state'] ?? null) !== 'updating' || !self::supports($node) || (string) ($node['update_id'] ?? '') === '') {
            return null;
        }
        $u = ['id' => (string) $node['update_id']];
        if ((string) ($node['update_target'] ?? '') !== '') {
            $p = self::package();
            if ($p === null || $p['version'] !== $node['update_target']) {
                return null;
            }
            $u += $p;
        }
        if ((int) $node['update_reboot'] === 1) {
            $u['reboot'] = true;
        }
        return $u;
    }

    // ------------------------------------------------------------ every minute

    /** @return list<string> */
    public function tick(?int $now = null): array
    {
        $now ??= time();
        $s = self::settings();
        $log = [];
        if (is_file(self::keyDir() . '/sign.key') && !is_file(self::publicCopy())) {
            self::ensureKey(); // the copy the panel's pages hand to new edges
        }
        if ($s['auto']) {
            foreach ($this->db->all("SELECT * FROM edge_nodes WHERE status = 'active' AND update_state IS NULL ORDER BY id") as $node) {
                // A restart at most once a day by itself: if the server still says it needs one straight
                // after (a package that keeps asking), restarting again wouldn't help.
                $done = strtotime((string) ($node['update_done_at'] ?? '') . ' UTC') ?: 0;
                $restart = self::needsRestart($node) && $now - $done >= 86400;
                if (self::supports($node) && (self::outdated($node) || $restart)) {
                    $this->request((int) $node['id'], $restart, $now);
                    $log[] = "edge server {$node['name']} queued for an update";
                }
            }
        }
        $current = $this->db->first("SELECT * FROM edge_nodes WHERE update_state IN ('draining','updating','checking') ORDER BY update_started_at LIMIT 1");
        if ($current === null) {
            $next = $this->db->first("SELECT * FROM edge_nodes WHERE update_state = 'queued' ORDER BY update_started_at, id LIMIT 1");
            return $next !== null ? [...$log, ...$this->start($next, $now)] : $log;
        }
        if ($current['status'] !== 'active') {
            $this->finish($current, 'failed', 'It was taken out of service while being updated.', $now);
            return [...$log, "update of {$current['name']} stopped: out of service"];
        }
        $step = strtotime((string) $current['update_step_at'] . ' UTC') ?: $now;
        return [...$log, ...match ($current['update_state']) {
            'draining' => $this->drained($current, $step, $s, $now),
            'updating' => $this->updated($current, $step, $s, $now),
            default => $this->checked($current, $step, $s, $now),
        }];
    }

    /** @param array<string, mixed> $node @return list<string> */
    private function start(array $node, int $now): array
    {
        if ($node['status'] !== 'active' || !self::supports($node)) {
            $this->finish($node, 'failed', 'It is no longer in service, or its build can\'t update itself.', $now);
            return ["update of {$node['name']} not started"];
        }
        $others = (int) $this->db->scalar(
            "SELECT COUNT(*) FROM edge_nodes WHERE status = 'active' AND id <> ? AND down_since IS NULL
                AND (update_state IS NULL OR update_state IN ('queued','failed'))",
            [$node['id']],
        );
        if ($others === 0) {
            $this->db->update('edge_nodes', ['update_message' => 'Waiting: no other edge server is serving right now'], 'id = ?', [$node['id']]);
            return [];
        }
        $target = null;
        if (self::outdated($node)) {
            $p = $this->preparePackage($now);
            if ($p === null) {
                $this->finish($node, 'failed', 'There is no WILDYE Firewall build on the control server to install. Run the panel update.', $now);
                return ["update of {$node['name']} failed: no build"];
            }
            $target = $p['version'];
        }
        if ($target === null && (int) $node['update_reboot'] !== 1) {
            $this->finish($node, null, 'Already on the newest build', $now);
            return [];
        }
        $this->db->update('edge_nodes', [
            'update_state' => 'draining', 'update_id' => bin2hex(random_bytes(8)), 'update_target' => $target,
            'update_step_at' => gmdate('Y-m-d H:i:s', $now),
            'update_message' => 'Out of DNS; waiting for resolvers to let go before ' . ($target !== null ? "installing {$target}" : 'restarting'),
        ], 'id = ?', [$node['id']]);
        $this->switcher()->resyncDns(null);
        return ["edge server {$node['name']} left DNS to be " . ($target !== null ? "updated to {$target}" : 'restarted')];
    }

    /** @param array<string, mixed> $node @param array<string, mixed> $s @return list<string> */
    private function drained(array $node, int $step, array $s, int $now): array
    {
        if ($now - $step < $s['drain_seconds']) {
            return [];
        }
        $what = $node['update_target'] !== null ? "Installing {$node['update_target']}" . ((int) $node['update_reboot'] ? ', then restarting' : '') : 'Restarting the server';
        $this->db->update('edge_nodes', ['update_state' => 'updating', 'update_step_at' => gmdate('Y-m-d H:i:s', $now), 'update_message' => $what], 'id = ?', [$node['id']]);
        return ["edge server {$node['name']}: " . lcfirst($what)];
    }

    /** @param array<string, mixed> $node @param array<string, mixed> $s @return list<string> */
    private function updated(array $node, int $step, array $s, int $now): array
    {
        $r = json_decode((string) ($node['report'] ?? ''), true) ?: [];
        $result = is_array($r['update'] ?? null) ? $r['update'] : null;
        if ($result !== null && (string) ($result['id'] ?? '') === (string) $node['update_id'] && empty($result['ok'])) {
            $why = (string) ($result['error'] ?? 'it gave no reason');
            $this->finish($node, 'failed', "The edge refused or undid the update: {$why}", $now);
            return ["update of {$node['name']} failed: {$why}"];
        }
        $reportAt = strtotime(str_replace(['T', 'Z'], [' ', ''], (string) ($r['at'] ?? '')) . ' UTC') ?: 0;
        $uptime = (int) ($r['system']['uptime_seconds'] ?? 0);
        $builtOk = $node['update_target'] === null || self::same((string) $node['version'], (string) $node['update_target']);
        $bootedOk = (int) $node['update_reboot'] !== 1 || ($reportAt > $step && $uptime > 0 && $reportAt - $uptime >= $step - 5);
        if ($builtOk && $bootedOk && $reportAt > $step) {
            $this->db->update('edge_nodes', ['update_state' => 'checking', 'update_step_at' => gmdate('Y-m-d H:i:s', $now), 'update_message' => 'Checking sites answer through it'], 'id = ?', [$node['id']]);
            return ["edge server {$node['name']} " . ($node['update_target'] !== null ? "runs {$node['update_target']}" : 'restarted') . '; checking it'];
        }
        if ($now - $step > $s['timeout_minutes'] * 60) {
            $this->finish($node, 'failed', "It didn't finish within {$s['timeout_minutes']} minutes. It still runs " . ($node['version'] ?: 'an unknown build') . '.', $now);
            return ["update of {$node['name']} timed out"];
        }
        return [];
    }

    /** @param array<string, mixed> $node @param array<string, mixed> $s @return list<string> */
    private function checked(array $node, int $step, array $s, int $now): array
    {
        $checked = strtotime((string) ($node['probe_checked_at'] ?? '') . ' UTC') ?: 0;
        if ($checked > $step && (int) $node['probe_failures'] === 0 && $node['down_since'] === null) {
            $done = $node['update_target'] !== null ? "Updated to {$node['update_target']}" . ((int) $node['update_reboot'] ? ' and restarted' : '') : 'Restarted';
            $this->finish($node, null, $done, $now);
            return ["edge server {$node['name']} is back in DNS: " . lcfirst($done)];
        }
        if ($now - $step > $s['check_minutes'] * 60) {
            $this->finish($node, 'failed', "Sites didn't answer through it within {$s['check_minutes']} minutes of the update.", $now);
            return ["edge server {$node['name']} doesn't answer after its update"];
        }
        return [];
    }

    /** Ends an update: back into DNS (the fallback check keeps it out if it doesn't answer). @param array<string, mixed> $node */
    private function finish(array $node, ?string $state, string $message, int $now): void
    {
        $this->db->update('edge_nodes', [
            'update_state' => $state, 'update_step_at' => gmdate('Y-m-d H:i:s', $now), 'update_message' => mb_substr($message, 0, 500),
        ] + ($state === null ? ['update_done_at' => gmdate('Y-m-d H:i:s', $now)] : []), 'id = ?', [$node['id']]);
        if (in_array($node['update_state'], self::OUT_OF_DNS, true)) {
            $this->switcher()->resyncDns(null);
        }
        $this->system->log("edge update {$node['name']}: {$message}");
    }

    private function switcher(): EdgeSwitch
    {
        return new EdgeSwitch($this->db, $this->jobs, $this->system);
    }
}

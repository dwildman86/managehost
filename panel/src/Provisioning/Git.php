<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/**
 * Fetching application code. Each server keeps a root-owned bare mirror per
 * site and exports exact commits from it with `git archive`, so releases never
 * contain a .git directory and no repository hooks ever run.
 */
final class Git
{
    public function __construct(private readonly System $system)
    {
    }

    public static function validRepo(string $url): bool
    {
        if (preg_match('#^git@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+$#', $url)
            || preg_match('#^ssh://git@[A-Za-z0-9.-]+(:\d{1,5})?/[A-Za-z0-9._/-]+$#', $url)
            || preg_match('#^https://[A-Za-z0-9.-]+(:\d{1,5})?/[A-Za-z0-9._/-]+$#', $url)) {
            return !str_contains($url, '..');
        }
        // Local repositories are for tests and air-gapped setups only.
        return (bool) Config::get('deploy.allow_local_repos', false) && preg_match('#^file:///[A-Za-z0-9._/-]+$#', $url) === 1 && !str_contains($url, '..');
    }

    public static function validBranch(string $branch): bool
    {
        return preg_match('#^[A-Za-z0-9._/-]{1,200}$#', $branch) === 1 && !str_contains($branch, '..') && !str_starts_with($branch, '-') && !str_ends_with($branch, '.lock');
    }

    /** Create or update the mirror. $privateKey is an OpenSSH deploy key (or null for public repos). */
    public function mirror(string $cache, string $repo, ?string $privateKey): void
    {
        if (!self::validRepo($repo)) {
            throw new ProvisioningException('Refusing to fetch from an invalid repository URL');
        }
        $this->system->ensureDir(dirname($cache), 0700, 'root', 'root');
        $this->withKey($privateKey, function (array $env) use ($cache, $repo): void {
            if (is_dir("{$cache}/objects")) {
                $this->system->run(['git', '--git-dir', $cache, 'remote', 'set-url', 'origin', $repo]);
                $this->system->run(['git', '--git-dir', $cache, 'fetch', '--prune', '--quiet', 'origin', '+refs/heads/*:refs/heads/*'], true, null, $env);
            } else {
                $this->system->run(['git', 'clone', '--mirror', '--quiet', '--', $repo, $cache], true, null, $env);
            }
        });
    }

    /** @return array{sha: string, message: string} */
    public function resolve(string $cache, string $ref): array
    {
        if (!preg_match('/^[0-9a-f]{40}$/', $ref) && !self::validBranch($ref)) {
            throw new ProvisioningException('Invalid branch or commit');
        }
        [$code, $out] = $this->system->run(['git', '--git-dir', $cache, 'rev-parse', '--verify', '--quiet', $ref . '^{commit}'], false);
        $sha = trim($out);
        if ($code !== 0 || !preg_match('/^[0-9a-f]{40}$/', $sha)) {
            throw new ProvisioningException("{$ref} was not found in the repository");
        }
        [, $message] = $this->system->run(['git', '--git-dir', $cache, 'log', '-1', '--format=%s', $sha]);
        return ['sha' => $sha, 'message' => mb_substr(trim($message), 0, 500)];
    }

    /** Is $sha on $branch? Webhook deliveries name a commit; it must belong to the configured branch. */
    public function onBranch(string $cache, string $sha, string $branch): bool
    {
        [$code] = $this->system->run(['git', '--git-dir', $cache, 'merge-base', '--is-ancestor', $sha, 'refs/heads/' . $branch], false);
        return $code === 0;
    }

    /** Write the tree of $sha into $dest (which must exist and be empty). */
    public function export(string $cache, string $sha, string $dest): void
    {
        $tar = Paths::runDir() . '/export-' . bin2hex(random_bytes(6)) . '.tar';
        $this->system->ensureDir(Paths::runDir(), 0700, 'root', 'root');
        try {
            $this->system->run(['git', '--git-dir', $cache, 'archive', '--format=tar', '-o', $tar, $sha]);
            $this->system->run(['tar', '-xf', $tar, '-C', $dest, '--no-same-owner', '--no-same-permissions']);
        } finally {
            @unlink($tar);
        }
    }

    /** @param callable(array<string, string>): void $fn */
    private function withKey(?string $privateKey, callable $fn): void
    {
        $env = ['GIT_TERMINAL_PROMPT' => '0', 'GIT_ASKPASS' => '/bin/true'];
        $keyFile = null;
        $known = rtrim((string) Config::get('paths.known_hosts', '/var/lib/managehost-agent/known_hosts'), '/');
        if ($privateKey !== null && $privateKey !== '') {
            $this->system->ensureDir(Paths::runDir(), 0700, 'root', 'root');
            $keyFile = Paths::runDir() . '/deploy-' . bin2hex(random_bytes(6));
            $old = umask(0077);
            file_put_contents($keyFile, $privateKey);
            umask($old);
        }
        $env['GIT_SSH_COMMAND'] = 'ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new'
            . ' -o UserKnownHostsFile=' . escapeshellarg($known)
            . ($keyFile ? ' -i ' . escapeshellarg($keyFile) : ' -o IdentityFile=none');
        try {
            $fn($env);
        } finally {
            if ($keyFile !== null) {
                @file_put_contents($keyFile, str_repeat("\0", strlen((string) $privateKey)));
                @unlink($keyFile);
            }
        }
    }
}

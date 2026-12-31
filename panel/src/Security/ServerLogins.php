<?php
declare(strict_types=1);

namespace ManageHost\Security;

use ManageHost\Core\Database;
use ManageHost\Core\SshKey;
use ManageHost\Core\ValidationException;
use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\System;
use ManageHost\Services\JobQueue;

/**
 * Administrators' own Linux logins on every server. On their Account page an
 * admin sets a username and their SSH keys (behind re-entering their
 * password or passkey); the control worker sends the whole set to every
 * server whenever it changes, and to each new server as it joins.
 *
 * On a server each login is a normal user in the mh-admins group: keys only
 * (no password), sudo without a password, its keys in its own
 * ~/.ssh/authorized_keys, written by ManageHost (keys added by hand there are
 * replaced). A login that's removed, or whose admin is switched off or
 * stops being an admin, is locked and its keys taken away; its home is kept.
 * An account that already exists on a server and isn't one of ours is never
 * touched: that server reports it, and the others carry on.
 */
final class ServerLogins
{
    public const GROUP = 'mh-admins';
    public const OFF_GROUP = 'mh-admins-off';
    public const MAX_KEYS = 10;
    private const SUDOERS = '/etc/sudoers.d/managehost-admins';
    private const NAME = '/^[a-z][a-z0-9_-]{1,31}$/D';
    /** Names a login can't take: system accounts and what ManageHost itself uses. */
    private const RESERVED = ['root', 'admin', 'administrator', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail', 'news', 'uucp',
        'proxy', 'www-data', 'backup', 'list', 'irc', 'nobody', 'systemd-network', 'systemd-resolve', 'messagebus', 'syslog', 'sshd', 'ubuntu',
        'mysql', 'redis', 'nginx', 'postfix', 'clamav', 'managehost', 'mh-agent', 'ghostparse', 'git', 'ftp', 'sftp', 'support', 'test', 'user'];

    public function __construct(private readonly Database $db)
    {
    }

    /** @return list<array{id: int, name: string, public_key: string, fingerprint: string, created_at: string}> */
    public function keys(int $userId): array
    {
        return $this->db->all('SELECT * FROM admin_ssh_keys WHERE user_id = ? ORDER BY id', [$userId]);
    }

    /**
     * Save an admin's username and keys (one OpenSSH public key per line),
     * replacing what was there. Servers follow within a minute or two.
     * @param array<string, mixed> $user the admin
     */
    public function save(array $user, string $name, string $keysText, JobQueue $jobs, ?int $actor = null): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            throw new ValidationException(['unix_user' => 'Only administrators have logins on the servers.']);
        }
        $name = strtolower(trim($name));
        $errors = [];
        if ($error = $this->nameError($name, (int) $user['id'])) {
            $errors['unix_user'] = $error;
        }
        $keys = [];
        foreach (preg_split('/\R/', $keysText) ?: [] as $n => $line) {
            if (trim($line) === '' || str_starts_with(trim($line), '#')) {
                continue;
            }
            $key = SshKey::parse(trim($line));
            if ($key === null) {
                $errors['ssh_keys'] = 'Line ' . ($n + 1) . " isn't an OpenSSH public key (ssh-ed25519, ecdsa or RSA of 2048 bits or more), without options.";
                break;
            }
            $keys[$key->fingerprint()] = $key;
        }
        if (!$errors && $keys === []) {
            $errors['ssh_keys'] = 'Add at least one public key. To remove your login from the servers, use Remove instead.';
        }
        if (count($keys) > self::MAX_KEYS) {
            $errors['ssh_keys'] = 'At most ' . self::MAX_KEYS . ' keys.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $this->db->transaction(function (Database $db) use ($user, $name, $keys): void {
            $db->update('users', ['unix_user' => $name], 'id = ?', [$user['id']]);
            $db->query('DELETE FROM admin_ssh_keys WHERE user_id = ?', [$user['id']]);
            foreach ($keys as $fp => $key) {
                $db->insert('admin_ssh_keys', [
                    'user_id' => $user['id'], 'name' => mb_substr($key->comment ?: 'key', 0, 100),
                    'public_key' => $key->line(), 'fingerprint' => $fp, 'created_at' => gmdate('Y-m-d H:i:s'),
                ]);
            }
        });
        $this->sync($jobs, $actor);
    }

    /** Take an admin's login off every server. @param array<string, mixed> $user */
    public function remove(array $user, JobQueue $jobs, ?int $actor = null): void
    {
        $this->db->transaction(function (Database $db) use ($user): void {
            $db->update('users', ['unix_user' => null], 'id = ?', [$user['id']]);
            $db->query('DELETE FROM admin_ssh_keys WHERE user_id = ?', [$user['id']]);
        });
        $this->sync($jobs, $actor);
    }

    public function nameError(string $name, int $userId): ?string
    {
        if (!preg_match(self::NAME, $name)) {
            return 'Use 2 to 32 lowercase letters, digits, - or _, starting with a letter.';
        }
        if (in_array($name, self::RESERVED, true) || str_starts_with($name, 'mh-') || str_starts_with($name, 'systemd-')) {
            return 'That name is used by the system. Choose another, such as your first name.';
        }
        if ($this->db->scalar('SELECT 1 FROM users WHERE unix_user = ? AND id <> ?', [$name, $userId])) {
            return 'Another administrator has that name.';
        }
        if ($this->db->scalar('SELECT 1 FROM sites WHERE system_user = ?', [$name])) {
            return 'A site uses that name for its own account. Choose another.';
        }
        return null;
    }

    /**
     * Every login the servers should have: active admins with a username and keys.
     * @return list<array{name: string, keys: list<string>}>
     */
    public function desired(): array
    {
        $out = [];
        foreach ($this->db->all("SELECT id, unix_user FROM users WHERE role = 'admin' AND is_active = 1 AND unix_user IS NOT NULL ORDER BY unix_user") as $u) {
            $keys = array_column($this->keys((int) $u['id']), 'public_key');
            if ($keys !== []) {
                $out[] = ['name' => (string) $u['unix_user'], 'keys' => array_values(array_map('strval', $keys))];
            }
        }
        return $out;
    }

    /**
     * Control, every minute and after each change: servers that don't have
     * the current set get it. Switching an admin off or changing their role
     * changes the set too, so it reaches the servers without anything else.
     * @return int servers sent to
     */
    public function sync(JobQueue $jobs, ?int $actor = null): int
    {
        $users = $this->desired();
        $hash = hash('sha256', json_encode($users, JSON_THROW_ON_ERROR));
        $n = 0;
        foreach ($this->db->all(
            "SELECT id FROM servers WHERE status = 'active' AND (role = 'control' OR public_key IS NOT NULL) AND (logins_hash IS NULL OR logins_hash <> ?) ORDER BY id",
            [$hash],
        ) as $s) {
            $jobs->dispatch('server.logins', ['users' => $users], $actor, null, null, (int) $s['id']);
            $this->db->update('servers', ['logins_hash' => $hash], 'id = ?', [$s['id']]);
            $n++;
        }
        return $n;
    }

    /**
     * How the last change went on each server.
     * @return list<array{server: string, status: string, error: ?string, at: ?string}>
     */
    public function status(): array
    {
        $out = [];
        foreach ($this->db->all("SELECT id, name FROM servers WHERE status = 'active' AND (role = 'control' OR public_key IS NOT NULL) ORDER BY role = 'control' DESC, name") as $s) {
            $job = $this->db->first("SELECT status, log, finished_at, created_at FROM jobs WHERE type = 'server.logins' AND server_id = ? ORDER BY id DESC LIMIT 1", [$s['id']]);
            $error = null;
            if (($job['status'] ?? '') === 'failed' && preg_match_all('/ERROR: (.*)$/m', (string) $job['log'], $m)) {
                $error = (string) end($m[1]);
            }
            $out[] = ['server' => (string) $s['name'], 'status' => (string) ($job['status'] ?? 'none'), 'error' => $error, 'at' => $job['finished_at'] ?? $job['created_at'] ?? null];
        }
        return $out;
    }

    // ------------------------------------------------------------ on each server (root)

    /**
     * The server job: make the logins match the list exactly.
     * @param list<array{name: string, keys: list<string>}> $users
     */
    public static function apply(System $system, array $users): void
    {
        foreach ([self::GROUP, self::OFF_GROUP] as $group) {
            if (posix_getgrnam($group) === false) {
                $system->run(['groupadd', '--system', $group]);
            }
        }
        $sudoers = '# Managed by ManageHost: administrators\' logins (Account page) sign in with keys only, so sudo asks for no password.' . "\n"
            . '%' . self::GROUP . " ALL=(ALL:ALL) NOPASSWD: ALL\n";
        if (@file_get_contents(self::SUDOERS) !== $sudoers) {
            $tmp = self::SUDOERS . '.new';
            $system->writeFile($tmp, $sudoers, 0440, 'root', 'root');
            $system->run(['visudo', '-cqf', $tmp]);
            $system->run(['mv', '-f', $tmp, self::SUDOERS]);
        }
        $problems = [];
        $wanted = [];
        foreach ($users as $u) {
            $name = (string) ($u['name'] ?? '');
            if (!preg_match(self::NAME, $name) || in_array($name, self::RESERVED, true)) {
                $problems[] = "{$name}: not a name ManageHost will use";
                continue;
            }
            $keys = [];
            foreach ((array) ($u['keys'] ?? []) as $line) {
                if (($k = SshKey::parse((string) $line)) !== null) {
                    $keys[] = $k->line();
                }
            }
            $wanted[$name] = true;
            $pw = posix_getpwnam($name);
            if ($pw !== false && !self::ours($name)) {
                $problems[] = "{$name}: an account with that name already exists on this server and wasn't made by ManageHost, so it was left alone";
                continue;
            }
            if ($pw === false) {
                $system->run(['useradd', '--create-home', '--shell', '/bin/bash', '--groups', self::GROUP, '--comment', 'ManageHost administrator', $name]);
            } else {
                $system->run(['usermod', '--shell', '/bin/bash', '--expiredate', '', '--append', '--groups', self::GROUP, $name]);
                $system->run(['gpasswd', '--delete', $name, self::OFF_GROUP], false);
            }
            // No password at all (keys only), but not "locked", which some sshd setups refuse.
            $system->run(['usermod', '--password', '*', $name]);
            self::writeKeys($system, $name, $keys);
        }
        // Logins that were ours and aren't wanted any more: locked, keys gone, home kept.
        foreach ((array) (posix_getgrnam(self::GROUP)['members'] ?? []) as $member) {
            if (!isset($wanted[$member])) {
                self::writeKeys($system, (string) $member, []);
                $system->run(['usermod', '--lock', '--expiredate', '1', '--append', '--groups', self::OFF_GROUP, (string) $member]);
                $system->run(['gpasswd', '--delete', (string) $member, self::GROUP]);
                $system->run(['pkill', '-KILL', '-u', (string) $member], false);
            }
        }
        // CIS Phase B, where confirmed: root login follows whether an administrator login with a key is here.
        try {
            if (($msg = (new SshHardening($system))->reapply()) !== null) {
                $system->log($msg);
            }
        } catch (\Throwable $e) {
            $problems[] = 'SSH settings: ' . $e->getMessage();
        }
        if ($problems) {
            throw new ProvisioningException(implode('; ', $problems));
        }
    }

    /** A login ManageHost made: in our group, or our "removed" group. */
    private static function ours(string $name): bool
    {
        foreach ([self::GROUP, self::OFF_GROUP] as $group) {
            if (in_array($name, (array) (posix_getgrnam($group)['members'] ?? []), true)) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $keys */
    private static function writeKeys(System $system, string $name, array $keys): void
    {
        $pw = posix_getpwnam($name);
        if ($pw === false) {
            return;
        }
        $dir = rtrim((string) $pw['dir'], '/') . '/.ssh';
        $group = (string) (posix_getgrgid((int) $pw['gid'])['name'] ?? $name);
        $system->ensureDir($dir, 0700, $name, $group);
        $system->writeFile($dir . '/authorized_keys', "# Managed by ManageHost (Account page, Server login). Keys added here by hand are replaced.\n" . implode("\n", $keys) . ($keys ? "\n" : ''), 0600, $name, $group);
    }
}

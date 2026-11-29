<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

use ManageHost\Core\Config;

/** Every filesystem location the worker writes to, in one place. */
final class Paths
{
    public static function sitesRoot(): string
    {
        return rtrim((string) Config::get('paths.sites_root', '/home/sites'), '/');
    }

    public static function siteHome(string $systemUser): string
    {
        return self::sitesRoot() . '/' . $systemUser;
    }

    public static function nginxSite(string $domain): string
    {
        return rtrim((string) Config::get('paths.nginx_sites', '/etc/nginx/managehost/sites'), '/') . "/{$domain}.conf";
    }

    public static function fpmPool(string $phpVersion, string $systemUser): string
    {
        return "/etc/php/{$phpVersion}/fpm/pool.d/managehost-{$systemUser}.conf";
    }

    public static function fpmSocket(string $systemUser): string
    {
        return "/run/php/managehost-{$systemUser}.sock";
    }

    public static function sslDir(): string
    {
        return rtrim((string) Config::get('paths.ssl', '/etc/managehost/ssl'), '/');
    }

    public static function certificate(string $domain): string
    {
        return self::sslDir() . "/{$domain}.crt";
    }

    public static function privateKey(string $domain): string
    {
        return self::sslDir() . "/{$domain}.key";
    }

    public static function originPullCa(): string
    {
        return self::sslDir() . '/cloudflare-origin-pull-ca.pem';
    }

    public static function sshKeysDir(): string
    {
        return rtrim((string) Config::get('paths.ssh_keys', '/etc/ssh/managehost_keys'), '/');
    }

    public static function sshKeys(string $systemUser): string
    {
        return self::sshKeysDir() . '/' . $systemUser;
    }

    public static function htpasswd(string $domain): string
    {
        return rtrim((string) Config::get('paths.htpasswd', '/etc/nginx/managehost/htpasswd'), '/') . "/{$domain}";
    }

    /**
     * Distinguishes the services of several agents running on one machine
     * (the integration tests). Always empty in production.
     */
    public static function instanceSuffix(): string
    {
        $s = (string) Config::get('node.instance_suffix', '');
        return preg_match('/^[a-z0-9-]{0,16}$/', $s) ? $s : '';
    }

    public static function supervisorConf(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.supervisor', '/etc/supervisor/conf.d'), '/') . "/managehost-{$systemUser}" . self::instanceSuffix() . '.conf';
    }

    /** Supervisor program-name prefix for a site's services. */
    public static function programPrefix(string $systemUser): string
    {
        return $systemUser . self::instanceSuffix();
    }

    public static function cronFile(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.cron', '/etc/cron.d'), '/') . '/managehost-' . str_replace('_', '-', $systemUser) . self::instanceSuffix();
    }

    public static function redisConf(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.redis', '/etc/managehost-redis'), '/') . "/{$systemUser}" . self::instanceSuffix() . '.conf';
    }

    /** Root-only working directory for short-lived secrets (deploy keys during a fetch). */
    public static function runDir(): string
    {
        return rtrim((string) Config::get('paths.run', '/run/managehost'), '/');
    }

    /** Root-owned bare mirrors of deploy repositories (never inside a customer home). */
    public static function repoCache(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.repo_cache', '/var/lib/managehost-agent/repos'), '/') . '/' . $systemUser . '.git';
    }

    /** A directory whose `php` is the site's PHP version, put first on PATH for builds. */
    public static function phpBinDir(string $phpVersion): string
    {
        return rtrim((string) Config::get('paths.php_bins', '/var/lib/managehost-agent/php'), '/') . '/' . $phpVersion;
    }

    public static function backups(): string
    {
        return rtrim((string) Config::get('paths.backups', '/var/backups/managehost'), '/');
    }
}

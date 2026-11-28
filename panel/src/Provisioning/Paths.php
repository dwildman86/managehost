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

    public static function supervisorConf(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.supervisor', '/etc/supervisor/conf.d'), '/') . "/managehost-{$systemUser}.conf";
    }

    public static function cronFile(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.cron', '/etc/cron.d'), '/') . '/managehost-' . str_replace('_', '-', $systemUser);
    }

    public static function redisConf(string $systemUser): string
    {
        return rtrim((string) Config::get('paths.redis', '/etc/managehost/redis'), '/') . "/{$systemUser}.conf";
    }

    public static function backups(): string
    {
        return rtrim((string) Config::get('paths.backups', '/var/backups/managehost'), '/');
    }
}

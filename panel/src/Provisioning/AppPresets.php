<?php
declare(strict_types=1);

namespace ManageHost\Provisioning;

/**
 * Settings for applications ManageHost knows, applied together from a site's
 * Deployments tab. A preset may serve the repository's top folder ("."), which
 * plain sites can't: it then lists the paths nginx must never serve.
 *
 * GhostParse Desk (github.com/…/webmail): a flat PHP app made for shared
 * hosting, where .htaccess hides its private files. Here:
 *  - nginx denies app/, storage/, tests/, vendor/ and the private files;
 *  - sw.js and manifest.php are never cached (installed apps update with each deploy);
 *  - storage/ (Files, imports) is a shared path, so it survives deploys and can
 *    live on network storage;
 *  - the settings file with the encryption key lives in shared/desk/ (WEBMAIL_CONFIG),
 *    outside every release and inside the site's backups;
 *  - Desk doesn't replace its own files (DESK_UPDATES=git): updates are deploys;
 *  - due.php runs every minute (scheduled email, snoozes, reminders);
 *  - the WAF leaves GhostParse's signed deliveries alone, and checks Desk's API except the fields that carry
 *    free text (email, notes, documents) and the raw bytes of uploads.
 */
final class AppPresets
{
    public const DESK = 'ghostparse-desk';
    public const LABELS = [self::DESK => 'GhostParse Desk'];

    /** Where Desk's settings file lives, under the site's home. */
    public const DESK_CONFIG = 'shared/desk/config.php';

    public static function valid(?string $preset): bool
    {
        return $preset === null || $preset === '' || isset(self::LABELS[$preset]);
    }

    /** @param array<string, mixed> $site */
    public static function of(array $site): ?string
    {
        $p = (string) ($site['app_preset'] ?? '');
        return isset(self::LABELS[$p]) ? $p : null;
    }

    /** The deployment settings a preset needs. @return array{docroot: string, shared_paths: list<string>, scheduler: string} */
    public static function deploy(string $preset): array
    {
        return match ($preset) {
            self::DESK => ['docroot' => '.', 'shared_paths' => ['storage'], 'scheduler' => 'php due.php'],
        };
    }

    /**
     * What the site's nginx server block adds.
     * @param array<string, mixed> $site
     * @return array{deny_dirs: list<string>, deny_files: list<string>, nocache_static: list<string>, nocache_php: list<string>}
     */
    public static function nginx(array $site): array
    {
        return match (self::of($site)) {
            self::DESK => [
                'deny_dirs' => ['app', 'storage', 'tests', 'vendor', 'dist', 'node_modules'],
                'deny_files' => ['config.php', 'config.php.tmp', 'setup-preset.php', 'install-cli.php', 'security-reset.php', 'composer.json', 'composer.lock',
                    'phpunit.xml', 'README.md', 'CHANGELOG.md', 'build.sh', 'package.json', 'package-lock.json'],
                'nocache_static' => ['sw.js'],
                'nocache_php' => ['manifest.php'],
            ],
            default => ['deny_dirs' => [], 'deny_files' => [], 'nocache_static' => [], 'nocache_php' => []],
        };
    }

    /**
     * Environment for the site's PHP-FPM pool.
     * @param array<string, mixed> $site
     * @return array<string, string>
     */
    public static function phpEnv(array $site, string $home): array
    {
        return match (self::of($site)) {
            self::DESK => ['WEBMAIL_CONFIG' => "{$home}/" . self::DESK_CONFIG, 'DESK_UPDATES' => 'git'],
            default => [],
        };
    }

    /** Private folders created in the site's home (as the site user). @param array<string, mixed> $site @return list<string> */
    public static function privateDirs(array $site): array
    {
        return match (self::of($site)) {
            self::DESK => [dirname(self::DESK_CONFIG)],
            default => [],
        };
    }

    /** Every kind of attack the Core Rule Set looks for in text. */
    private const TEXT_ATTACKS = 'attack-xss,attack-sqli,attack-rce,attack-lfi,attack-rfi,attack-injection-php';

    /**
     * WAF exclusions the preset adds: [path, rules, fields, note]. Desk sends almost everything through
     * api.php?a=<action>, so each is limited to the actions and fields that carry free text (email, notes,
     * documents, imports) or raw file bytes. Everything else Desk receives keeps the full rule set.
     * Worked out by replaying Desk's own requests through ModSecurity and the CRS (docs/DESK.md).
     * @return list<array{string, string, string, string}>
     */
    public static function wafExclusions(string $preset): array
    {
        return match ($preset) {
            self::DESK => [
                ['/webhook.php', '920000-949999', '', 'GhostParse Desk: email deliveries are signed by GhostParse and checked by Desk'],
                ['/api.php', 'attack-sqli,attack-xss,attack-rce,attack-injection-php', 'ARGS:json.password ARGS:json.current ARGS:json.new ARGS:json.confirm ARGS:json.confirm_password ARGS:json.p12_password',
                    'GhostParse Desk: passwords can contain anything; they are hashed or used to sign in, never queried'],
                ['/api.php?a=send,draft,scheduled,templates/save,push/action', self::TEXT_ATTACKS, 'ARGS:json.html ARGS:json.text ARGS:json.subject',
                    'GhostParse Desk: emails being written (HTML from the editor, pasted code and logs)'],
                ['/api.php?a=team/draft/start,team/draft/save', self::TEXT_ATTACKS, 'ARGS:json.fields.html ARGS:json.fields.text ARGS:json.fields.subject',
                    'GhostParse Desk: replies written together by the team'],
                ['/api.php?a=team/note,files/comments', self::TEXT_ATTACKS, 'ARGS:json.body', 'GhostParse Desk: team notes and comments on files'],
                ['/api.php?a=mailbox/signature', 'attack-xss,attack-sqli,attack-rce', 'ARGS:json.signature ARGS:json.disclaimer', 'GhostParse Desk: email signatures (HTML)'],
                ['/api.php?a=book/import', 'attack-xss,attack-sqli,attack-rce,attack-lfi', 'ARGS:json.text', 'GhostParse Desk: contacts imported from vCard or CSV files'],
                ['/api.php?a=calendar/import', 'attack-protocol,attack-xss,attack-sqli,attack-rce,attack-lfi', 'ARGS:json.ics', 'GhostParse Desk: calendars imported from .ics files'],
                ['/api.php?a=files/edit/sync', self::TEXT_ATTACKS, '', 'GhostParse Desk: documents and spreadsheets being edited (any text, formulas)'],
                ['/api.php?a=import/chunk,files/upload/piece', '920420', '', 'GhostParse Desk: files and mailbox imports are uploaded as raw bytes'],
                ['/share.php?a=upload/piece', '920420', '', 'GhostParse Desk: uploads to a shared folder are sent as raw bytes'],
                ['/call.php?a=voicemail', '920420,920470', '', 'GhostParse Desk: voicemail is recorded audio (audio/webm)'],
                ['/sign.php?a=sign', 'attack-xss', 'ARGS:json.image', 'GhostParse Desk: a drawn signature is a PNG data URL'],
                ['/share.php?a=unlock', 'attack-sqli,attack-xss,attack-rce,attack-injection-php', 'ARGS:password', 'GhostParse Desk: a shared link\'s password'],
            ],
            default => [],
        };
    }

    /**
     * Exclusions earlier versions of a preset added, removed when the preset is applied again: [path, rules].
     * @return list<array{string, string}>
     */
    public static function retiredWafExclusions(string $preset): array
    {
        return match ($preset) {
            // Switched every attack check off for the whole API (and still missed uploads and imports).
            self::DESK => [['/api.php', '930000-944999']],
            default => [],
        };
    }
}

<?php
declare(strict_types=1);

namespace ManageHost\Core;

use ManageHost\Controllers;

final class App
{
    public static function routes(): Router
    {
        $r = new Router();
        $guest = ['auth' => false];
        $admin = ['admin' => true];
        // Dangerous actions: the person confirms it's them again (passkey or code) if they haven't in the last few minutes.
        $confirm = ['confirm' => true];
        $adminConfirm = ['admin' => true, 'confirm' => true];

        $static = ['auth' => false, 'csrf' => false, 'session' => false];
        $r->get('/manifest.webmanifest', [Controllers\PwaController::class, 'manifest'], $static);
        $r->get('/sw.js', [Controllers\PwaController::class, 'serviceWorker'], $static);
        $r->get('/offline', [Controllers\PwaController::class, 'offline'], $static);
        $r->get('/login', [Controllers\AuthController::class, 'showLogin'], $guest);
        $r->post('/login', [Controllers\AuthController::class, 'login'], $guest);
        // Self-service sign-up (billing.signup): the form, then the link in the confirmation email.
        $r->get('/signup', [Controllers\SignupController::class, 'show'], $guest);
        $r->post('/signup', [Controllers\SignupController::class, 'store'], $guest);
        $r->get('/signup/verify', [Controllers\SignupController::class, 'showVerify'], $guest);
        $r->post('/signup/verify', [Controllers\SignupController::class, 'verify'], $guest);
        $r->get('/login/2fa', [Controllers\AuthController::class, 'showTwoFactor'], ['auth' => false]);
        $r->post('/login/2fa', [Controllers\AuthController::class, 'verifyTwoFactor'], ['auth' => false]);
        $r->post('/logout', [Controllers\AuthController::class, 'logout'], ['setup' => true]);
        $r->post('/webauthn/login/options', [Controllers\PasskeyController::class, 'loginOptions'], ['auth' => false]);
        $r->post('/webauthn/login', [Controllers\PasskeyController::class, 'login'], ['auth' => false]);

        $r->get('/', [Controllers\DashboardController::class, 'index']);

        $r->get('/sites', [Controllers\SiteController::class, 'index']);
        $r->get('/sites/new', [Controllers\SiteController::class, 'create']);
        $r->post('/sites', [Controllers\SiteController::class, 'store']);
        $r->get('/sites/{id}', [Controllers\SiteController::class, 'show']);
        $r->post('/sites/{id}/php', [Controllers\SiteController::class, 'php']);
        $r->post('/sites/{id}/dns-check', [Controllers\EdgeController::class, 'dnsCheck']);
        $r->post('/sites/{id}/action', [Controllers\SiteController::class, 'action']);
        $r->post('/sites/{id}/delete', [Controllers\SiteController::class, 'destroy'], $confirm);
        $r->post('/sites/{id}/storage/network', [Controllers\SiteController::class, 'moveToNetwork'], $admin);
        $r->post('/sites/{id}/go-live', [Controllers\SiteController::class, 'goLive'], $admin);
        $r->post('/sites/{id}/owner', [Controllers\SiteController::class, 'owner'], $adminConfirm);
        $r->post('/sites/{id}/access', [Controllers\AccessController::class, 'mode']);
        $r->post('/sites/{id}/keys', [Controllers\AccessController::class, 'addKey'], $confirm);
        $r->post('/sites/{id}/keys/{key}/delete', [Controllers\AccessController::class, 'removeKey']);
        $r->post('/sites/{id}/ssh-allow', [Controllers\AccessController::class, 'allow']);
        $r->post('/sites/{id}/ssh-allow/{entry}/delete', [Controllers\AccessController::class, 'disallow']);

        $r->get('/databases', [Controllers\DatabaseController::class, 'index']);
        $r->post('/databases', [Controllers\DatabaseController::class, 'store']);
        $r->post('/databases/{id}/password', [Controllers\DatabaseController::class, 'password'], $confirm);
        $r->post('/databases/{id}/schema', [Controllers\DatabaseController::class, 'schema']);
        $r->post('/databases/{id}/rewind', [Controllers\DatabaseController::class, 'rewind'], $adminConfirm);
        $r->post('/databases/{id}/decoy', [Controllers\DatabaseController::class, 'decoy'], $admin);
        $r->post('/databases/{id}/decoy/remove', [Controllers\DatabaseController::class, 'removeDecoy'], $admin);
        $r->get('/databases/{id}/import', [Controllers\ImportController::class, 'show'], $admin);
        // The Data tab (instead of phpMyAdmin): changes check for a recent "confirm it's you" themselves.
        $r->get('/databases/{id}/data', [Controllers\DataController::class, 'show']);
        $r->get('/databases/{id}/data/tables', [Controllers\DataController::class, 'tables']);
        $r->get('/databases/{id}/data/structure', [Controllers\DataController::class, 'structure']);
        $r->get('/databases/{id}/data/rows', [Controllers\DataController::class, 'rows']);
        $r->get('/databases/{id}/data/history', [Controllers\DataController::class, 'history']);
        $r->post('/databases/{id}/data/query', [Controllers\DataController::class, 'query']);
        $r->post('/databases/{id}/data/row', [Controllers\DataController::class, 'save']);
        $r->post('/databases/{id}/data/row/delete', [Controllers\DataController::class, 'delete']);
        $r->post('/databases/{id}/data/saved', [Controllers\DataController::class, 'saveQuery']);
        $r->post('/databases/{id}/data/saved/{query}/delete', [Controllers\DataController::class, 'deleteQuery']);
        $r->get('/databases/{id}/exports', [Controllers\DataController::class, 'exports']);
        $r->post('/databases/{id}/exports', [Controllers\DataController::class, 'export']);
        $r->get('/exports/{id}/download', [Controllers\DataController::class, 'download']);
        $r->post('/databases/{id}/import', [Controllers\ImportController::class, 'start'], $adminConfirm);
        $r->get('/imports/{id}', [Controllers\ImportController::class, 'status'], $admin);
        $r->post('/imports/{id}/chunk', [Controllers\ImportController::class, 'chunk'], $admin);
        $r->post('/imports/{id}/complete', [Controllers\ImportController::class, 'complete'], $admin);
        $r->post('/imports/{id}/cancel', [Controllers\ImportController::class, 'cancel'], $admin);
        $r->post('/databases/{id}/delete', [Controllers\DatabaseController::class, 'destroy'], $confirm);

        $r->post('/sites/{id}/backups', [Controllers\BackupController::class, 'backupSite']);
        $r->post('/sites/{id}/backup-storage', [Controllers\BackupController::class, 'storageSave'], $confirm);
        $r->post('/sites/{id}/backup-storage/check', [Controllers\BackupController::class, 'storageCheck']);
        $r->post('/sites/{id}/backup-storage/pause', [Controllers\BackupController::class, 'storagePause']);
        $r->post('/sites/{id}/backup-storage/delete', [Controllers\BackupController::class, 'storageRemove'], $confirm);
        $r->post('/sites/{id}/backup-schedule', [Controllers\BackupController::class, 'schedule'], $admin);
        $r->post('/backups/{id}/restore', [Controllers\BackupController::class, 'restore'], $confirm);
        $r->post('/backups/{id}/download', [Controllers\BackupController::class, 'requestDownload'], $confirm);
        $r->post('/backups/{id}/test', [Controllers\BackupController::class, 'testRestore']);
        $r->post('/restore-tests/{id}/verdict', [Controllers\BackupController::class, 'restoreTestVerdict']);
        $r->post('/restore-tests/{id}/remove', [Controllers\BackupController::class, 'restoreTestRemove']);
        $r->get('/backups/downloads/{id}', [Controllers\BackupController::class, 'download']);
        $r->get('/backups', [Controllers\BackupController::class, 'index'], $admin);
        $r->post('/backups/server', [Controllers\BackupController::class, 'backupServer'], $admin);

        $r->get('/dns', [Controllers\DnsController::class, 'index']);
        $r->get('/dns/{id}', [Controllers\DnsController::class, 'show']);
        $r->get('/dns/{id}/edge', [Controllers\DnsController::class, 'edge']);
        $r->post('/dns/{id}/records', [Controllers\DnsController::class, 'store']);
        $r->post('/dns/{id}/records/{record}/proxy', [Controllers\DnsController::class, 'toggleProxy']);
        $r->post('/dns/{id}/records/{record}/delete', [Controllers\DnsController::class, 'destroy']);
        $r->post('/dns/{id}/refresh', [Controllers\DnsController::class, 'refresh']);
        $r->post('/dns/{id}/purge', [Controllers\DnsController::class, 'purge']);
        $r->post('/dns/{id}/security', [Controllers\DnsController::class, 'security']);
        $r->post('/dns/{id}/attack-mode/end', [Controllers\DnsController::class, 'endAttackMode'], $admin);
        $r->post('/dns/{id}/manage', [Controllers\DnsController::class, 'manage'], $admin);
        $r->post('/dns/{id}/release', [Controllers\DnsController::class, 'release'], $adminConfirm);
        $r->post('/dns/{id}/provider', [Controllers\DnsController::class, 'moveDns'], $adminConfirm);
        $r->post('/dns/{id}/provider/cancel', [Controllers\DnsController::class, 'cancelDnsMove'], $admin);

        $r->get('/security', [Controllers\SecurityController::class, 'checkup'], $admin);
        $r->post('/security/scans', [Controllers\SecurityController::class, 'scan'], $admin);
        $r->get('/security/edge', [Controllers\SecurityController::class, 'edge'], $admin);
        $r->get('/hud', [Controllers\HudController::class, 'show'], $admin);
        $r->get('/hud/data', [Controllers\HudController::class, 'data'], $admin);
        $r->get('/hud/noc', [Controllers\HudController::class, 'noc'], $admin);
        $r->get('/hud/noc/data', [Controllers\HudController::class, 'nocData'], $admin);
        $r->post('/hud/noc/alerts/{id}/take', [Controllers\HudController::class, 'take'], $admin);
        $r->post('/hud/noc/alerts/{id}/release', [Controllers\HudController::class, 'release'], $admin);
        $r->get('/security/map', [Controllers\SecurityController::class, 'map'], $admin);
        $r->get('/security/map/feed', [Controllers\SecurityController::class, 'mapFeed'], $admin);
        $r->get('/security/map/country/{cc}', [Controllers\SecurityController::class, 'mapCountry'], $admin);
        $r->get('/capacity', [Controllers\CapacityController::class, 'index'], $admin);
        $r->get('/security/events', [Controllers\SecurityController::class, 'events'], $admin);
        $r->get('/security/logs', [Controllers\SecurityController::class, 'logs'], $admin);
        $r->get('/security/logs/{id}', [Controllers\SecurityController::class, 'logs'], $admin);
        $r->post('/security/logs/{id}/reviewed', [Controllers\SecurityController::class, 'logReviewed'], $admin);
        $r->post('/sites/{id}/compromised/clear', [Controllers\SiteController::class, 'clearCompromised'], $adminConfirm);
        $r->post('/sites/{id}/freeze', [Controllers\ContainmentController::class, 'freeze'], $admin);
        $r->get('/sites/{id}/incident', [Controllers\IncidentController::class, 'show'], $admin);
        $r->post('/sites/{id}/incident', [Controllers\IncidentController::class, 'start'], $admin);
        $r->post('/sites/{id}/incident/evidence', [Controllers\IncidentController::class, 'evidence'], $admin);
        $r->get('/sites/{id}/incident/{incident}/evidence.tar.gz', [Controllers\IncidentController::class, 'download'], $adminConfirm);
        $r->post('/sites/{id}/incident/note', [Controllers\IncidentController::class, 'note'], $admin);
        $r->post('/sites/{id}/incident/ban', [Controllers\IncidentController::class, 'ban'], $admin);
        $r->post('/sites/{id}/incident/wordpress', [Controllers\IncidentController::class, 'wordpress'], $adminConfirm);
        $r->post('/sites/{id}/incident/rotate', [Controllers\IncidentController::class, 'rotate'], $adminConfirm);
        $r->post('/sites/{id}/incident/close', [Controllers\IncidentController::class, 'close'], $admin);
        $r->post('/sites/{id}/unfreeze', [Controllers\ContainmentController::class, 'unfreeze'], $adminConfirm);
        $r->get('/security/scans/{id}', [Controllers\SecurityController::class, 'showScan'], $admin);
        $r->post('/security/cis', [Controllers\SecurityController::class, 'cisScan'], $admin);
        $r->get('/security/cis/{id}', [Controllers\SecurityController::class, 'showCis'], $admin);
        $r->get('/security/cis/{id}/csv', [Controllers\SecurityController::class, 'cisCsv'], $admin);
        $r->get('/edge', [Controllers\EdgeController::class, 'index'], $admin);
        $r->get('/edge/rollout', [Controllers\EdgeRolloutController::class, 'index'], $admin);
        $r->post('/edge/rollout', [Controllers\EdgeRolloutController::class, 'add'], $adminConfirm);
        $r->post('/edge/rollout/pause', [Controllers\EdgeRolloutController::class, 'pause'], $admin);
        $r->post('/edge/rollout/{id}/promote', [Controllers\EdgeRolloutController::class, 'promote'], $adminConfirm);
        $r->post('/edge/rollout/{id}/rollback', [Controllers\EdgeRolloutController::class, 'rollback'], $admin);
        $r->post('/edge/rollout/{id}/remove', [Controllers\EdgeRolloutController::class, 'remove'], $admin);
        $r->get('/edge/learned', [Controllers\EdgeLearnController::class, 'index'], $admin);
        $r->post('/edge/learned/{id}', [Controllers\EdgeLearnController::class, 'decide'], $admin);
        $r->post('/edge/servers', [Controllers\EdgeController::class, 'add'], $admin);
        $r->post('/edge/servers/katapult', [Controllers\EdgeController::class, 'create'], $adminConfirm);
        $r->post('/edge/servers/katapult/build', [Controllers\EdgeController::class, 'buildSet'], $adminConfirm);
        $r->get('/edge/servers/{id}', [Controllers\EdgeController::class, 'show'], $admin);
        $r->post('/edge/servers/{id}/replace', [Controllers\EdgeController::class, 'replace'], $adminConfirm);
        $r->post('/edge/servers/{id}/update', [Controllers\EdgeController::class, 'update'], $adminConfirm);
        $r->post('/edge/servers/{id}/update/cancel', [Controllers\EdgeController::class, 'updateCancel'], $admin);
        $r->post('/edge/servers/update-all', [Controllers\EdgeController::class, 'updateAll'], $adminConfirm);
        $r->post('/edge/servers/{id}/destroy', [Controllers\EdgeController::class, 'destroy'], $adminConfirm);
        $r->post('/edge/servers/{id}/key', [Controllers\EdgeController::class, 'rotate'], $adminConfirm);
        $r->post('/edge/servers/{id}/status', [Controllers\EdgeController::class, 'status'], $adminConfirm);
        $r->get('/firewall', [Controllers\FirewallController::class, 'index'], $admin);
        $r->post('/firewall/ban', [Controllers\FirewallController::class, 'ban'], $admin);
        $r->post('/firewall/unban', [Controllers\FirewallController::class, 'unban'], $adminConfirm);
        $r->post('/firewall/reconcile', [Controllers\FirewallController::class, 'reconcile'], $admin);
        $r->post('/firewall/sync-zones', [Controllers\FirewallController::class, 'syncZones'], $admin);

        $r->get('/sites/{id}/deploy', [Controllers\DeployController::class, 'show']);
        $r->post('/sites/{id}/deploy', [Controllers\DeployController::class, 'deploy']);
        $r->post('/sites/{id}/deploy/settings', [Controllers\DeployController::class, 'settings'], $adminConfirm);
        $r->post('/sites/{id}/deploy/key', [Controllers\DeployController::class, 'rotateKey'], $admin);
        $r->post('/sites/{id}/deploy/guard', [Controllers\DeployController::class, 'guard'], $admin);
        $r->post('/sites/{id}/deploy/code-checks', [Controllers\DeployController::class, 'codeChecks'], $admin);
        $r->post('/sites/{id}/deploy/drift', [Controllers\DeployController::class, 'driftCheck'], $admin);
        $r->get('/sites/{id}/code-checks/{check}', [Controllers\DeployController::class, 'check']);
        $r->post('/sites/{id}/deploy/webhook', [Controllers\DeployController::class, 'rotateWebhook'], $admin);
        $r->post('/sites/{id}/deploy/{deployment}/rollback', [Controllers\DeployController::class, 'rollback']);
        $r->get('/deployments/{id}', [Controllers\DeployController::class, 'deployment']);
        $r->get('/sites/{id}/metrics', [Controllers\ObserveController::class, 'metrics']);
        $r->get('/sites/{id}/logs', [Controllers\ObserveController::class, 'logs']);
        $r->get('/sites/{id}/errors', [Controllers\ErrorController::class, 'index']);
        $r->get('/sites/{id}/packages', [Controllers\PackageController::class, 'index']);
        $r->get('/sites/{id}/traces', [Controllers\TraceController::class, 'index']);
        $r->get('/sites/{id}/traces/{trace}', [Controllers\TraceController::class, 'show']);
        $r->get('/sites/{id}/errors/{issue}', [Controllers\ErrorController::class, 'show']);
        $r->post('/sites/{id}/errors/{issue}/status', [Controllers\ErrorController::class, 'status']);
        $r->get('/sites/{id}/console', [Controllers\ConsoleController::class, 'show'], $admin);
        $r->post('/sites/{id}/console', [Controllers\ConsoleController::class, 'run'], $adminConfirm);
        $r->get('/sites/{id}/wordpress', [Controllers\WordPressController::class, 'show']);
        $r->post('/sites/{id}/wordpress/install', [Controllers\WordPressController::class, 'install']);
        $r->post('/sites/{id}/wordpress/adopt', [Controllers\WordPressController::class, 'adopt']);
        $r->post('/sites/{id}/wordpress/prepare', [Controllers\WordPressController::class, 'prepare']);
        $r->post('/sites/{id}/wordpress/action', [Controllers\WordPressController::class, 'action']);
        $r->post('/sites/{id}/wordpress/salts', [Controllers\WordPressController::class, 'salts'], $confirm);
        $r->get('/sites/{id}/hostnames', [Controllers\HostnameController::class, 'show'], $admin);
        $r->post('/sites/{id}/hostnames', [Controllers\HostnameController::class, 'add'], $admin);
        $r->post('/sites/{id}/hostnames/{hostname}/check', [Controllers\HostnameController::class, 'check'], $admin);
        $r->post('/sites/{id}/hostnames/{hostname}/remove', [Controllers\HostnameController::class, 'remove'], $adminConfirm);
        $r->get('/sites/{id}/desk-cloud', [Controllers\DeskCloudController::class, 'show'], $admin);
        $r->post('/sites/{id}/desk-cloud/code', [Controllers\DeskCloudController::class, 'code'], $adminConfirm);
        $r->post('/sites/{id}/desk-cloud/update', [Controllers\DeskCloudController::class, 'update'], $admin);
        $r->post('/sites/{id}/desk-cloud/settings', [Controllers\DeskCloudController::class, 'settings'], $adminConfirm);
        $r->post('/sites/{id}/desk-cloud/accounts', [Controllers\DeskCloudController::class, 'accounts'], $adminConfirm);
        $r->get('/sites/{id}/edge', [Controllers\EdgeController::class, 'site'], $admin);
        $r->post('/sites/{id}/edge/switch', [Controllers\EdgeController::class, 'switch'], $adminConfirm);
        $r->post('/sites/{id}/edge/cancel', [Controllers\EdgeController::class, 'cancel'], $admin);
        $r->post('/sites/{id}/edge/settings', [Controllers\EdgeController::class, 'settings'], $admin);
        $r->post('/sites/{id}/edge/rules', [Controllers\EdgeController::class, 'addRule'], $admin);
        $r->post('/sites/{id}/edge/rules/{rule}/delete', [Controllers\EdgeController::class, 'deleteRule'], $admin);
        $r->post('/sites/{id}/edge/rules/{rule}/move', [Controllers\EdgeController::class, 'moveRule'], $admin);
        $r->get('/sites/{id}/waf', [Controllers\WafController::class, 'show']);
        $r->post('/sites/{id}/waf', [Controllers\WafController::class, 'settings'], $admin);
        $r->post('/sites/{id}/waf/exclusions', [Controllers\WafController::class, 'addExclusion'], $admin);
        $r->post('/sites/{id}/waf/test', [Controllers\WafController::class, 'test'], $admin);
        $r->post('/sites/{id}/waf/probe', [Controllers\WafController::class, 'probe'], $admin);
        $r->post('/sites/{id}/waf/php-lock', [Controllers\WafController::class, 'phpLock'], $admin);
        $r->post('/sites/{id}/waf/code-lock', [Controllers\WafController::class, 'codeLock'], $admin);
        $r->post('/sites/{id}/waf/source-maps', [Controllers\WafController::class, 'sourceMaps'], $admin);
        $r->post('/sites/{id}/waf/egress', [Controllers\WafController::class, 'egress'], $admin);
        $r->post('/sites/{id}/waf/egress/allow', [Controllers\WafController::class, 'egressAllow'], $admin);
        $r->post('/sites/{id}/waf/exclusions/{exclusion}/delete', [Controllers\WafController::class, 'deleteExclusion'], $admin);
        $r->get('/sites/{id}/checkout', [Controllers\CheckoutController::class, 'show']);
        $r->post('/sites/{id}/checkout/pages', [Controllers\CheckoutController::class, 'addPage'], $admin);
        $r->post('/sites/{id}/checkout/pages/{page}/check', [Controllers\CheckoutController::class, 'check'], $admin);
        $r->post('/sites/{id}/checkout/pages/{page}/delete', [Controllers\CheckoutController::class, 'removePage'], $admin);
        $r->post('/sites/{id}/checkout/checks/{check}/approve', [Controllers\CheckoutController::class, 'approve'], $admin);
        $r->post('/sites/{id}/checkout/csp', [Controllers\CheckoutController::class, 'csp'], $admin);
        $r->get('/sites/{id}/app', [Controllers\AppController::class, 'show']);
        $r->post('/sites/{id}/workers', [Controllers\AppController::class, 'saveWorker'], $admin);
        $r->post('/sites/{id}/workers/{worker}/delete', [Controllers\AppController::class, 'deleteWorker'], $admin);
        $r->post('/sites/{id}/scheduler', [Controllers\AppController::class, 'scheduler'], $admin);
        $r->post('/sites/{id}/redis', [Controllers\AppController::class, 'redis'], $admin);
        $r->get('/sites/{id}/environment', [Controllers\AppController::class, 'environment']);
        $r->post('/sites/{id}/env', [Controllers\AppController::class, 'setVar']);
        $r->post('/sites/{id}/env/edit', [Controllers\AppController::class, 'updateVars']);
        $r->post('/sites/{id}/env/import', [Controllers\AppController::class, 'importVars']);
        $r->post('/sites/{id}/env/{var}/delete', [Controllers\AppController::class, 'deleteVar']);
        $r->post('/sites/{id}/staging', [Controllers\AppController::class, 'staging'], $admin);
        $r->post('/sites/{id}/staging/copy', [Controllers\AppController::class, 'copyFromParent'], $admin);
        $r->post('/sites/{id}/staging/refresh', [Controllers\AppController::class, 'refreshData'], $adminConfirm);
        $r->post('/sites/{id}/staging/rules', [Controllers\AppController::class, 'stagingRules'], $admin);
        $r->post('/sites/{id}/traces/settings', [Controllers\TraceController::class, 'settings'], $admin);
        $r->post('/sites/{id}/protection', [Controllers\AppController::class, 'protection'], $admin);
        // Push webhooks from GitHub/GitLab: authenticated by HMAC signature, not by session.
        $r->post('/hooks/deploy/{id}', [Controllers\DeployController::class, 'webhook'], ['auth' => false, 'csrf' => false, 'session' => false, 'gate' => false]);
        // Stripe's billing events: authenticated by their signature.
        $r->post('/hooks/stripe', [Controllers\BillingController::class, 'webhook'], ['auth' => false, 'csrf' => false, 'session' => false, 'gate' => false]);
        // Cards GhostParse blocked for fraud (same Stripe account): authenticated by the shared secret's signature.
        $r->post('/hooks/blocked-cards', [Controllers\BillingController::class, 'blockedCards'], ['auth' => false, 'csrf' => false, 'session' => false, 'gate' => false]);
        // Mail for decoy customers, from the inbound mail service: authenticated by the secret in the URL.
        $r->post('/hooks/decoy-mail/{secret}', [Controllers\DecoyMailController::class, 'receive'], ['auth' => false, 'csrf' => false, 'session' => false, 'gate' => false]);
        // A new cloud server setting itself up: authenticated by its single-use token and address.
        // These stay reachable when the panel is limited to some addresses (PanelGate).
        $open = ['auth' => false, 'csrf' => false, 'session' => false, 'gate' => false];
        // Decoy credentials planted beside sites' files point here: any request is an intruder using them.
        foreach (['/c/{token}', '/c/{token}/{a}', '/c/{token}/{a}/{b}', '/c/{token}/{a}/{b}/{c}', '/c/{token}/{a}/{b}/{c}/{d}'] as $decoy) {
            $r->any($decoy, [Controllers\CanaryController::class, 'hit'], $open);
        }
        // The database's server fetching an uploaded SQL file: token + its own address.
        $r->get('/imports/{id}/download', [Controllers\ImportController::class, 'download'], $open);
        // The database's server sending a finished export: token + its own address.
        $r->post('/exports/{id}/upload', [Controllers\DataController::class, 'receive'], $open);
        // The WILDYE edge servers: their config and reports, signed with each one's own key.
        $r->get('/edge/v1/config', [Controllers\EdgeController::class, 'api'], $open);
        $r->post('/edge/v1/report', [Controllers\EdgeController::class, 'api'], $open);
        $r->get('/edge/v1/data/{name}', [Controllers\EdgeController::class, 'api'], $open);
        $r->get('/edge/v1/build', [Controllers\EdgeController::class, 'api'], $open);
        // Attacks stopped platform-wide in the last 7 days, totals only, for the public website.
        $r->get('/public/attack-stats', [Controllers\PublicStatsController::class, 'attacks'], $open);
        // Attacks in the hour to 15 minutes ago, by country and rounded, for the website's map.
        $r->get('/public/attack-map', [Controllers\PublicStatsController::class, 'map'], $open);
        $r->get('/enrol/edge/{id}/{token}/package', [Controllers\EdgeController::class, 'enrolPackage'], $open);
        $r->post('/enrol/edge/{id}/{token}/credentials', [Controllers\EdgeController::class, 'enrolCredentials'], $open);
        $r->get('/enrol/{server}/{token}/package', [Controllers\EnrolController::class, 'package'], $open);
        $r->get('/enrol/{server}/{token}/agent', [Controllers\EnrolController::class, 'agentScript'], $open);
        $r->get('/enrol/{server}/{token}/edge-agent', [Controllers\EnrolController::class, 'agentScript'], $open); // 0.100.0's commands
        $r->get('/enrol/{server}/{token}/bundle', [Controllers\EnrolController::class, 'bundle'], $open);
        $r->post('/enrol/{server}/{token}/key', [Controllers\EnrolController::class, 'key'], $open);
        $r->post('/enrol/{server}/{token}/updated', [Controllers\EnrolController::class, 'updated'], $open);
        $r->post('/enrol/{server}/{token}/refreshed', [Controllers\EnrolController::class, 'refreshed'], $open);

        $r->get('/jobs', [Controllers\JobController::class, 'index']);
        $r->get('/jobs/{id}', [Controllers\JobController::class, 'show']);
        $r->get('/jobs/{id}/status', [Controllers\JobController::class, 'status']);

        $setup = ['setup' => true];
        $r->get('/confirm', [Controllers\ConfirmController::class, 'show'], $setup);
        $r->post('/confirm', [Controllers\ConfirmController::class, 'verify'], $setup);
        $r->post('/confirm/passkey/options', [Controllers\ConfirmController::class, 'passkeyOptions'], $setup);
        $r->post('/confirm/passkey', [Controllers\ConfirmController::class, 'passkey'], $setup);
        $r->get('/account', [Controllers\AccountController::class, 'show'], $setup);
        $r->post('/account/password', [Controllers\AccountController::class, 'password'], $setup + ['confirm' => true]);
        $r->post('/account/alerts', [Controllers\AccountController::class, 'alerts'], $setup);
        $r->post('/account/notifications/subscribe', [Controllers\NotificationController::class, 'subscribe'], $setup);
        $r->post('/account/notifications/unsubscribe', [Controllers\NotificationController::class, 'unsubscribe'], $setup);
        $r->post('/account/notifications/{id}/level', [Controllers\NotificationController::class, 'level'], $setup);
        $r->post('/account/notifications/{id}/test', [Controllers\NotificationController::class, 'test'], $setup);
        $r->post('/account/notifications/{id}/delete', [Controllers\NotificationController::class, 'delete'], $setup);
        $r->post('/account/devices/{id}/delete', [Controllers\AccountController::class, 'forgetDevice'], $setup);
        // Administrators' own Linux login on every server (re-enter password or passkey first).
        $r->post('/account/server-login', [Controllers\AccountController::class, 'serverLogin'], $setup + ['admin' => true, 'confirm' => true]);
        $r->post('/account/server-login/remove', [Controllers\AccountController::class, 'removeServerLogin'], $setup + ['admin' => true, 'confirm' => true]);
        $r->post('/account/sessions/end', [Controllers\AccountController::class, 'endSessions'], $setup + ['confirm' => true]);
        $r->post('/account/2fa/enable', [Controllers\AccountController::class, 'enableTwoFactor'], $setup);
        $r->post('/account/2fa/disable', [Controllers\AccountController::class, 'disableTwoFactor'], $setup + ['confirm' => true]);
        $r->post('/account/passkeys/options', [Controllers\PasskeyController::class, 'registerOptions'], $setup + ['confirm' => true]);
        $r->post('/account/passkeys', [Controllers\PasskeyController::class, 'register'], $setup + ['confirm' => true]);
        $r->post('/account/passkeys/{id}/delete', [Controllers\PasskeyController::class, 'delete'], $setup + ['confirm' => true]);

        $r->get('/customers', [Controllers\UserController::class, 'customers'], $admin);
        // Sign-ups waiting for an admin (billing.signup.review), before /customers/{id}.
        $r->get('/customers/signups', [Controllers\SignupController::class, 'review'], $admin);
        $r->post('/customers/signups/{id}/approve', [Controllers\SignupController::class, 'approve'], $admin);
        $r->post('/customers/signups/{id}/decline', [Controllers\SignupController::class, 'decline'], $admin);
        $r->get('/customers/{id}', [Controllers\UserController::class, 'customer'], $admin);
        $r->post('/customers/{id}/members', [Controllers\UserController::class, 'addMember'], $admin);
        $r->post('/customers/{id}/members/{member}/remove', [Controllers\UserController::class, 'removeMember'], $admin);
        $r->get('/users', [Controllers\UserController::class, 'index'], $admin);
        $r->post('/users', [Controllers\UserController::class, 'store'], $adminConfirm);
        $r->get('/users/{id}', [Controllers\UserController::class, 'edit'], $admin);
        $r->post('/users/{id}', [Controllers\UserController::class, 'update'], $adminConfirm);

        $r->get('/usage', [Controllers\UsageController::class, 'index']);
        $r->get('/reports', [Controllers\ReportController::class, 'index']);
        $r->post('/reports/emails', [Controllers\ReportController::class, 'emails']);
        $r->post('/reports/make', [Controllers\ReportController::class, 'make'], $admin);
        $r->get('/reports/{period}', [Controllers\ReportController::class, 'show']);
        // Email ops: GhostParse's operator console, for admins (docs/EMAIL.md).
        $r->get('/admin/email', [Controllers\EmailOpsController::class, 'overview'], $admin);
        $r->post('/admin/email/signups', [Controllers\EmailOpsController::class, 'signups'], $admin);
        $r->get('/admin/email/accounts', [Controllers\EmailOpsController::class, 'accounts'], $admin);
        $r->get('/admin/email/accounts/{id}', [Controllers\EmailOpsController::class, 'show'], $admin);
        $r->post('/admin/email/accounts/{id}/link', [Controllers\EmailOpsController::class, 'link'], $admin);
        $r->post('/admin/email/accounts/{id}/suspend', [Controllers\EmailOpsController::class, 'suspend'], $admin);
        $r->post('/admin/email/accounts/{id}/unsuspend', [Controllers\EmailOpsController::class, 'unsuspend'], $admin);
        $r->post('/admin/email/accounts/{id}/billing', [Controllers\EmailOpsController::class, 'billing'], $adminConfirm);
        $r->post('/admin/email/accounts/{id}/parent', [Controllers\EmailOpsController::class, 'parent'], $adminConfirm);
        $r->post('/admin/email/accounts/{id}/reseller', [Controllers\EmailOpsController::class, 'reseller'], $adminConfirm);
        $r->post('/admin/email/accounts/{id}/users/{user}/{action}', [Controllers\EmailOpsController::class, 'person'], $adminConfirm);
        $r->post('/admin/email/accounts/{id}/trunks/{trunk}', [Controllers\EmailOpsController::class, 'trunk'], $adminConfirm);
        $r->post('/admin/email/accounts/{id}/sending', [Controllers\EmailOpsController::class, 'sending'], $admin);
        $r->post('/admin/email/accounts/{id}/delete', [Controllers\EmailOpsController::class, 'delete'], $adminConfirm);
        $r->get('/admin/email/cleanup', [Controllers\EmailOpsController::class, 'cleanup'], $admin);
        $r->post('/admin/email/cleanup', [Controllers\EmailOpsController::class, 'runCleanup'], $adminConfirm);
        $r->get('/admin/email/errors', [Controllers\EmailOpsController::class, 'errors'], $admin);
        $r->post('/admin/email/errors/{id}/resolve', [Controllers\EmailOpsController::class, 'resolveError'], $admin);
        $r->get('/admin/email/deliverability', [Controllers\EmailOpsController::class, 'deliverability'], $admin);
        $r->get('/admin/email/incidents', [Controllers\EmailOpsController::class, 'incidents'], $admin);
        $r->post('/admin/email/incidents', [Controllers\EmailOpsController::class, 'openIncident'], $admin);
        $r->post('/admin/email/incidents/{id}', [Controllers\EmailOpsController::class, 'updateIncident'], $admin);
        $r->get('/admin/email/protection', [Controllers\EmailOpsController::class, 'protection'], $admin);
        $r->get('/admin/email/log', [Controllers\EmailOpsController::class, 'log'], $admin);
        // Email: a customer's GhostParse account (docs/EMAIL.md).
        $r->get('/email', [Controllers\EmailController::class, 'index']);
        $r->post('/email/domains', [Controllers\EmailController::class, 'addDomain']);
        $r->get('/email/domains/{id}', [Controllers\EmailController::class, 'domain']);
        $r->post('/email/domains/{id}/verify', [Controllers\EmailController::class, 'verify']);
        $r->post('/email/domains/{id}/receiving', [Controllers\EmailController::class, 'receiving']);
        $r->post('/email/domains/{id}/addresses', [Controllers\EmailController::class, 'addAddress']);
        $r->post('/email/domains/{id}/addresses/{address}', [Controllers\EmailController::class, 'updateAddress']);
        $r->post('/email/domains/{id}/addresses/{address}/remove', [Controllers\EmailController::class, 'removeAddress']);
        $r->post('/email/domains/{id}/delete', [Controllers\EmailController::class, 'removeDomain'], ['confirm' => true]);
        $r->get('/email/keys', [Controllers\EmailController::class, 'keys']);
        $r->post('/email/keys', [Controllers\EmailController::class, 'createKey']);
        $r->post('/email/keys/{id}/revoke', [Controllers\EmailController::class, 'revokeKey']);
        $r->get('/email/receiving', [Controllers\EmailController::class, 'inbound']);
        $r->post('/email/receiving', [Controllers\EmailController::class, 'saveInbound']);
        $r->get('/email/deliveries', [Controllers\EmailController::class, 'deliveries']);
        $r->get('/email/dmarc', [Controllers\EmailController::class, 'dmarc']);
        $r->post('/email/receiving/test', [Controllers\EmailToolsController::class, 'testWebhook']);
        $r->post('/email/receiving/secret', [Controllers\EmailToolsController::class, 'rotateSecret'], ['confirm' => true]);
        $r->get('/email/suppressions', [Controllers\EmailToolsController::class, 'suppressions']);
        $r->post('/email/suppressions/remove', [Controllers\EmailToolsController::class, 'unsuppress']);
        $r->get('/email/phone', [Controllers\EmailToolsController::class, 'phone']);
        $r->post('/email/phone/minutes', [Controllers\EmailToolsController::class, 'minutes']);
        $r->post('/email/phone/meeting-cap', [Controllers\EmailToolsController::class, 'meetingCap']);
        $r->post('/email/phone/trunks', [Controllers\EmailToolsController::class, 'addTrunk']);
        $r->post('/email/phone/trunks/{id}', [Controllers\EmailToolsController::class, 'updateTrunk']);
        $r->post('/email/phone/trunks/{id}/enabled', [Controllers\EmailToolsController::class, 'trunkEnabled']);
        $r->post('/email/phone/trunks/{id}/check', [Controllers\EmailToolsController::class, 'checkTrunk']);
        $r->post('/email/phone/trunks/{id}/outbound', [Controllers\EmailToolsController::class, 'outbound']);
        $r->post('/email/phone/trunks/{id}/delete', [Controllers\EmailToolsController::class, 'removeTrunk'], ['confirm' => true]);
        $r->post('/email/phone/trunks/{id}/numbers', [Controllers\EmailToolsController::class, 'addNumber']);
        $r->post('/email/phone/trunks/{id}/numbers/remove', [Controllers\EmailToolsController::class, 'removeNumber']);
        $r->get('/desk', [Controllers\DeskController::class, 'index']);
        $r->post('/desk', [Controllers\DeskController::class, 'store']);
        $r->get('/desk/{slug}', [Controllers\DeskController::class, 'show']);
        $r->post('/desk/{slug}/plan', [Controllers\DeskController::class, 'plan']);
        $r->post('/desk/{slug}/close', [Controllers\DeskController::class, 'close'], ['confirm' => true]);
        $r->post('/desk/{slug}/reopen', [Controllers\DeskController::class, 'reopen']);
        $r->post('/desk/{slug}/retry', [Controllers\DeskController::class, 'retry']);
        $r->get('/billing', [Controllers\BillingController::class, 'show']);
        $r->get('/billing/addon', [Controllers\BillingController::class, 'previewAddon']);
        $r->post('/billing/addon', [Controllers\BillingController::class, 'setAddon']);
        $r->post('/billing/checkout', [Controllers\BillingController::class, 'checkout']);
        $r->post('/billing/portal', [Controllers\BillingController::class, 'portal']);
        $r->post('/customers/{id}/billing/plan', [Controllers\BillingController::class, 'plan'], $admin);
        $r->post('/customers/{id}/billing/extras', [Controllers\BillingController::class, 'extras'], $admin);
        $r->post('/customers/{id}/billing/adopt', [Controllers\BillingController::class, 'adopt'], $admin);
        $r->post('/customers/{id}/billing/sync', [Controllers\BillingController::class, 'sync'], $admin);
        $r->post('/customers/{id}/billing/cancel', [Controllers\BillingController::class, 'cancel'], $admin);
        $r->post('/customers/{id}/billing/resume', [Controllers\BillingController::class, 'resume'], $admin);
        $r->post('/customers/{id}/billing/open', [Controllers\BillingController::class, 'open'], $admin);

        $r->get('/alerts', [Controllers\AlertController::class, 'index'], $admin);
        $r->post('/alerts/test', [Controllers\AlertController::class, 'test'], $admin);
        $r->get('/servers', [Controllers\ServerController::class, 'index'], $admin);
        $r->get('/db-clusters', [Controllers\DbClusterController::class, 'index'], $admin);
        $r->post('/db-clusters', [Controllers\DbClusterController::class, 'store'], $admin);
        $r->get('/db-clusters/{id}', [Controllers\DbClusterController::class, 'show'], $admin);
        $r->post('/db-clusters/{id}/action', [Controllers\DbClusterController::class, 'action'], $admin);
        $r->post('/db-clusters/{id}/settings', [Controllers\DbClusterController::class, 'settings'], $admin);
        $r->get('/servers/new', [Controllers\ServerController::class, 'create'], $admin);
        $r->post('/servers/cloud', [Controllers\ServerController::class, 'cloudCreate'], $admin);
        $r->post('/servers/{id}/cloud-destroy', [Controllers\ServerController::class, 'cloudDestroy'], $adminConfirm);
        $r->post('/servers/patch-all', [Controllers\ServerController::class, 'patchAll'], $admin);
        $r->get('/servers/{id}', [Controllers\ServerController::class, 'show'], $admin);
        $r->post('/servers/{id}/settings', [Controllers\ServerController::class, 'settings'], $admin);
        $r->post('/servers/{id}/check', [Controllers\ServerController::class, 'check'], $admin);
        $r->post('/servers/{id}/patch', [Controllers\ServerController::class, 'patch'], $admin);
        $r->post('/servers/{id}/approve', [Controllers\ServerController::class, 'approve'], $admin);
        $r->get('/servers/{id}/logs', [Controllers\EmailServerController::class, 'logs'], $admin);
        $r->post('/servers/{id}/email/install', [Controllers\EmailServerController::class, 'install'], $admin);
        $r->post('/servers/{id}/email/restart', [Controllers\EmailServerController::class, 'restart'], $admin);
        $r->post('/servers/{id}/email/nginx-reload', [Controllers\EmailServerController::class, 'nginxReload'], $admin);
        $r->post('/servers/{id}/email/check', [Controllers\EmailServerController::class, 'check'], $admin);
        $r->post('/email-releases', [Controllers\EmailServerController::class, 'releaseStart'], $admin);
        $r->post('/email-releases/{id}/chunk', [Controllers\EmailServerController::class, 'releaseChunk'], $admin);
        $r->post('/email-releases/{id}/complete', [Controllers\EmailServerController::class, 'releaseComplete'], $admin);
        $r->post('/servers/{id}/isolate', [Controllers\ContainmentController::class, 'isolate'], $admin);
        $r->post('/servers/{id}/release', [Controllers\ContainmentController::class, 'release'], $adminConfirm);
        $r->post('/sites/{id}/servers', [Controllers\ServerController::class, 'addToSite'], $admin);
        $r->post('/sites/{id}/autoscale', [Controllers\ServerController::class, 'autoscale'], $admin);
        $r->post('/sites/{id}/servers/{server}/remove', [Controllers\ServerController::class, 'removeFromSite'], $admin);
        $r->post('/sites/{id}/move', [Controllers\ServerController::class, 'moveSite'], $admin);
        $r->post('/sites/{id}/move/cancel', [Controllers\ServerController::class, 'cancelMove'], $admin);

        $r->get('/settings', [Controllers\SettingsController::class, 'show'], $admin);
        $r->post('/settings/verify', [Controllers\SettingsController::class, 'verify'], $admin);
        $r->get('/audit', [Controllers\SettingsController::class, 'audit'], $admin);

        return $r;
    }

    public static function handle(Request $request): Response
    {
        $customerHost = \ManageHost\Security\CustomerHost::is($request->server);
        $outside = !$customerHost && !\ManageHost\Security\PanelGate::admits($request->ip(), $request->server);
        // panel.customers_anywhere: customers sign up and sign in from anywhere, admins still only from inside the gate.
        // The customers' own address (panel.customer_host) always works that way.
        $staffOnly = $customerHost;
        if ($outside && \ManageHost\Security\PanelGate::customersAnywhere()) {
            [$outside, $staffOnly] = [false, true];
        }
        try {
            [$handler, $opts] = self::routes()->match($request);
            // Machines (webhooks, edges, enrolment) only ever use the panel's own address. The website's
            // public figures (/public/*) answer on both, since PANEL_URL may be the customers' address.
            if ($customerHost && !($opts['gate'] ?? true) && !str_starts_with($request->path, '/public/')) {
                return self::notHere();
            }
            if ($outside && ($opts['gate'] ?? true)) {
                return self::notHere();
            }
            if ($opts['session'] ?? true) {
                Session::start();
            }
            if ($staffOnly && ($opts['gate'] ?? true) && (($opts['admin'] ?? false) || (($opts['session'] ?? true) && Auth::isAdmin()))) {
                return self::notHere();
            }

            if ($request->method === 'POST' && ($opts['csrf'] ?? true)) {
                Csrf::verify($request);
            }
            if (($opts['auth'] ?? true) && !Auth::check()) {
                return $request->wantsJson() ? Response::json(['error' => 'unauthenticated'], 401) : Response::redirect('/login');
            }
            if (($opts['auth'] ?? true) && !($opts['setup'] ?? false) && Auth::needs2faSetup()) {
                if ($request->wantsJson()) {
                    return Response::json(['error' => 'Set up two-factor authentication first.'], 403);
                }
                Session::flash('warning', 'Set up two-factor authentication (an authenticator app or a passkey) to continue.');
                return Response::redirect('/account#security');
            }
            if (($opts['auth'] ?? true) && !($opts['setup'] ?? false) && Auth::awaitingPayment() && !self::awaitingAllows($request->path)) {
                if ($request->wantsJson()) {
                    return Response::json(['error' => 'Your account opens when your first payment clears.'], 403);
                }
                Session::flash('warning', 'Your account opens when your first payment clears. Set up payment below to start.');
                return Response::redirect('/billing');
            }
            if (($opts['admin'] ?? false) && !Auth::isAdmin()) {
                throw new HttpException(403);
            }
            if (($opts['confirm'] ?? false) && !Auth::confirmedRecently()) {
                Session::put('_confirm_back', self::back($request));
                if ($request->wantsJson()) {
                    return Response::json(['error' => 'Confirm it\'s you first.', 'confirm' => '/confirm'], 403);
                }
                Session::flash('warning', 'Confirm it\'s you, then do that again.');
                return Response::redirect('/confirm');
            }
            if ($request->method !== 'GET' && !self::viewOnlyAllows($request->path) && Auth::check() && Auth::viewOnly()) {
                throw new HttpException(403, 'This account is view only. Ask WILDYE to make any change.');
            }

            [$class, $method] = $handler;
            $response = (new $class())->{$method}($request);
            return $response instanceof Response ? $response : Response::html((string) $response);
        } catch (ValidationException $e) {
            Session::flashInput($request->post, $e->errors);
            return Response::redirect(self::back($request));
        } catch (HttpException $e) {
            if ($outside) {
                return self::notHere();
            }
            return self::error($e->status, $e->getMessage(), $request);
        } catch (\Throwable $e) {
            error_log('[managehost] ' . $e::class . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            $message = Config::get('app.debug', false) ? $e->getMessage() : 'An unexpected error occurred. It has been logged.';
            return self::error(500, $message, $request);
        }
    }

    /** What a sign-up waiting for their first payment can use: Billing, their own account and signing out. */
    public static function awaitingAllows(string $path): bool
    {
        return $path === '/billing' || str_starts_with($path, '/billing/') || $path === '/account' || str_starts_with($path, '/account/')
            || $path === '/logout' || $path === '/confirm';
    }

    /** What a view-only customer may still change: signing out, their own sign-in security, their payment card. */
    public static function viewOnlyAllows(string $path): bool
    {
        return $path === '/logout' || $path === '/billing/portal' || str_starts_with($path, '/account/');
    }

    public static function back(Request $request): string
    {
        $referer = (string) ($request->server['HTTP_REFERER'] ?? '');
        $path = parse_url($referer, PHP_URL_PATH);
        $host = parse_url($referer, PHP_URL_HOST);
        $port = parse_url($referer, PHP_URL_PORT);
        $origin = $host === null ? null : $host . ($port ? ":{$port}" : '');
        // Only redirect back within the panel. No backslashes: browsers read one as a slash, so /\host would leave it.
        if (is_string($path) && str_starts_with($path, '/') && !str_starts_with($path, '//') && !str_contains($path, '\\') && ($origin === null || $origin === ($request->server['HTTP_HOST'] ?? ''))) {
            return $path;
        }
        return '/';
    }

    /** For addresses outside panel.allowed_ips: nothing that says what answered. */
    private static function notHere(): Response
    {
        return new Response("Not Found\n", 404, ['Content-Type' => 'text/plain; charset=utf-8', 'Cache-Control' => 'no-store']);
    }

        private static function error(int $status, string $message, Request $request): Response
    {
        if ($request->wantsJson()) {
            return Response::json(['error' => $message], $status);
        }
        $layout = Auth::check() ? 'layouts/app' : 'layouts/guest';
        return Response::html(View::render('error', ['status' => $status, 'message' => $message, 'title' => "Error {$status}"], $layout), $status);
    }

    public static function sendSecurityHeaders(): void
    {
        header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: same-origin');
        header('X-Frame-Options: DENY');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        header('Cache-Control: no-store');
    }
}

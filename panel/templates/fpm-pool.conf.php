<?php
/**
 * @var string $domain
 * @var string $user
 * @var string $home
 * @var string $socket
 * @var string $phpVersion
 * @var int $maxChildren
 * @var array<string, string> $env
 * @var bool $production  errors never shown to visitors (they give away paths, queries and code)
 * @var string|null $tmp          temporary files and sessions (default <home>/tmp)
 * @var string|null $openBasedir  the folders PHP may open, ':'-separated (default <home>/)
 * @var string|null $logs         its error and slow logs' folder (default <home>/logs), and the logs' name prefix
 * @var string|null $logPrefix
 * @var int|null $phpMemoryMb   each PHP process's memory (default 256)
 * @var bool|null $memoryLocked  shared hosts: the site can't raise it with ini_set (SiteLimits)
 */
$env ??= [];
$production ??= true;
$tmp ??= "{$home}/tmp";
$openBasedir ??= "{$home}/";
$logs ??= "{$home}/logs";
$logPrefix ??= 'php';
$phpMemoryMb = max(64, min(4096, (int) ($phpMemoryMb ?? 256)));
$memoryLocked ??= false;
foreach ([$tmp, $logs, ...explode(':', $openBasedir)] as $path) {
    if (!preg_match('#^/[A-Za-z0-9._/-]*$#', $path) || str_contains($path, '..')) {
        throw new \InvalidArgumentException('bad pool path');
    }
}
if (!preg_match('/^[a-z-]{1,20}$/', $logPrefix)) {
    throw new \InvalidArgumentException('bad pool log name');
}
?>
; Managed by ManageHost — changes will be overwritten.
; Site: <?= $domain ?>

[managehost-<?= $user ?>]
user = <?= $user ?>

group = <?= $user ?>


listen = <?= $socket ?>

listen.owner = www-data
listen.group = www-data
listen.mode = 0660

pm = ondemand
pm.max_children = <?= (int) $maxChildren ?>

pm.process_idle_timeout = 30s
pm.max_requests = 1000

; The home folder always exists: if public/ were missing (network storage not mounted yet),
; chdir to it would stop PHP-FPM starting at all, every site and the panel with it. PHP
; still changes to each script's own folder per request.
chdir = <?= $home ?>/
catch_workers_output = yes
slowlog = <?= $logs ?>/<?= $logPrefix ?>-slow.log
request_slowlog_timeout = 10s
request_terminate_timeout = 300s

env[TMPDIR] = <?= $tmp ?>

env[TMP] = <?= $tmp ?>

env[TEMP] = <?= $tmp ?>

<?php foreach ($env as $name => $value): ?>
<?php if (preg_match('/^[A-Z][A-Z0-9_]{0,63}$/', $name) && preg_match('#^[A-Za-z0-9/._:@+=-]{0,500}$#', $value)): ?>
env[<?= $name ?>] = "<?= $value ?>"
<?php endif; ?>
<?php endforeach; ?>

; Isolation: each site can only see its own files.
php_admin_value[open_basedir] = <?= $openBasedir ?>:/usr/share/php/:/dev/urandom
php_admin_value[upload_tmp_dir] = <?= $tmp ?>

php_admin_value[session.save_path] = <?= $tmp ?>/sessions
php_admin_value[sys_temp_dir] = <?= $tmp ?>

php_admin_value[error_log] = <?= $logs ?>/<?= $logPrefix ?>-error.log
php_admin_flag[log_errors] = on
; No shell from site code. putenv is gone too: with it, LD_PRELOAD plus mail() (which starts
; sendmail) runs any library a site can write, the usual way round this list. Laravel and
; phpdotenv check for putenv and do without it.
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl,putenv,proc_nice,proc_terminate,proc_get_status,pcntl_fork,pcntl_signal,pcntl_alarm,posix_kill,posix_setpgid,posix_setsid,posix_setuid,posix_setgid,imap_open,imap_mail
php_admin_value[ffi.enable] = 0
php_admin_flag[expose_php] = off
<?php if ($production): ?>
; Errors go to the log, never to visitors: they give away paths, queries and code.
php_admin_flag[display_errors] = off
php_admin_flag[display_startup_errors] = off
<?php endif; ?>
php_admin_flag[allow_url_include] = off

<?= $memoryLocked ? 'php_admin_value' : 'php_value' ?>[memory_limit] = <?= $phpMemoryMb ?>M
php_value[upload_max_filesize] = 64M
php_value[post_max_size] = 64M
php_value[max_execution_time] = 120

<?php
declare(strict_types=1);

use ManageHost\Provisioning\ProvisioningException;
use ManageHost\Provisioning\SiteCommand;

test('console: a command line splits into arguments like a shell would, with nothing expanded', function () {
    assert_same(['composer', 'install', '--no-dev'], SiteCommand::parse('  composer   install --no-dev '));
    assert_same(['php', '-r', 'echo "hi $x";'], SiteCommand::parse("php -r 'echo \"hi \$x\";'"));
    assert_same(['php', '-r', 'echo "a\\b";'], SiteCommand::parse('php -r "echo \\"a\\\\b\\";"'));
    assert_same(['artisan', 'tinker', '--execute=dump(1)'], SiteCommand::parse('artisan tinker --execute=dump\\(1\\)'));
    assert_same(['php', "it's", ''], SiteCommand::parse("php 'it'\\''s' ''"));
    assert_same(['php', 'a;b', 'x|y', '$(id)'], SiteCommand::parse("php 'a;b' \"x|y\" '\$(id)'"));
    assert_same([], SiteCommand::parse('   '));
    foreach (['php -v | cat', 'php -v; id', 'php -v && id', 'php -v > out', 'php < in', 'php -v &', 'php $(id)', 'php `id`', 'php "$(id)"', 'php "`id`"', "php 'open", 'php "open'] as $bad) {
        assert_throws(ProvisioningException::class, fn () => SiteCommand::parse($bad), $bad);
    }
});

test('console: only php, composer and artisan run, with the site\'s PHP version', function () {
    assert_same(['/usr/bin/php8.4', '-v'], SiteCommand::resolve('php -v', '8.4'));
    assert_same(['/usr/bin/php8.4', '-v'], SiteCommand::resolve('php8.4 -v', '8.4'));
    assert_same(['/usr/bin/php8.3', '/usr/local/bin/composer', 'install', '--no-dev'], SiteCommand::resolve('composer install --no-dev', '8.3'));
    assert_same(['/usr/bin/php8.6', 'artisan', 'migrate', '--force'], SiteCommand::resolve('artisan migrate --force', '8.6'));
    assert_same(['/usr/bin/php8.6', 'artisan', 'queue:restart'], SiteCommand::resolve('php artisan queue:restart', '8.6'));
    foreach (['bash -c id', 'php8.3 -v', '/usr/bin/php -v', 'sudo php -v', 'env php', 'rm -rf .', ''] as $bad) {
        assert_throws(ProvisioningException::class, fn () => SiteCommand::resolve($bad, '8.4'), $bad);
    }
    assert_throws(ProvisioningException::class, fn () => SiteCommand::resolve('php -v', '8.4; id'));
    assert_throws(ProvisioningException::class, fn () => SiteCommand::resolve('php ' . str_repeat('x', 5000), '8.4'));
});

test('console: time limits default from config and are capped', function () {
    assert_same(SiteCommand::DEFAULT_TIMEOUT, SiteCommand::clampTimeout(0));
    assert_same(120, SiteCommand::clampTimeout(120));
    assert_same(SiteCommand::MAX_TIMEOUT, SiteCommand::clampTimeout(99999));
    assert_same(SiteCommand::DEFAULT_TIMEOUT, SiteCommand::defaultTimeout());
});

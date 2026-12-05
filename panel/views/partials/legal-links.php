<?php
// Policy links from config('legal.*'); renders nothing when none are set.
$legalLinks = array_filter([
    'Terms' => (string) config('legal.terms_url', ''),
    'Privacy' => (string) config('legal.privacy_url', ''),
    'Acceptable use' => (string) config('legal.aup_url', ''),
    'Cookies' => (string) config('legal.cookies_url', ''),
], static fn (string $url): bool => str_starts_with($url, 'https://'));
$legalCompany = (string) config('legal.company', '');
if ($legalLinks || $legalCompany !== ''): ?>
<p class="legal-links">
  <?php if ($legalCompany !== ''): ?><span>© <?= date('Y') ?> <?= e($legalCompany) ?></span><?php endif; ?>
  <?php foreach ($legalLinks as $label => $url): ?><a href="<?= e($url) ?>" target="_blank" rel="noopener"><?= e($label) ?></a><?php endforeach; ?>
</p>
<?php endif; ?>

<?php /** @var array $site @var string $active */
// A site's pages in five sections (Navigation::siteSections): the section row, then that section's pages.
$sections = \ManageHost\Core\Navigation::siteSections($site, \ManageHost\Core\Auth::isAdmin());
$current = \ManageHost\Core\Navigation::sectionOf($active);
$pages = $sections[$current]['pages'] ?? [];
?>
<nav class="site-nav" aria-label="Site sections">
  <div class="segmented" role="list">
    <?php foreach ($sections as $key => $section): ?>
      <a role="listitem" href="<?= e(reset($section['pages'])[0]) ?>"<?= $key === $current ? ' aria-current="true"' : '' ?>><?= e($section['label']) ?></a>
    <?php endforeach; ?>
  </div>
  <?php if (count($pages) > 1): ?>
    <div class="site-tabs" role="list">
      <?php foreach ($pages as $key => [$href, $label, $ic]): ?>
        <a role="listitem" href="<?= e($href) ?>"<?= $key === $active ? ' aria-current="page"' : '' ?>><?= icon($ic, 15) ?> <?= e($label) ?></a>
      <?php endforeach; ?>
    </div>
  <?php endif; ?>
</nav>

<?php /** @var array $jobs */ ?>
<section class="card flush">
  <?= \ManageHost\Core\View::capture('partials/jobs-table', ['jobs' => $jobs]) ?>
</section>

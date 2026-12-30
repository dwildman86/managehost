<?php /** @var array $customers @var array $q @var array $user */
$cmd = '';
if (($q['kind'] ?? '') === 'email' && ($q['name'] ?? '') !== '' && ($q['ipv4'] ?? '') !== '') {
    // The email server joins in place with one command on it (Nodes\AgentEnrol): nothing to paste or approve.
    $cmd = 'sudo mh email agent ' . escapeshellarg($q['name']) . ' --ipv4=' . escapeshellarg($q['ipv4']) . (($q['ipv6'] ?? '') !== '' ? ' --ipv6=' . escapeshellarg($q['ipv6']) : '');
} elseif (($q['name'] ?? '') !== '' && ($q['ipv4'] ?? '') !== '') {
    $cmd = 'sudo mh node add --name=' . escapeshellarg($q['name']) . ' --ipv4=' . escapeshellarg($q['ipv4'])
        . (($q['ipv6'] ?? '') !== '' ? ' --ipv6=' . escapeshellarg($q['ipv6']) : '')
        . (($q['private_ip'] ?? '') !== '' ? ' --private-ip=' . escapeshellarg($q['private_ip']) : '')
        . (($q['customer'] ?? '') !== '' && ($q['kind'] ?? '') !== 'email' ? ' --customer=' . escapeshellarg($q['customer']) : '')
        . (($q['kind'] ?? '') === 'email' ? ' --kind=email' : '');
}
$email = ($q['kind'] ?? '') === 'email';
?>
<div class="narrow">
<section class="card">
  <header class="card-head"><h3><?= icon('server') ?> Add a server</h3></header>
  <p class="muted">A node runs your customers' sites; the control server keeps the panel, Cloudflare credentials and the database. Nodes never receive Cloudflare credentials and reach the database over TLS with access limited to their own work.</p>
  <ol class="steps">
    <li><strong>Create the server</strong> – Ubuntu 24.04, ideally on the same private network as this one.</li>
    <li><strong>Register it here</strong> (on the control server, as root):
      <form method="get" class="stack mt">
        <div class="grid-2 tight">
          <label class="field"><span>Name</span><input name="name" value="<?= e($q['name'] ?? '') ?>" placeholder="web2" spellcheck="false"></label>
          <label class="field"><span>Public IPv4</span><input name="ipv4" value="<?= e($q['ipv4'] ?? '') ?>" placeholder="203.0.113.20" spellcheck="false"></label>
          <label class="field"><span>Private IP <small class="muted">(recommended)</small></span><input name="private_ip" value="<?= e($q['private_ip'] ?? '') ?>" placeholder="10.0.0.20" spellcheck="false"></label>
          <label class="field"><span>Public IPv6</span><input name="ipv6" value="<?= e($q['ipv6'] ?? '') ?>" spellcheck="false"></label>
        </div>
        <label class="field"><span>Type</span><select name="kind">
          <option value="web">Web node – runs customers' sites</option>
          <option value="email" <?= $email ? 'selected' : '' ?>>API email server – GhostParse (monitored, updated and its logs collected; no sites)</option></select></label>
        <label class="field"><span>Belongs to</span><select name="customer"><option value="">Nobody – shared node</option>
          <?php foreach ($customers as $c): ?><option value="<?= e($c['email']) ?>" <?= ($q['customer'] ?? '') === $c['email'] ? 'selected' : '' ?>><?= e($c['company'] ?: $c['name']) ?></option><?php endforeach; ?></select></label>
        <div><button class="btn btn-sm">Show the command</button></div>
      </form>
      <?php if ($cmd): ?><code class="copyable block mt" data-copy="<?= e($cmd) ?>"><?= e($cmd) ?></code><?php endif; ?>
      <p class="hint">It prints a one-time join bundle (it contains the node's database password) and opens MySQL to that address only. Set <code>cluster.db_host</code> in the config to this server's private address first.</p></li>
    <?php if ($email): ?>
    <li><strong>Install the agent</strong>: the command above prints one line to run on the email server (<code>curl … | sudo bash</code>). It works once, only from that server's address, for 24 hours, and approves itself. It adds only PHP's command line and one service (managehost-email-agent); GhostParse, Nginx, MySQL, Postfix and the firewall aren't restarted or changed, so mail keeps flowing. The server's firewall must let it reach this server's MySQL (port 3306).</li>
    <?php else: ?>
    <li><strong>Install the node</strong> with the bundle: <code>sudo bash install.sh --join=&lt;bundle&gt;</code></li>
    <?php endif; ?>
    <?php if (!$email): ?><li><strong>Approve it</strong>: the installer prints a public key – paste it on the server's page here.</li><?php endif; ?>
  </ol>
</section>
</div>

// Browser end-to-end test for mandatory admin 2FA and passkeys, using Chromium's
// virtual WebAuthn authenticator. Run against a dev panel (see README):
//   config: 'security' => ['webauthn_rp_id' => 'localhost', 'webauthn_origins' => ['http://localhost:8080']]
//   admin@example.test / correcthorse123 with no 2FA; customer priya@bakehouse.example / customer-pass-123 with portal access
//   MH_CONFIG=... node panel/tests/e2e/passkeys.js /tmp/screens
const { chromium } = require('playwright');
const { execSync } = require('child_process');
(async () => {
  const b = await chromium.launch(); const ctx = await b.newContext({ viewport: { width: 1360, height: 900 } }); const p = await ctx.newPage();
  const base = 'http://localhost:8080', out = process.argv[2]; const errs = [];
  p.on('pageerror', e => errs.push(e.message)); p.on('console', m => { if (m.type() === 'error' && !m.text().includes('status of 4')) errs.push(m.text()); });
  const cdp = await ctx.newCDPSession(p); await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const login = async (email, pw) => { await p.goto(base + '/login'); await p.fill('input[name=email]', email); await p.fill('input[name=password]', pw); await p.click('button:has-text("Sign in")'); await p.waitForLoadState(); };
  const logout = async () => { await p.click('button[aria-label="Sign out"]'); await p.waitForURL(base + '/login'); };

  console.log('1. admin without 2FA signs in with password');
  await login('admin@example.test', 'correcthorse123');
  await p.goto(base + '/sites'); console.log('   /sites →', new URL(p.url()).pathname, '|', (await p.textContent('.alert-warning')).trim().slice(0, 70));
  await p.screenshot({ path: `${out}/p1-enforced.png`, fullPage: true });

  console.log('2. register a passkey');
  await p.fill('#passkey-name', 'Test laptop'); await p.click('button:has-text("Add a passkey")'); await p.waitForURL('**/account?passkey=added**'); await p.waitForLoadState();
  console.log('   flash:', (await p.textContent('.alert-success')).trim());
  console.log('   listed:', (await p.textContent('#passkeys .list')).replace(/\s+/g, ' ').trim());
  await p.goto(base + '/sites'); console.log('   /sites now →', new URL(p.url()).pathname);
  await p.goto(base + '/account'); await p.screenshot({ path: `${out}/p2-account.png`, fullPage: true });

  console.log('3. removing the only second factor is refused');
  p.once('dialog', d => d.accept()); await p.click('button[aria-label="Remove passkey"]'); await p.waitForLoadState();
  console.log('   flash:', (await p.textContent('.alert-error')).trim().slice(0, 80));

  console.log('4. passwordless sign-in');
  await logout(); await p.screenshot({ path: `${out}/p3-login.png` });
  await p.click('button:has-text("Sign in with a passkey")'); await p.waitForURL(base + '/');
  console.log('   signed in →', new URL(p.url()).pathname, '| user:', (await p.textContent('.user-meta strong')).trim());

  console.log('5. password + passkey as the second factor');
  await logout(); await login('admin@example.test', 'correcthorse123');
  console.log('   after password →', new URL(p.url()).pathname); await p.screenshot({ path: `${out}/p4-2fa.png` });
  await p.click('button:has-text("Use your passkey")'); await p.waitForURL(base + '/'); console.log('   after passkey →', new URL(p.url()).pathname);
  const creds = (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials;
  console.log('   authenticator: resident=', creds[0].isResidentCredential, 'signCount=', creds[0].signCount);

  console.log('6. a passkey the panel does not know is rejected');
  await logout(); await cdp.send('WebAuthn.clearCredentials', { authenticatorId });
  await p.click('button:has-text("Sign in with a passkey")'); await p.waitForSelector('#passkey-error:not([hidden])');
  console.log('   error:', (await p.textContent('#passkey-error')).trim());

  console.log('7. customer (2FA optional) is not forced');
  await login('priya@bakehouse.example', 'customer-pass-123'); await p.goto(base + '/sites'); console.log('   /sites →', new URL(p.url()).pathname); await logout();

  console.log('8. lockout recovery from SSH');
  console.log('   ' + execSync('php bin/mh reset-2fa admin@example.test 2>&1').toString().trim().split('\n').join('\n   '));
  await login('admin@example.test', 'correcthorse123'); console.log('   after password →', new URL(p.url()).pathname, '(no 2FA step; setup required)');
  await p.goto(base + '/databases'); console.log('   /databases →', new URL(p.url()).pathname);
  console.log('errors:', JSON.stringify(errs));
  await b.close();
})();

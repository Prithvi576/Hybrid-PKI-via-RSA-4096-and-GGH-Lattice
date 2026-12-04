const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
function checkControls(file, required) {
  const html = fs.readFileSync(path.join(root, file), 'utf8');
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(match => match[1]);
  assert.equal(new Set(ids).size, ids.length, `${file}: duplicate control IDs`);
  for (const id of required) assert(ids.includes(id), `${file}: missing required operator control ${id}`);
  return html;
}
const sender = checkControls('sender/ui/index.html', [
  'floatReceiverIp', 'floatReceiverPort', 'floatReconnectBtn', 'statusTcp',
  'statusMtlsIdentity', 'statusPeerCert', 'statusTlsVersion', 'statusTlsCipher',
  'generateRsa', 'generateGgh', 'viewCertificateBtn', 'certSubject', 'certIssuer',
  'certSerial', 'certFingerprint', 'tabBtnAuditLog', 'commandInput', 'signSend',
  'machineSearch', 'addMachine', 'machineOptions', 'toggleSecurity', 'toggleMachines'
]);
const receiver = checkControls('receiver/ui/dashboard.html', [
  'tabOverview', 'tabTesting', 'tabLogs', 'btnManualRefresh', 'btnResetPlc',
  'customSenderId', 'customTargetDevice', 'customCommandType',
  'btnSubmitCustom', 'logSearchInput', 'logOutcomeFilter', 'logCategoryFilter',
  ...Array.from({length: 8}, (_, i) => `stage-${i + 1}`)
]);
for (const scenario of ['valid', 'tamper_command', 'replay', 'unauthorized_role',
                        'untrusted_ca', 'revoked_cert', 'invalid_rsa', 'invalid_ggh', 'missing_key']) {
  assert(receiver.includes(`data-scenario="${scenario}"`), `Missing attack scenario: ${scenario}`);
}
assert(!/\bhawk\b/i.test(sender + receiver), 'No product branding in operator screens');
assert(!sender.includes('conversation-intro') && !sender.includes('channel-illustration'), 'No decorative command/security banners');
assert(/<summary>\s*Connection details\s*<\/summary>/.test(sender), 'Connection diagnostics remain accessible');
assert(/<summary>\s*Signing keys\b/.test(sender), 'Signing-key controls remain accessible');
assert(/<option value="STATUS" selected>/.test(receiver), 'Custom test starts with STATUS');
assert(!receiver.includes('id="customParams"'), 'Custom form omits unsigned parameters');
assert(!receiver.includes('HTTP BRIDGE API') && !receiver.includes('SECURITY POSTURE'), 'No developer/status filler cards');
for (const [script, markup] of [['sender/ui/app.js', sender], ['receiver/ui/dashboard.js', receiver]]) {
  const source = fs.readFileSync(path.join(root, script), 'utf8');
  const knownIds = new Set([...((markup + source).matchAll(/\bid="([^"]+)"/g))].map(match => match[1]));
  for (const match of source.matchAll(/(?:\$\(["']#|getElementById\(["'])([\w-]+)["']/g)) {
    assert(knownIds.has(match[1]), `${script}: references missing interface element ${match[1]}`);
  }
}
console.log('PASS: restored connection, TCP/TLS, keys, certificate, testing, pipeline and audit controls.');

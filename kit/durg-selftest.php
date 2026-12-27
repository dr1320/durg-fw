#!/usr/local/bin/php
<?php
/*
 * DURG-FW cryptographic self-tests (FPT_TST_EXT.1) - known-answer and pairwise tests of the OpenSSL library
 * used by the TLS/SSH services (PHP openssl extension and /usr/local/bin/openssl link the same libcrypto).
 *   selftest.php            run all tests, print one line per test, exit 0 only if every test passes
 *   selftest.php --boot     the same; called by rc.syshook.d/early/02-durg-selftest before any service starts
 *   selftest.php --json     machine-readable result
 * No private key is shipped: signatures are checked as known-answer verifies (fixed public key and signature)
 * and as pairwise sign/verify tests with a key pair generated for the test and discarded.
 * Test only: DURG_SELFTEST_CORRUPT=<test name> changes the expected value of that test (shows failure detection).
 */
$corrupt = getenv('DURG_SELFTEST_CORRUPT') ?: '';
$results = [];
function t($name, $ok, $detail = '') { global $results; $results[] = [$name, (bool)$ok, $detail]; }
function exp_hex($name, $hex) { global $corrupt; return $corrupt === $name ? strrev($hex) : $hex; }
function h($b) { return bin2hex($b); }
function x($s) { return hex2bin($s); }
$OPENSSL_CLI = '/usr/local/bin/openssl';

if (!extension_loaded('openssl')) { fwrite(STDERR, "openssl extension not loaded\n"); exit(2); }
t('library', true, OPENSSL_VERSION_TEXT);

/* SHA-2 (FIPS 180-4 example "abc") through the OpenSSL library */
foreach ([
    'sha256' => 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'sha384' => 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    'sha512' => 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
] as $alg => $want) {
    t($alg, openssl_digest('abc', $alg) === exp_hex($alg, $want), 'FIPS 180-4 "abc"');
}

/* HMAC-SHA-256 (RFC 4231 test case 2) through the OpenSSL command (same libcrypto) */
$hm = trim((string)shell_exec("printf 'what do ya want for nothing?' | $OPENSSL_CLI dgst -sha256 -hmac Jefe 2>/dev/null"));
$hm = preg_replace('/^.*= */', '', $hm);
t('hmac-sha256', $hm === exp_hex('hmac-sha256', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'), 'RFC 4231 TC2');

/* AES-CBC (NIST SP 800-38A F.2.1) encrypt and decrypt */
$k = x('2b7e151628aed2a6abf7158809cf4f3c'); $iv = x('000102030405060708090a0b0c0d0e0f'); $p = x('6bc1bee22e409f96e93d7e117393172a');
$c = openssl_encrypt($p, 'aes-128-cbc', $k, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
t('aes-128-cbc-enc', $c !== false && h($c) === exp_hex('aes-128-cbc-enc', '7649abac8119b246cee98e9b12e9197d'), 'SP 800-38A F.2.1');
t('aes-128-cbc-dec', openssl_decrypt($c, 'aes-128-cbc', $k, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv) === $p, 'SP 800-38A F.2.2');

/* AES-GCM (McGrew/Viega GCM test cases 2 and 14): ciphertext and tag, decrypt with tag, tampered tag refused */
foreach ([
    'aes-128-gcm' => [16, '0388dace60b6a392f328c2b971b2fe78', 'ab6e47d42cec13bdf53a67b21257bddf', 'GCM TC2'],
    'aes-256-gcm' => [32, 'cea7403d4d606b6e074ec5d3baf39d18', 'd0d1c8a799996bf0265b98b5d48ab919', 'GCM TC14'],
] as $alg => [$kl, $wc, $wt, $ref]) {
    $tag = '';
    $c = openssl_encrypt(str_repeat("\0", 16), $alg, str_repeat("\0", $kl), OPENSSL_RAW_DATA, str_repeat("\0", 12), $tag, '', 16);
    t($alg . '-enc', $c !== false && h($c) === exp_hex($alg . '-enc', $wc) && h($tag) === $wt, $ref);
    t($alg . '-dec', openssl_decrypt($c, $alg, str_repeat("\0", $kl), OPENSSL_RAW_DATA, str_repeat("\0", 12), $tag) === str_repeat("\0", 16), $ref);
    $bad = $tag; $bad[0] = chr(ord($bad[0]) ^ 1);
    t($alg . '-tag', openssl_decrypt($c, $alg, str_repeat("\0", $kl), OPENSSL_RAW_DATA, str_repeat("\0", 12), $bad) === false, 'modified tag refused');
}

/* Signatures: known-answer verification of fixed signatures, then a pairwise test with a fresh key pair */
$msg = 'DURG-FW known-answer test message';
$rsa_pub = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyhyfN6p0W/GWLMF9kANk
Su7kmpf36vF9JJWPaJbns/yyqVU0nIwd9u1yWHTcKibvMYM/n+Zg7O7b01vfZa/w
YVUy+yGZvCcxFcyW3r+7Ap+ZARq8uC7MIo+xe0el/7P+Cop731G0mlcQR356ZM1X
QycXCiWcBFP/BPKMkO4BVWg7mMjgLxcOZCt0op2mVW03z47eDmg5sHek5R3JpXPz
fgNp8YVHTwXXX6W+I7py0Xg5tuHXolCCDKEK5k3lkrH91ZsziMuhr9l+3evCDU+m
o1CMwpEqLLQyAk90sSNq15RIk6YHAN6ERdHqqQZ0/UJk1LVXIh5vkekhahoNunOl
uwIDAQAB
-----END PUBLIC KEY-----
PEM;
$ec_pub = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEXWvl79zJM1DZnj5/ju5Uk89YTxfCJWl4
Tbbc2bCnwG9s6mE9fMcxoLXUOzIZ6tbF3AutuL85nrw8zO52Y09lVCWJ4AjDQLrQ
5SUl7/25+YgIXqslTtb7N6N9nvGaI3Be
-----END PUBLIC KEY-----
PEM;
$rsa_sig = x(exp_hex('rsa-verify', '3f1a758e1677ff9f32713a90282646b6ad8a681e7159db2167766f25d02dbb8788ad86c6fbb9027f84dba575de1d6e165ae9f6bf55f198620ec1f03bc10c508a96e41454e241509957c8e5fd03bbde9b5cc6dafdd93216f8916ad96f7452d3fbbe7aad18f5175c381f5434f588f34b20d075afd347da1d410d7125b101a9bc23c5a4d93dddf69cda98b9b433a4f48553cf1403be29e3dcf67f40bea45e50712ccec7954d8ce4b01ce484a1626cce8dcd6e0cebf4f100ab3efeb55d616eeeb72643acf391c68788ae25cade086a45cbc251cfd507c38ce08f83619153df91865a46a6251e5ec0d1749563d13106b5ba2edeafbb72d3194ae0e5de4a5448554e58'));
$ec_sig = x(exp_hex('ecdsa-verify', '3066023100a8bb63d014f7d6089e3b968ac466d643c64bf0a4e6fd27b622cb8c795b9125b151e13b27e71d9d95ce143511737903fa023100a74632993e91ab05175c396b7ee9050a0d88aac5d655da5a13822059e198c4e10df72ca074c599e20c48691dc66b35a3'));
t('rsa-verify', openssl_verify($msg, $rsa_sig, $rsa_pub, OPENSSL_ALGO_SHA256) === 1, 'RSA-2048 PKCS#1 v1.5 SHA-256, fixed signature');
t('rsa-verify-neg', openssl_verify($msg . 'x', $rsa_sig, $rsa_pub, OPENSSL_ALGO_SHA256) === 0, 'changed message refused');
t('ecdsa-verify', openssl_verify($msg, $ec_sig, $ec_pub, OPENSSL_ALGO_SHA384) === 1, 'ECDSA P-384 SHA-384, fixed signature');
t('ecdsa-verify-neg', openssl_verify($msg . 'x', $ec_sig, $ec_pub, OPENSSL_ALGO_SHA384) === 0, 'changed message refused');
foreach ([
    'rsa-pairwise' => [['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048], OPENSSL_ALGO_SHA256],
    'ecdsa-pairwise' => [['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1'], OPENSSL_ALGO_SHA384],
] as $name => [$opt, $alg]) {
    $kp = @openssl_pkey_new($opt + ['config' => '/usr/local/openssl/openssl.cnf']);
    if ($kp === false) { $kp = @openssl_pkey_new($opt); }
    $sig = '';
    $ok = $kp !== false && openssl_sign($msg, $sig, $kp, $alg);
    $pub = $ok ? openssl_pkey_get_details($kp)['key'] : '';
    t($name, $ok && openssl_verify($msg, $sig, $pub, $alg) === 1 && openssl_verify($msg . 'x', $sig, $pub, $alg) === 0, 'sign with a fresh key, verify, changed message refused');
}

/* Random bit generator: continuous test (two outputs differ, neither is constant) */
$r1 = openssl_random_pseudo_bytes(32, $s1); $r2 = openssl_random_pseudo_bytes(32, $s2);
t('drbg', $s1 && $s2 && $r1 !== $r2 && trim($r1, $r1[0]) !== '' && trim($r2, $r2[0]) !== '', 'two 256-bit outputs differ and are not constant');

$failed = array_filter($results, fn($r) => !$r[1]);
if (in_array('--json', $argv ?? [], true)) {
    echo json_encode(['passed' => count($results) - count($failed), 'failed' => count($failed),
        'tests' => array_map(fn($r) => ['test' => $r[0], 'ok' => $r[1], 'ref' => $r[2]], $results)], JSON_PRETTY_PRINT), "\n";
} else {
    foreach ($results as [$n, $ok, $d]) { printf("%s  %-18s %s\n", $ok ? 'PASS' : 'FAIL', $n, $d); }
    printf("DURG-FW cryptographic self-test: %d passed, %d failed\n", count($results) - count($failed), count($failed));
}
exit(count($failed) ? 1 : 0);

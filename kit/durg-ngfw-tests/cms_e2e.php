<?php
// Runs inside the DURG-CMS app container (php artisan tinker): central management checks against DURG-FW #1.
use App\Models\Firewall;
use App\Services\DurgFwApiService;

$out = [];
$fw = Firewall::find(1);
$api = new DurgFwApiService($fw);

// 1 status pull
try {
    $st = $api->refreshSystemStatus();
    $ver = $api->getSystemVersion();
    $out['status'] = ['ok' => true, 'name' => $fw->name, 'version' => $ver, 'keys' => array_slice(array_keys($st), 0, 12)];
} catch (\Throwable $e) {
    $out['status'] = ['ok' => false, 'error' => substr($e->getMessage(), 0, 300)];
}

// 2 push an alias from the CMS, apply, read back, delete
try {
    $c = $api->createFirewallAlias(['name' => 'ngfwtest_cms', 'type' => 'host', 'content' => '198.51.100.77',
                                    'description' => 'NGFWTEST pushed from DURG-CMS', 'enabled' => '1']);
    $api->applyFirewallAliases();
    $uuid = $c['uuid'] ?? null;
    $back = $uuid ? $api->getFirewallAlias($uuid) : [];
    $out['alias'] = ['create' => $c, 'readback_name' => $back['alias']['name'] ?? ($back['name'] ?? null)];
    $out['alias_uuid'] = $uuid;
} catch (\Throwable $e) {
    $out['alias'] = ['error' => substr($e->getMessage(), 0, 300)];
}

// 3 alerts the CMS holds for this firewall (from DURG-FW security collection)
$out['alerts'] = DB::table('firewall_alerts')->where('firewall_id', 1)->orderByDesc('last_seen_at')->limit(8)
    ->get(['rule_key', 'severity', 'category', 'title', 'count', 'last_seen_at', 'resolved_at'])->toArray();

file_put_contents('/tmp/cms_e2e.json', json_encode($out, JSON_PRETTY_PRINT));
echo "CMSE2E-DONE\n";

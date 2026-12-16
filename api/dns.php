<?php
/**
 * DNS lookup API — メール認証かんたん設定 / Имэйл баталгаажуулалтын хялбар тохиргоо
 *
 * GET api/dns.php?name=_dmarc.example.co.jp&type=TXT
 * → {"ok":true,"name":"_dmarc.example.co.jp","type":"TXT","records":["v=DMARC1; p=none; ..."]}
 *
 * サーバーの PHP（dns_get_record）で実際の DNS を引きます。
 * Серверийн PHP (dns_get_record)-ээр жинхэнэ DNS-ийг асууна.
 */
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function out(array $body, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    out(['ok' => false, 'error' => 'method_not_allowed'], 405);
}

$name = strtolower(trim((string)($_GET['name'] ?? '')));
$name = rtrim($name, '.');
$type = strtoupper(trim((string)($_GET['type'] ?? 'TXT')));

// ホスト名の検証（_dmarc / _domainkey のようなアンダースコアを許可）
// Хостын нэрийг шалгана (_dmarc, _domainkey зэрэг доогуур зураасыг зөвшөөрнө)
$label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?';
if ($name === '' || strlen($name) > 253 || !preg_match("/^(?:{$label}\\.)+[a-z][a-z0-9-]{0,62}$/", $name)) {
    out(['ok' => false, 'error' => 'invalid_name'], 400);
}

$types = ['TXT' => DNS_TXT, 'MX' => DNS_MX, 'A' => DNS_A, 'AAAA' => DNS_AAAA];
if (!isset($types[$type])) {
    out(['ok' => false, 'error' => 'invalid_type', 'allowed' => array_keys($types)], 400);
}

$raw = @dns_get_record($name, $types[$type]);
if ($raw === false) {
    out(['ok' => false, 'error' => 'lookup_failed', 'name' => $name, 'type' => $type], 502);
}

$records = [];
foreach ($raw as $r) {
    switch ($type) {
        case 'TXT':
            // 255文字ごとに分割された文字列を連結 / 255 тэмдэгтээр хуваагдсан хэсгүүдийг нийлүүлнэ
            $records[] = isset($r['entries']) ? implode('', $r['entries']) : (string)($r['txt'] ?? '');
            break;
        case 'MX':
            $records[] = ($r['pri'] ?? 0) . ' ' . ($r['target'] ?? '');
            break;
        case 'A':
            $records[] = (string)($r['ip'] ?? '');
            break;
        case 'AAAA':
            $records[] = (string)($r['ipv6'] ?? '');
            break;
    }
}

out(['ok' => true, 'name' => $name, 'type' => $type, 'records' => array_values(array_filter($records, 'strlen'))]);

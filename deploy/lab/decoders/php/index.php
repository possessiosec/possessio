<?php
// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
// Diz por quais leituras deste runtime o token do laboratório aparece no pedido recebido.
$needle = getenv('NEEDLE');
$hit = [];
function leaves($v, $how, &$out) {
    if (is_array($v)) { foreach ($v as $k => $x) { $out[] = [$how, (string)$k]; leaves($x, $how, $out); } }
    elseif (is_string($v)) { $out[] = [$how, $v]; }
}
$vals = [];
leaves($_GET, 'query', $vals); leaves($_POST, 'form', $vals); leaves($_COOKIE, 'cookie', $vals);
foreach ($_SERVER as $k => $v) { if (str_starts_with($k, 'HTTP_') && $k !== 'HTTP_COOKIE') leaves($v, 'header', $vals); }
leaves(explode('/', rawurldecode(strtok($_SERVER['REQUEST_URI'], '?'))), 'path', $vals);
$raw = file_get_contents('php://input');
$vals[] = ['raw', $raw];
leaves(json_decode($raw, true), 'json', $vals);
$join = []; // cookies em pedaços, juntados pelo índice
foreach ($_COOKIE as $k => $v) { if (is_string($v) && preg_match('/^(.*)_(\d+)$/', (string)$k, $m)) $join[$m[1]][(int)$m[2]] = $v; }
foreach ($join as $p) { ksort($p); $vals[] = ['cookie-join', implode('', $p)]; }
for ($depth = 0; $depth < 3; $depth++) {
    $next = [];
    foreach ($vals as [$how, $v]) {
        if (str_contains($v, $needle)) { $hit[$how] = true; continue; }
        if (strlen($v) < 24) continue;
        if (($d = urldecode($v)) !== $v) $next[] = ["$how>url", $d];
        if (($d = base64_decode($v)) !== false && $d !== '') $next[] = ["$how>b64", $d];
        if (($d = base64_decode(strtr($v, '-_', '+/'))) !== false && $d !== '') $next[] = ["$how>b64url", $d];
        leaves(json_decode($v, true), "$how>json", $next);
    }
    $vals = $next;
}
header('content-type: application/json');
echo json_encode(array_keys($hit));

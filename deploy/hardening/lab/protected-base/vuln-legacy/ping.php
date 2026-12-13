<?php
// Funcionalidade legítima com a falha clássica: o endereço vai direto para o shell (injeção de comando).
header('Content-Type: text/plain');
system('ping -c 1 -W 1 ' . ($_GET['ip'] ?? '127.0.0.1') . ' 2>&1', $rc);
echo "rc=$rc\n";

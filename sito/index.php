<?php
/**
 * App "Controllo hosting": verifica che il server Aruba abbia tutto quello che serve.
 * Viene eseguita da gate.php solo dopo l'accesso (le funzioni del nucleo sono già disponibili).
 */
declare(strict_types=1);

// mai a chi non ha fatto l'accesso, nemmeno da un link pubblico: descrive il server
if (defined('TORNIL_APP_PUBBLICA') || utente_autenticato() === null) {
    http_response_code(403);
    exit('Pagina riservata.');
}
$utente = utente_autenticato();
$e = static fn($v): string => htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8');

$dirSessioni = TORNIL_DATI . '/sessioni';
$controlli = [
    ['Versione PHP', PHP_VERSION, version_compare(PHP_VERSION, '8.1', '>='), 'Serve PHP 8.1 o superiore: si sceglie dal pannello Aruba.'],
    ['Connessione HTTPS', e_https() ? 'attiva' : 'non attiva', e_https(), 'Controlla che il certificato SSL sia attivo sul dominio.'],
    ['Cartella dati scrivibile', is_writable(TORNIL_DATI) ? 'sì' : 'no', is_writable(TORNIL_DATI), 'PHP deve poter scrivere in _privato/dati (sessioni e tentativi di accesso).'],
    ['Sessioni nella cartella privata', session_save_path() === $dirSessioni ? 'sì' : 'no, usa ' . session_save_path(), session_save_path() === $dirSessioni, 'Se no, le sessioni restano nella cartella condivisa del server.'],
    ['File delle credenziali', is_file(TORNIL_PRIVATO . '/config.php') ? 'presente' : 'assente', is_file(TORNIL_PRIVATO . '/config.php'), 'Viene creato in pubblicazione dai Secrets di GitHub.'],
];
foreach (['pdo_mysql' => 'Database MySQL (PDO)', 'mbstring' => 'Testi multilingua', 'openssl' => 'Crittografia', 'json' => 'JSON', 'curl' => 'Chiamate HTTP', 'gd' => 'Elaborazione immagini', 'zip' => 'Archivi ZIP'] as $ext => $uso) {
    $controlli[] = ["Estensione $ext", $uso, extension_loaded($ext), "Non disponibile: $uso non funzionerà."];
}

$limiti = [
    'Server web' => $_SERVER['SERVER_SOFTWARE'] ?? 'non indicato',
    'Memoria massima per script' => ini_get('memory_limit'),
    'Tempo massimo di esecuzione' => ini_get('max_execution_time') . ' secondi',
    'Dimensione massima upload' => ini_get('upload_max_filesize'),
    'Dimensione massima POST' => ini_get('post_max_size'),
    'Fuso orario PHP' => date_default_timezone_get(),
    'Ora del server' => date('d/m/Y H:i:s'),
    'Indirizzo IP visto dal server' => ip_cliente(),
    'Inoltrato da proxy (X-Forwarded-For)' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? 'nessuno',
];
$okTotali = count(array_filter($controlli, static fn($c) => $c[2]));
?>
<!doctype html>
<html lang="it">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Controllo hosting – tornil</title>
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <style>
    :root { --notte:#0E1538; --superficie:#18215A; --segnale:#FFB347; --eco:#A9E4FF; --carta:#ECEEF8; --tenue:#9AA3CC; --errore:#FF9A8A; }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--notte); color: var(--carta); font: 17px/1.5 system-ui, sans-serif; }
    main { max-width: 56rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
    a { color: var(--eco); }
    h1 { font-size: clamp(2rem, 5vw, 3rem); line-height: 1; margin: 2rem 0 0.5rem; letter-spacing: -0.02em; }
    .sintesi { color: var(--tenue); margin: 0 0 2rem; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 2.5rem; }
    th, td { text-align: left; padding: 0.75rem 0.5rem; border-bottom: 1px solid rgba(154,163,204,.18); vertical-align: top; }
    th { color: var(--tenue); font-weight: 500; font-size: .875rem; }
    .ok { color: var(--segnale); }
    .ko { color: var(--errore); }
    .nota { color: var(--tenue); font-size: .875rem; }
    h2 { font-size: 1.3rem; margin: 0 0 .5rem; }
  </style>
</head>
<body>
<main>
  <a href="/dashboard">Torna alla dashboard</a>
  <h1>Controllo hosting</h1>
  <p class="sintesi"><?= $okTotali ?> controlli superati su <?= count($controlli) ?>. Accesso come <?= $e($utente) ?>.</p>

  <table>
    <thead><tr><th scope="col">Controllo</th><th scope="col">Valore</th><th scope="col">Esito</th></tr></thead>
    <tbody>
    <?php foreach ($controlli as [$nome, $valore, $ok, $aiuto]): ?>
      <tr>
        <td><?= $e($nome) ?><?php if (!$ok): ?><br><span class="nota"><?= $e($aiuto) ?></span><?php endif; ?></td>
        <td><?= $e($valore) ?></td>
        <td class="<?= $ok ? 'ok' : 'ko' ?>"><?= $ok ? 'Superato' : 'Da sistemare' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h2>Limiti e ambiente</h2>
  <table>
    <tbody>
    <?php foreach ($limiti as $nome => $valore): ?>
      <tr><th scope="row"><?= $e($nome) ?></th><td><?= $e($valore) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <p class="nota">Se "Indirizzo IP visto dal server" non è il tuo IP reale, il limite ai tentativi di accesso conta tutti i visitatori insieme: in quel caso va adattata la funzione ip_cliente() in _privato/nucleo.php.</p>
</main>
</body>
</html>

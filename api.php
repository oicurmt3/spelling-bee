<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
$scriptDir = str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/')));
$cookiePath = ($scriptDir === '/' || $scriptDir === '.' || $scriptDir === '') ? '/' : rtrim($scriptDir, '/') . '/';
session_set_cookie_params([
    'lifetime' => 0,
    'path' => $cookiePath,
    'secure' => $secure,
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

const CHALLENGE_TTL = 604800; // 7 days
const MAX_WORDS = 1000;
const RATE_WINDOW = 3600;
const RATE_SAVE_LIMIT = 30;
const RATE_GET_LIMIT = 120;
const RATE_REGISTER_LIMIT = 8;
const RATE_PLAY_LIMIT = 80;
const PLAYER_COOKIE = 'bee_player';
const SCORE_KEEP = 200;

$dataDir = __DIR__ . DIRECTORY_SEPARATOR . 'data';
$challengeDir = $dataDir . DIRECTORY_SEPARATOR . 'challenges';
$indexFile = $dataDir . DIRECTORY_SEPARATOR . 'challenge-index.json';
$rateFile = $dataDir . DIRECTORY_SEPARATOR . 'rate-limit.json';

function json_out(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return preg_replace('/[^0-9a-fA-F:.]/', '', $ip) ?: '0.0.0.0';
}

function ensure_storage(string $dataDir, string $challengeDir): void
{
    if (!is_dir($challengeDir) && !mkdir($challengeDir, 0755, true) && !is_dir($challengeDir)) {
        json_out(500, ['ok' => false, 'error' => 'storage']);
    }
    $htaccess = $dataDir . DIRECTORY_SEPARATOR . '.htaccess';
    if (!is_file($htaccess)) {
        file_put_contents($htaccess, "Require all denied\n");
    }
}

function read_json_file(string $path, array $fallback): array
{
    if (!is_file($path)) {
        return $fallback;
    }
    $raw = file_get_contents($path);
    if ($raw === false || $raw === '') {
        return $fallback;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : $fallback;
}

function write_json_file(string $path, array $data): void
{
    $tmp = $path . '.tmp';
    $json = json_encode($data, JSON_UNESCAPED_SLASHES);
    if ($json === false || file_put_contents($tmp, $json, LOCK_EX) === false) {
        json_out(500, ['ok' => false, 'error' => 'write']);
    }
    rename($tmp, $path);
}

function rate_limit(string $rateFile, string $bucket, int $limit): void
{
    $now = time();
    $ip = client_ip();
    $fp = fopen($rateFile, 'c+');
    if ($fp === false) {
        json_out(500, ['ok' => false, 'error' => 'rate']);
    }
    flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $data = is_string($raw) && $raw !== '' ? json_decode($raw, true) : [];
    if (!is_array($data)) {
        $data = [];
    }

    foreach ($data as $key => $entry) {
        if (!is_array($entry) || (($entry['start'] ?? 0) + RATE_WINDOW) < $now) {
            unset($data[$key]);
        }
    }

    $key = $bucket . ':' . $ip;
    $entry = $data[$key] ?? ['start' => $now, 'count' => 0];
    if (($entry['start'] + RATE_WINDOW) < $now) {
        $entry = ['start' => $now, 'count' => 0];
    }
    $entry['count']++;
    $data[$key] = $entry;

    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, json_encode($data));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);

    if ($entry['count'] > $limit) {
        json_out(429, ['ok' => false, 'error' => 'rate']);
    }
}

function challenge_path(string $challengeDir, string $id): string
{
    return $challengeDir . DIRECTORY_SEPARATOR . $id . '.json';
}

function is_valid_id(string $id): bool
{
    return (bool) preg_match('/^[a-f0-9]{32}$/', $id);
}

function is_valid_challenge_id(string $id): bool
{
    return (bool) preg_match('/^(?:[a-f0-9]{8}|[a-f0-9]{32})$/', $id);
}

function new_challenge_id(string $challengeDir): string
{
    for ($attempt = 0; $attempt < 12; $attempt++) {
        $id = bin2hex(random_bytes(4));
        if (!is_file(challenge_path($challengeDir, $id))) {
            return $id;
        }
    }

    return bin2hex(random_bytes(16));
}

function purge_expired(string $challengeDir, string $indexFile): array
{
    $now = time();
    $index = read_json_file($indexFile, []);
    $changed = false;

    foreach (glob($challengeDir . DIRECTORY_SEPARATOR . '*.json') ?: [] as $file) {
        $record = read_json_file($file, []);
        $expires = (int) ($record['expiresAt'] ?? 0);
        $id = (string) ($record['id'] ?? '');
        if ($expires < $now) {
            @unlink($file);
            if ($id !== '' && isset($index[$record['hash'] ?? '']) && $index[$record['hash']] === $id) {
                unset($index[$record['hash']]);
            }
            $changed = true;
        }
    }

    foreach ($index as $hash => $id) {
        if (!is_string($id) || !is_valid_challenge_id($id) || !is_file(challenge_path($challengeDir, $id))) {
            unset($index[$hash]);
            $changed = true;
        }
    }

    if ($changed) {
        write_json_file($indexFile, $index);
    }

    return $index;
}

function normalize_deck($deck, int $wordCount): ?array
{
    if (!is_array($deck) || $wordCount < 1 || $wordCount > MAX_WORDS || count($deck) !== $wordCount) {
        return null;
    }
    $seen = [];
    $normalized = [];
    foreach ($deck as $value) {
        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            return null;
        }
        $index = (int) $value;
        if ($index < 0 || $index >= $wordCount || isset($seen[$index])) {
            return null;
        }
        $seen[$index] = true;
        $normalized[] = $index;
    }
    return $normalized;
}

function game_hash(array $deck, int $beat, string $version, string $mode): string
{
    return hash('sha256', json_encode([$deck, $beat, $version, $mode], JSON_UNESCAPED_SLASHES));
}

function normalize_mode($mode): string
{
    $mode = is_string($mode) ? $mode : 'classic';
    return in_array($mode, ['classic', 'twentyfive', 'timed'], true) ? $mode : 'classic';
}

function players_file(string $dataDir): string
{
    return $dataDir . DIRECTORY_SEPARATOR . 'players.json';
}

function scores_file(string $dataDir): string
{
    return $dataDir . DIRECTORY_SEPARATOR . 'scores.json';
}

function word_stats_file(string $dataDir): string
{
    return $dataDir . DIRECTORY_SEPARATOR . 'word-stats.json';
}

function update_word_stats(string $dataDir, array $log): void
{
    if ($log === []) {
        return;
    }
    $path = word_stats_file($dataDir);
    $lock = fopen($path . '.lock', 'c+');
    if ($lock === false) {
        return;
    }
    flock($lock, LOCK_EX);
    $data = read_json_file($path, ['words' => []]);
    $words = is_array($data['words'] ?? null) ? $data['words'] : [];
    foreach ($log as $row) {
        if (!is_array($row)) {
            continue;
        }
        $key = mb_strtolower(trim((string) ($row['correct'] ?? '')));
        if ($key === '') {
            continue;
        }
        if (!isset($words[$key]) || !is_array($words[$key])) {
            $words[$key] = ['correct' => 0, 'miss' => 0];
        }
        if (!empty($row['ok'])) {
            $words[$key]['correct'] = (int) ($words[$key]['correct'] ?? 0) + 1;
        } else {
            $words[$key]['miss'] = (int) ($words[$key]['miss'] ?? 0) + 1;
        }
    }
    $json = json_encode(['words' => $words], JSON_UNESCAPED_SLASHES);
    if ($json !== false) {
        file_put_contents($path, $json, LOCK_EX);
    }
    flock($lock, LOCK_UN);
    fclose($lock);
}

function public_word_stats(string $dataDir): array
{
    $data = read_json_file(word_stats_file($dataDir), ['words' => []]);
    $words = is_array($data['words'] ?? null) ? $data['words'] : [];
    $out = [];
    foreach ($words as $word => $row) {
        if (!is_string($word) || !is_array($row)) {
            continue;
        }
        $correct = max(0, (int) ($row['correct'] ?? 0));
        $miss = max(0, (int) ($row['miss'] ?? 0));
        $seen = $correct + $miss;
        if ($seen < 1) {
            continue;
        }
        $hit = (int) round(($correct * 100) / $seen);
        $out[$word] = [
            'hit' => $hit,
            'miss' => 100 - $hit,
        ];
    }
    return $out;
}

function prune_unshared_scores(array $results): array
{
    $kept = [];
    foreach ($results as $row) {
        if (!is_array($row)) {
            continue;
        }
        $challengeId = (string) ($row['challengeId'] ?? '');
        if ($challengeId !== '' && is_valid_challenge_id($challengeId)) {
            $kept[] = $row;
        }
    }
    return $kept;
}

function store_challenge_score(string $dataDir, array $result): void
{
    $scoresPath = scores_file($dataDir);
    $scores = read_json_file($scoresPath, ['results' => []]);
    $results = prune_unshared_scores(is_array($scores['results'] ?? null) ? $scores['results'] : []);
    $results[] = $result;
    if (count($results) > SCORE_KEEP) {
        $results = array_slice($results, -SCORE_KEEP);
    }
    write_json_file($scoresPath, ['results' => $results]);
}

function attempts_file(string $dataDir): string
{
    return $dataDir . DIRECTORY_SEPARATOR . 'attempts.json';
}

function normalize_name(string $name): ?string
{
    $name = trim(preg_replace('/\s+/', ' ', $name) ?? '');
    if ($name === '' || mb_strlen($name) < 2 || mb_strlen($name) > 20) {
        return null;
    }
    if (!preg_match("/^[\\p{L}\\p{N} .'-]+$/u", $name)) {
        return null;
    }
    return $name;
}

function cookie_path(): string
{
    $dir = str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/')));
    if ($dir === '/' || $dir === '.' || $dir === '') {
        return '/';
    }
    return rtrim($dir, '/') . '/';
}

function set_player_cookie(string $value, bool $secure): void
{
    setcookie(PLAYER_COOKIE, $value, [
        'expires' => time() + 31536000,
        'path' => cookie_path(),
        'secure' => $secure,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function rename_player(string $dataDir, string $challengeDir, string $playerId, string $name): void
{
    $playersPath = players_file($dataDir);
    $store = read_json_file($playersPath, ['players' => [], 'names' => []]);
    if (!isset($store['players'][$playerId]) || !is_array($store['players'][$playerId])) {
        return;
    }
    $store['players'][$playerId]['name'] = $name;
    write_json_file($playersPath, $store);

    $scoresPath = scores_file($dataDir);
    $scores = read_json_file($scoresPath, ['results' => []]);
    $results = is_array($scores['results'] ?? null) ? $scores['results'] : [];
    $changed = false;
    foreach ($results as $index => $row) {
        if (is_array($row) && (string) ($row['playerId'] ?? '') === $playerId) {
            $results[$index]['name'] = $name;
            $changed = true;
        }
    }
    if ($changed) {
        write_json_file($scoresPath, ['results' => $results]);
    }

    if (!is_dir($challengeDir)) {
        return;
    }
    foreach (glob($challengeDir . DIRECTORY_SEPARATOR . '*.json') ?: [] as $challengePath) {
        $challenge = read_json_file($challengePath, []);
        if ((string) ($challenge['creatorId'] ?? '') === $playerId) {
            $challenge['creatorName'] = $name;
            write_json_file($challengePath, $challenge);
        }
    }
}

function current_player(string $dataDir): ?array
{
    $raw = (string) ($_COOKIE[PLAYER_COOKIE] ?? '');
    if (!preg_match('/^([a-f0-9]{32})\.([a-f0-9]{64})$/', $raw, $match)) {
        return null;
    }
    $players = read_json_file(players_file($dataDir), ['players' => [], 'names' => []]);
    $player = $players['players'][$match[1]] ?? null;
    if (!is_array($player)) {
        return null;
    }
    $hash = hash('sha256', $match[2]);
    if (empty($player['tokenHash']) || !hash_equals((string) $player['tokenHash'], $hash)) {
        return null;
    }
    return $player;
}

function require_csrf(array $body): void
{
    $csrf = (string) ($body['csrf'] ?? '');
    if ($csrf === '' || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $csrf)) {
        json_out(403, ['ok' => false, 'error' => 'csrf']);
    }
}

function read_body(): array
{
    $raw = file_get_contents('php://input');
    $body = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($body)) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }
    return $body;
}

function allowed_correct_words(): array
{
    $path = __DIR__ . DIRECTORY_SEPARATOR . 'words.txt';
    $allowed = [];
    $lines = @file($path, FILE_IGNORE_NEW_LINES);
    if ($lines === false) {
        return $allowed;
    }
    foreach ($lines as $line) {
        if (preg_match('/\*\*(.*?)\*\*/', $line, $match)) {
            $word = trim($match[1]);
            if ($word !== '') {
                $allowed[mb_strtolower($word)] = true;
            }
        }
    }
    return $allowed;
}

function clean_words($words, int $score): ?array
{
    if (!is_array($words) || count($words) !== $score) {
        return null;
    }
    $allowed = allowed_correct_words();
    $clean = [];
    foreach ($words as $word) {
        if (!is_string($word)) {
            return null;
        }
        $word = trim($word);
        if ($word === '' || mb_strlen($word) > 40 || !preg_match("/^[\\p{L} .'-]+$/u", $word)) {
            return null;
        }
        if (!isset($allowed[mb_strtolower($word)])) {
            return null;
        }
        $clean[] = $word;
    }
    return $clean;
}

function allowed_incorrect_words(): array
{
    $path = __DIR__ . DIRECTORY_SEPARATOR . 'words.txt';
    $allowed = [];
    $lines = @file($path, FILE_IGNORE_NEW_LINES);
    if ($lines === false) {
        return $allowed;
    }
    foreach ($lines as $line) {
        if (preg_match('/##(.*?)##/', $line, $match)) {
            $word = trim($match[1]);
            if ($word !== '') {
                $allowed[mb_strtolower($word)] = true;
            }
        }
    }
    return $allowed;
}

function clean_spelling($word): ?string
{
    if (!is_string($word)) {
        return null;
    }
    $word = trim($word);
    if ($word === '' || mb_strlen($word) > 40 || !preg_match("/^[\\p{L} .'-]+$/u", $word)) {
        return null;
    }
    return $word;
}

function clean_misses($misses): ?array
{
    if ($misses === null) {
        return [];
    }
    if (!is_array($misses) || count($misses) > MAX_WORDS) {
        return null;
    }
    $correctAllowed = allowed_correct_words();
    $incorrectAllowed = allowed_incorrect_words();
    $clean = [];
    foreach ($misses as $miss) {
        if (!is_array($miss)) {
            return null;
        }
        $correct = clean_spelling($miss['correct'] ?? null);
        $picked = clean_spelling($miss['picked'] ?? null);
        if ($correct === null || $picked === null) {
            return null;
        }
        if (!isset($correctAllowed[mb_strtolower($correct)]) || !isset($incorrectAllowed[mb_strtolower($picked)])) {
            return null;
        }
        if (mb_strtolower($correct) === mb_strtolower($picked)) {
            return null;
        }
        $clean[] = ['correct' => $correct, 'picked' => $picked];
    }
    return $clean;
}

function clean_answer_log($log, array $words, array $misses, int $score): ?array
{
    if ($log === null) {
        return [];
    }
    if (!is_array($log) || count($log) > MAX_WORDS) {
        return null;
    }
    $correctAllowed = allowed_correct_words();
    $incorrectAllowed = allowed_incorrect_words();
    $clean = [];
    $foundWords = [];
    $foundMisses = [];
    foreach ($log as $row) {
        if (!is_array($row)) {
            return null;
        }
        $ok = !empty($row['ok']);
        $correct = clean_spelling($row['correct'] ?? null);
        $picked = clean_spelling($row['picked'] ?? null);
        if ($correct === null || $picked === null || !isset($correctAllowed[mb_strtolower($correct)])) {
            return null;
        }
        if ($ok) {
            if (mb_strtolower($picked) !== mb_strtolower($correct)) {
                return null;
            }
            $foundWords[] = $correct;
        } else {
            if (!isset($incorrectAllowed[mb_strtolower($picked)]) || mb_strtolower($picked) === mb_strtolower($correct)) {
                return null;
            }
            $foundMisses[] = ['correct' => $correct, 'picked' => $picked];
        }
        $clean[] = ['ok' => $ok, 'correct' => $correct, 'picked' => $picked];
    }
    if ($log !== [] && (count($foundWords) !== $score || $foundWords !== $words || $foundMisses !== $misses)) {
        return null;
    }
    return $clean;
}

function max_score_for_mode(string $mode, int $wordCount): int
{
    if ($mode === 'twentyfive') {
        return min(25, $wordCount);
    }
    return $wordCount;
}

ensure_storage($dataDir, $challengeDir);

$action = $_GET['action'] ?? '';

if ($action === 'csrf' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    json_out(200, ['ok' => true, 'csrf' => $_SESSION['csrf']]);
}

if ($action === 'get_challenge' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    rate_limit($rateFile, 'get', RATE_GET_LIMIT);
    $id = strtolower((string) ($_GET['id'] ?? ''));
    if (!is_valid_challenge_id($id)) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }

    $path = challenge_path($challengeDir, $id);
    if (is_file($path)) {
        $record = read_json_file($path, []);
        if ((int) ($record['expiresAt'] ?? 0) < time()) {
            @unlink($path);
            purge_expired($challengeDir, $indexFile);
            json_out(410, ['ok' => false, 'error' => 'expired']);
        }
    }

    purge_expired($challengeDir, $indexFile);
    if (!is_file($path)) {
        json_out(404, ['ok' => false, 'error' => 'missing']);
    }

    $record = read_json_file($path, []);

    json_out(200, [
        'ok' => true,
        'id' => $record['id'],
        'deck' => $record['deck'],
        'beat' => (int) $record['beat'],
        'version' => $record['version'],
        'mode' => normalize_mode($record['mode'] ?? 'classic'),
        'wordCount' => (int) $record['wordCount'],
        'expiresAt' => (int) $record['expiresAt'],
    ]);
}

if ($action === 'save_challenge' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    rate_limit($rateFile, 'save', RATE_SAVE_LIMIT);

    $raw = file_get_contents('php://input');
    $body = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($body)) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }

    $csrf = (string) ($body['csrf'] ?? '');
    if ($csrf === '' || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $csrf)) {
        json_out(403, ['ok' => false, 'error' => 'csrf']);
    }

    $wordCount = (int) ($body['wordCount'] ?? 0);
    $beat = (int) ($body['beat'] ?? -1);
    $version = (string) ($body['version'] ?? '');
    $mode = normalize_mode($body['mode'] ?? 'classic');
    $deck = normalize_deck($body['deck'] ?? null, $wordCount);
    $maxBeat = $mode === 'twentyfive' ? min(25, $wordCount) : $wordCount;

    if ($deck === null || $beat < 0 || $beat > $maxBeat || !preg_match('/^[a-z0-9]{1,16}$/', $version)) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }

    $index = purge_expired($challengeDir, $indexFile);
    $hash = game_hash($deck, $beat, $version, $mode);
    $now = time();
    $expiresAt = $now + CHALLENGE_TTL;
    $id = '';

    $requestedId = strtolower((string) ($body['id'] ?? ''));
    if ($requestedId !== '' && is_valid_challenge_id($requestedId)) {
        $existingPath = challenge_path($challengeDir, $requestedId);
        if (is_file($existingPath)) {
            $existing = read_json_file($existingPath, []);
            if (($existing['hash'] ?? '') === $hash && (int) ($existing['expiresAt'] ?? 0) >= $now) {
                $id = $requestedId;
            }
        }
    }

    if ($id === '' && isset($index[$hash]) && is_valid_challenge_id((string) $index[$hash])) {
        $candidate = (string) $index[$hash];
        $candidatePath = challenge_path($challengeDir, $candidate);
        if (is_file($candidatePath)) {
            $existing = read_json_file($candidatePath, []);
            if ((int) ($existing['expiresAt'] ?? 0) >= $now) {
                $id = $candidate;
            }
        }
    }

    if ($id !== '' && strlen($id) === 32 && isset($index[$hash]) && preg_match('/^[a-f0-9]{8}$/', (string) $index[$hash])) {
        $short = (string) $index[$hash];
        $shortPath = challenge_path($challengeDir, $short);
        if (is_file($shortPath)) {
            $existing = read_json_file($shortPath, []);
            if (($existing['hash'] ?? '') === $hash && (int) ($existing['expiresAt'] ?? 0) >= $now) {
                $id = $short;
            }
        }
    }

    $legacyId = (strlen($id) === 32) ? $id : '';
    if ($id === '' || strlen($id) === 32) {
        $id = new_challenge_id($challengeDir);
    }

    $creatorWords = clean_words($body['words'] ?? [], $beat);
    $creatorMisses = clean_misses($body['misses'] ?? []);
    $creatorLog = $creatorWords === null || $creatorMisses === null
        ? null
        : clean_answer_log($body['log'] ?? null, $creatorWords, $creatorMisses, $beat);
    if ($creatorWords === null || $creatorMisses === null || $creatorLog === null) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }
    $creator = current_player($dataDir);
    $record = [
        'id' => $id,
        'hash' => $hash,
        'deck' => $deck,
        'beat' => $beat,
        'version' => $version,
        'mode' => $mode,
        'wordCount' => $wordCount,
        'createdAt' => $now,
        'lastSharedAt' => $now,
        'expiresAt' => $expiresAt,
        'creatorId' => $creator['id'] ?? '',
        'creatorName' => $creator['name'] ?? '',
        'creatorWords' => $creatorWords,
        'creatorMisses' => $creatorMisses,
        'creatorLog' => $creatorLog,
    ];

    $path = challenge_path($challengeDir, $id);
    $existing = is_file($path) ? read_json_file($path, []) : [];
    if (!$existing && $legacyId !== '') {
        $legacyPath = challenge_path($challengeDir, $legacyId);
        $legacy = is_file($legacyPath) ? read_json_file($legacyPath, []) : [];
        if (($legacy['hash'] ?? '') === $hash) {
            $existing = $legacy;
        }
    }
    if ($existing) {
        if (!empty($existing['createdAt'])) {
            $record['createdAt'] = (int) $existing['createdAt'];
        }
        if (!empty($existing['creatorId'])) {
            $record['creatorId'] = (string) $existing['creatorId'];
            $record['creatorName'] = (string) ($existing['creatorName'] ?? '');
            $record['creatorWords'] = is_array($existing['creatorWords'] ?? null) ? $existing['creatorWords'] : [];
            $record['creatorMisses'] = is_array($existing['creatorMisses'] ?? null) ? $existing['creatorMisses'] : [];
            $record['creatorLog'] = is_array($existing['creatorLog'] ?? null) ? $existing['creatorLog'] : [];
        }
    }

    write_json_file($path, $record);
    $index[$hash] = $id;
    write_json_file($indexFile, $index);

    if (!empty($record['creatorId'])) {
        store_challenge_score($dataDir, [
            'playerId' => (string) $record['creatorId'],
            'name' => (string) ($record['creatorName'] ?? ''),
            'mode' => $mode,
            'score' => $beat,
            'words' => is_array($record['creatorWords'] ?? null) ? $record['creatorWords'] : [],
            'misses' => is_array($record['creatorMisses'] ?? null) ? $record['creatorMisses'] : [],
            'log' => is_array($record['creatorLog'] ?? null) ? $record['creatorLog'] : [],
            'playedAt' => $now,
            'challengeId' => $id,
        ]);
    }

    json_out(200, [
        'ok' => true,
        'id' => $id,
        'expiresAt' => $expiresAt,
    ]);
}

if ($action === 'player_status' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    $player = current_player($dataDir);
    json_out(200, [
        'ok' => true,
        'registered' => $player !== null,
        'name' => $player['name'] ?? '',
        'hasPlayed' => !empty($player['hasPlayed']),
    ]);
}

if ($action === 'register_player' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $body = read_body();
    require_csrf($body);

    $name = normalize_name((string) ($body['name'] ?? ''));
    if ($name === null) {
        json_out(400, ['ok' => false, 'error' => 'name']);
    }

    $existing = current_player($dataDir);
    if ($existing !== null) {
        rate_limit($rateFile, 'rename', 20);
        rename_player($dataDir, $challengeDir, (string) $existing['id'], $name);
        json_out(200, ['ok' => true, 'name' => $name, 'hasPlayed' => !empty($existing['hasPlayed'])]);
    }

    rate_limit($rateFile, 'register', RATE_REGISTER_LIMIT);

    $path = players_file($dataDir);
    $store = read_json_file($path, ['players' => [], 'names' => []]);

    $id = bin2hex(random_bytes(16));
    $token = bin2hex(random_bytes(32));
    $ip = client_ip();
    $store['players'][$id] = [
        'id' => $id,
        'name' => $name,
        'tokenHash' => hash('sha256', $token),
        'ip' => $ip,
        'lastIp' => $ip,
        'createdAt' => time(),
        'hasPlayed' => false,
    ];
    write_json_file($path, $store);
    set_player_cookie($id . '.' . $token, $secure);

    json_out(200, ['ok' => true, 'name' => $name, 'hasPlayed' => false]);
}

if ($action === 'start_game' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    rate_limit($rateFile, 'play', RATE_PLAY_LIMIT);
    $body = read_body();
    require_csrf($body);

    $player = current_player($dataDir);
    if ($player === null) {
        json_out(401, ['ok' => false, 'error' => 'player']);
    }

    $mode = normalize_mode($body['mode'] ?? 'classic');
    $challengeId = strtolower((string) ($body['challengeId'] ?? ''));
    if ($challengeId !== '') {
        if (!is_valid_challenge_id($challengeId)) {
            json_out(400, ['ok' => false, 'error' => 'invalid']);
        }
        $challengePath = challenge_path($challengeDir, $challengeId);
        $challenge = is_file($challengePath) ? read_json_file($challengePath, []) : [];
        if (!$challenge || (int) ($challenge['expiresAt'] ?? 0) < time()) {
            json_out(410, ['ok' => false, 'error' => 'expired']);
        }
        if (normalize_mode($challenge['mode'] ?? 'classic') !== $mode) {
            json_out(400, ['ok' => false, 'error' => 'mode']);
        }
    }

    $attemptId = bin2hex(random_bytes(16));
    $path = attempts_file($dataDir);
    $attempts = read_json_file($path, []);
    $now = time();
    foreach ($attempts as $id => $attempt) {
        if (!is_array($attempt) || (($attempt['startedAt'] ?? 0) + 7200) < $now) {
            unset($attempts[$id]);
        }
    }
    $attempts[$attemptId] = [
        'id' => $attemptId,
        'playerId' => $player['id'],
        'mode' => $mode,
        'challengeId' => $challengeId,
        'ip' => client_ip(),
        'startedAt' => $now,
        'used' => false,
    ];
    write_json_file($path, $attempts);
    json_out(200, ['ok' => true, 'attemptId' => $attemptId]);
}

if ($action === 'submit_score' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    rate_limit($rateFile, 'play', RATE_PLAY_LIMIT);
    $body = read_body();
    require_csrf($body);

    $player = current_player($dataDir);
    if ($player === null) {
        json_out(401, ['ok' => false, 'error' => 'player']);
    }

    $attemptId = strtolower((string) ($body['attemptId'] ?? ''));
    $mode = normalize_mode($body['mode'] ?? 'classic');
    $score = (int) ($body['score'] ?? -1);
    $wordCount = (int) ($body['wordCount'] ?? 0);
    $answers = (int) ($body['answers'] ?? 0);
    $words = clean_words($body['words'] ?? null, $score);
    $misses = clean_misses($body['misses'] ?? []);
    $log = $words === null || $misses === null ? null : clean_answer_log($body['log'] ?? null, $words, $misses, $score);

    if (!is_valid_id($attemptId) || $words === null || $misses === null || $log === null || $wordCount < 1 || $wordCount > MAX_WORDS) {
        json_out(400, ['ok' => false, 'error' => 'invalid']);
    }
    if ($score < 0 || $score > max_score_for_mode($mode, $wordCount) || $answers < $score) {
        json_out(400, ['ok' => false, 'error' => 'score']);
    }
    if ($log !== [] && $answers !== count($log)) {
        json_out(400, ['ok' => false, 'error' => 'score']);
    }
    if ($answers !== $score + count($misses)) {
        json_out(400, ['ok' => false, 'error' => 'score']);
    }
    if ($mode === 'twentyfive' && $answers !== 25) {
        json_out(400, ['ok' => false, 'error' => 'score']);
    }

    $attemptPath = attempts_file($dataDir);
    $attempts = read_json_file($attemptPath, []);
    $attempt = $attempts[$attemptId] ?? null;
    if (!is_array($attempt) || ($attempt['playerId'] ?? '') !== $player['id'] || !empty($attempt['used'])) {
        json_out(409, ['ok' => false, 'error' => 'attempt']);
    }
    if (($attempt['mode'] ?? '') !== $mode) {
        json_out(400, ['ok' => false, 'error' => 'mode']);
    }

    $elapsed = time() - (int) ($attempt['startedAt'] ?? time());
    if ($score >= 8 && $elapsed < (int) floor($score * 0.35)) {
        json_out(400, ['ok' => false, 'error' => 'timing']);
    }
    if ($mode === 'timed' && $elapsed > 90) {
        json_out(400, ['ok' => false, 'error' => 'timing']);
    }

    $attempts[$attemptId]['used'] = true;
    write_json_file($attemptPath, $attempts);

    $playersPath = players_file($dataDir);
    $players = read_json_file($playersPath, ['players' => [], 'names' => []]);
    if (isset($players['players'][$player['id']])) {
        $players['players'][$player['id']]['hasPlayed'] = true;
        $players['players'][$player['id']]['lastIp'] = client_ip();
        write_json_file($playersPath, $players);
    }

    $challengeId = (string) ($attempt['challengeId'] ?? '');
    if ($challengeId !== '' && is_valid_challenge_id($challengeId)) {
        store_challenge_score($dataDir, [
            'playerId' => $player['id'],
            'name' => $player['name'],
            'mode' => $mode,
            'score' => $score,
            'words' => $words,
            'misses' => $misses,
            'log' => $log,
            'playedAt' => time(),
            'challengeId' => $challengeId,
        ]);
    } else {
        $scoresPath = scores_file($dataDir);
        $scores = read_json_file($scoresPath, ['results' => []]);
        $results = prune_unshared_scores(is_array($scores['results'] ?? null) ? $scores['results'] : []);
        write_json_file($scoresPath, ['results' => $results]);
    }

    update_word_stats($dataDir, $log);
    json_out(200, ['ok' => true, 'stats' => public_word_stats($dataDir)]);
}

if ($action === 'word_stats' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    rate_limit($rateFile, 'get', RATE_GET_LIMIT);
    json_out(200, ['ok' => true, 'stats' => public_word_stats($dataDir)]);
}

if ($action === 'leaderboard' && $_SERVER['REQUEST_METHOD'] === 'GET') {
    rate_limit($rateFile, 'get', RATE_GET_LIMIT);
    $player = current_player($dataDir);
    if ($player === null || empty($player['hasPlayed'])) {
        json_out(403, ['ok' => false, 'error' => 'locked']);
    }

    $challengeId = strtolower((string) ($_GET['challenge'] ?? ''));
    if ($challengeId === '' || !is_valid_challenge_id($challengeId)) {
        json_out(200, ['ok' => true, 'players' => []]);
    }

    $challengePath = challenge_path($challengeDir, $challengeId);
    $challenge = is_file($challengePath) ? read_json_file($challengePath, []) : [];
    if (!$challenge || (int) ($challenge['expiresAt'] ?? 0) < time()) {
        json_out(410, ['ok' => false, 'error' => 'expired']);
    }

    $scores = read_json_file(scores_file($dataDir), ['results' => []]);
    $best = [];
    if (!empty($challenge['creatorId'])) {
        $creatorId = (string) $challenge['creatorId'];
        $best[$creatorId] = [
            'name' => (string) ($challenge['creatorName'] ?? ''),
            'mode' => normalize_mode($challenge['mode'] ?? 'classic'),
            'score' => (int) ($challenge['beat'] ?? 0),
            'words' => is_array($challenge['creatorWords'] ?? null) ? array_values($challenge['creatorWords']) : [],
            'misses' => is_array($challenge['creatorMisses'] ?? null) ? array_values($challenge['creatorMisses']) : [],
            'log' => is_array($challenge['creatorLog'] ?? null) ? array_values($challenge['creatorLog']) : [],
            'playedAt' => (int) ($challenge['createdAt'] ?? 0),
            'isYou' => $creatorId === $player['id'],
        ];
    }
    foreach (prune_unshared_scores($scores['results'] ?? []) as $row) {
        if (!is_array($row) || empty($row['playerId'])) {
            continue;
        }
        if ((string) ($row['challengeId'] ?? '') !== $challengeId) {
            continue;
        }
        $playerId = (string) $row['playerId'];
        $score = (int) ($row['score'] ?? 0);
        $playedAt = (int) ($row['playedAt'] ?? 0);
        if (
            !isset($best[$playerId])
            || $score > $best[$playerId]['score']
            || ($score === $best[$playerId]['score'] && $playedAt > $best[$playerId]['playedAt'])
        ) {
            $best[$playerId] = [
                'name' => (string) ($row['name'] ?? ''),
                'mode' => normalize_mode($row['mode'] ?? 'classic'),
                'score' => $score,
                'words' => is_array($row['words'] ?? null) ? array_values($row['words']) : [],
                'misses' => is_array($row['misses'] ?? null) ? array_values($row['misses']) : [],
                'log' => is_array($row['log'] ?? null) ? array_values($row['log']) : [],
                'playedAt' => $playedAt,
                'isYou' => $playerId === $player['id'],
            ];
        }
    }

    $list = array_values($best);
    usort($list, static function (array $a, array $b): int {
        return $b['score'] <=> $a['score'] ?: $a['playedAt'] <=> $b['playedAt'];
    });

    $topScore = $list[0]['score'] ?? null;
    $rank = 0;
    $seen = 0;
    $prevScore = null;
    foreach ($list as &$entry) {
        $seen++;
        if ($prevScore === null || $entry['score'] < $prevScore) {
            $rank = $seen;
        }
        $entry['rank'] = $rank;
        $entry['trophy'] = $topScore !== null && $entry['score'] === $topScore;
        $prevScore = $entry['score'];
    }
    unset($entry);

    json_out(200, ['ok' => true, 'players' => $list]);
}

json_out(400, ['ok' => false, 'error' => 'unknown']);

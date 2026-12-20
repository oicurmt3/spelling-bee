<?php
$counter_file = "counter.txt";

$fp = fopen($counter_file, 'c+');
if ($fp === false) {
    http_response_code(500);
    exit;
}

flock($fp, LOCK_EX);
$count = (int) stream_get_contents($fp);
$count++;
ftruncate($fp, 0);
rewind($fp);
fwrite($fp, (string) $count);
flock($fp, LOCK_UN);
fclose($fp);

header('Content-Type: text/plain');
echo $count;

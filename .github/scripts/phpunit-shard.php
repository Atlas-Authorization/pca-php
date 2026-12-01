<?php
// Splits the PHPUnit suite across parallel jobs: `php phpunit-shard.php I N` writes phpunit.shard.xml (this shard's test files, listed
// explicitly) from phpunit.xml. Every *Test.php file under tests/ (PHPUnit's own discovery rule for a <directory>) lands in exactly one
// shard: files are assigned largest first to the lightest shard (file size is the cost proxy; ties break by path, so every job computes the
// same split). The guard below recomputes all N shards and fails unless they are pairwise disjoint and their union is the full file list.
// Run from the SDK directory.
[$self, $i, $n] = $argv + [null, null, null];
if (!ctype_digit((string) $i) || !ctype_digit((string) $n) || (int) $i < 1 || (int) $i > (int) $n) {
    fwrite(STDERR, "usage: php phpunit-shard.php I N   (1 <= I <= N)\n");
    exit(2);
}
$i = (int) $i;
$n = (int) $n;

$files = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator('tests', FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    if ($f->isFile() && str_ends_with($f->getFilename(), 'Test.php')) {
        $files[str_replace('\\', '/', $f->getPathname())] = $f->getSize();
    }
}
if ($files === []) {
    fwrite(STDERR, "::error::no tests found under tests/\n");
    exit(1);
}
uksort($files, fn($a, $b) => [$files[$b], $a] <=> [$files[$a], $b]);
$load = array_fill(0, $n, 0);
$shards = array_fill(0, $n, []);
foreach ($files as $path => $size) {
    $k = array_search(min($load), $load, true);
    $shards[$k][] = $path;
    $load[$k] += $size;
}
$all = array_merge(...$shards);
$want = array_keys($files);
sort($all);
sort($want);
if ($all !== $want || count(array_unique($all)) !== count($all)) {
    fwrite(STDERR, "::error::the shards are not a partition of the test files\n");
    exit(1);
}

$mine = $shards[$i - 1];
sort($mine);
$doc = new DOMDocument();
$doc->preserveWhiteSpace = false;
$doc->formatOutput = true;
$doc->load('phpunit.xml');
$suite = (new DOMXPath($doc))->query('//testsuites/testsuite')->item(0);
while ($suite->firstChild !== null) {
    $suite->removeChild($suite->firstChild);
}
foreach ($mine as $path) {
    $suite->appendChild($doc->createElement('file', $path));
}
$doc->save('phpunit.shard.xml');
echo "shard $i/$n: ", count($mine), ' of ', count($want), ' test files (', implode(' / ', array_map('count', $shards)), " per shard)\n";

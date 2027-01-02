<?php
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Router of "php -S": the parts of the Wazuh server API (login, agents) and of the indexer search API
 * (agent.id term, date range, sort, from / size, search_after, result window) used by the plugin.
 * Its documents and options are read from the JSON file in WAZUH_FAKE_INDEXER.
 */

$state = json_decode((string) file_get_contents(getenv('WAZUH_FAKE_INDEXER')), true);
header('Content-Type: application/json');

// Wazuh server API: login and paged agent list (500 per page at most, as requested by the plugin)
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($path === '/security/user/authenticate') {
    echo json_encode(['data' => ['token' => 'test']]);
    exit;
}
if ($path === '/agents') {
    $offset = (int) ($_GET['offset'] ?? 0);
    if ($offset > 0 && $state['fail_next_pages']) {
        http_response_code(503);
        exit;
    }
    echo json_encode(['data' => [
        'affected_items' => array_slice($state['agents'], $offset, (int) $_GET['limit']),
        'total_affected_items' => count($state['agents']),
    ]]);
    exit;
}

$query = json_decode((string) file_get_contents('php://input'), true);
$index = str_contains($_SERVER['REQUEST_URI'], 'alerts') ? 'alerts' : 'vulnerabilities';
$from = $query['from'] ?? 0;

$fail = static function (int $status, string $reason): never {
    http_response_code($status);
    echo json_encode(['error' => ['reason' => $reason]]);
    exit;
};
$value = static fn(array $doc, string $field): string => (string) ($field === '_id'
    ? $doc['_id']
    : array_reduce(explode('.', $field), static fn($node, $key) => $node[$key] ?? null, $doc['_source']));
$comparable = static fn(string $field, string $v): string|float => $field === '_id' ? $v : (float) (new DateTime($v))->format('U.u');

if ($from + $query['size'] > $state['window']) {
    $fail(400, 'Result window is too large');
}
$docs = $state[$index] ?? null;
$hits = $docs ?? [];
foreach ($query['query']['bool']['must'] as $clause) {
    foreach ($clause['term'] ?? [] as $field => $expected) {
        $hits = array_filter($hits, static fn($doc) => $value($doc, $field) === (string) $expected);
    }
    if (isset($clause['bool']['should'])) {
        $hits = array_filter($hits, static function ($doc) use ($value, $clause) {
            foreach ($clause['bool']['should'] as $option) {
                if ($value($doc, key($option['term'])) === (string) current($option['term'])) {
                    return true;
                }
            }
            return false;
        });
    }
    foreach ($clause['range'] ?? [] as $field => $range) {
        // 'now-7d/d' (no stored alert yet) matches everything
        $min = $range['gte'] ?? $range['gt'];
        if (!str_starts_with($min, 'now')) {
            $hits = array_filter($hits, static function ($doc) use ($value, $comparable, $field, $range, $min) {
                $order = $comparable($field, $value($doc, $field)) <=> $comparable($field, $min);
                return isset($range['gte']) ? $order >= 0 : $order > 0;
            });
        }
    }
}
$total = count($hits);

$sort = array_map(static fn($s) => [key($s), current($s)['order']], $query['sort']);
$keys = static fn(array $doc): array => array_map(static fn($s) => $comparable($s[0], $value($doc, $s[0])), $sort);
$compare = static function (array $a, array $b) use ($sort): int {
    foreach ($sort as $i => [, $order]) {
        if ($a[$i] != $b[$i]) {
            return ($a[$i] <=> $b[$i]) * ($order === 'desc' ? -1 : 1);
        }
    }
    return 0;
};
usort($hits, static fn($a, $b) => $compare($keys($a), $keys($b)));
if (isset($query['search_after'])) {
    $hits = array_values(array_filter($hits, static fn($doc) => $compare($keys($doc), $query['search_after']) > 0));
}
if (($from > 0 || isset($query['search_after'])) && $state['fail_next_pages']) {
    $fail(503, 'unavailable');
}

echo json_encode([
    'timed_out' => false,
    '_shards' => ['total' => $docs === null ? 0 : 2, 'failed' => $state['failed_shards']],
    'hits' => [
        'total' => ['value' => min($total, $state['window'])],
        'hits' => array_map(static fn($doc) => $doc + ['sort' => $keys($doc)], array_slice($hits, $from, $query['size'])),
    ],
]);

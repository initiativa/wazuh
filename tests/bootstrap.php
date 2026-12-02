<?php
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * PHPUnit bootstrap of the Wazuh plugin tests.
 *
 * The tests run inside a GLPI tree holding this plugin in plugins/wazuh, with a GLPI configuration
 * (GLPI_CONFIG_DIR/config_db.php) that points to a dedicated test database: a copy of a GLPI database
 * with the plugin installed and enabled. WAZUH_TEST_DB must repeat that database name, as a safeguard
 * against running on a real one. Every test runs in a transaction that is rolled back.
 *
 *   WAZUH_TEST_DB=glpi_wazuh_test php vendor/bin/phpunit -c plugins/wazuh/phpunit.xml
 *
 * GLPI_ROOT may point to the GLPI tree when the plugin is not located in <glpi>/plugins/wazuh.
 */

use Glpi\Cache\SimpleCache;
use Glpi\Kernel\Kernel;
use Symfony\Component\Cache\Adapter\ArrayAdapter;

$glpi_root = getenv('GLPI_ROOT') ?: dirname(__DIR__, 3);
if (!is_file($glpi_root . '/vendor/autoload.php')) {
    fwrite(STDERR, "GLPI not found in '$glpi_root' (set GLPI_ROOT).\n");
    exit(1);
}
require_once $glpi_root . '/vendor/autoload.php';

// GLPI must already be configured with the test database: booting touches the configured one
// (plugin states, logs), so nothing may run before this check.
$test_db = (string) getenv('WAZUH_TEST_DB');
$config_file = (getenv('GLPI_CONFIG_DIR') ?: $glpi_root . '/config') . '/config_db.php';
$configured_db = is_file($config_file) && preg_match('/\$dbdefault\s*=\s*\'([^\']*)\'/', (string) file_get_contents($config_file), $m) ? $m[1] : null;
if ($test_db === '' || $configured_db !== $test_db) {
    fwrite(STDERR, "Refusing to run: GLPI is configured with database '" . ($configured_db ?? '?') . "' ($config_file),\n"
        . "WAZUH_TEST_DB is '$test_db'. Both must name the same dedicated test database.\n");
    exit(1);
}
define('WAZUH_TEST_DB', $test_db);

global $kernel, $DB, $GLPI_CACHE;
$kernel = new Kernel('production');
$kernel->boot();

require_once __DIR__ . '/WazuhTestCase.php';
if (!$DB->connected || \GlpiPlugin\Wazuh\Tests\WazuhTestCase::currentDatabase() !== $test_db) {
    fwrite(STDERR, "Not connected to the test database '$test_db'.\n");
    exit(1);
}

// in-memory cache: nothing of the tests leaks into the cache of a running GLPI
$GLPI_CACHE = new SimpleCache(new ArrayAdapter());

if (!Plugin::isPluginActive('wazuh')) {
    fwrite(STDERR, "The wazuh plugin must be installed and enabled in '$test_db'.\n");
    exit(1);
}

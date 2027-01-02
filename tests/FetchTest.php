<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use CommonDBTM;
use Computer;
use GlpiPlugin\Wazuh\ComputerAlertsTab;
use GlpiPlugin\Wazuh\ComputerTab;
use GlpiPlugin\Wazuh\Connection;
use GlpiPlugin\Wazuh\NetworkEqAlertsTab;
use GlpiPlugin\Wazuh\NetworkEqTab;
use GlpiPlugin\Wazuh\WazuhAgent;
use PHPUnit\Framework\Attributes\DataProvider;

/** Fetch of alerts and vulnerabilities from a local fake indexer (tests/fake_indexer.php). */
class FetchTest extends WazuhTestCase {

    /** @var resource */
    private static $server;
    private static int $port;
    private static string $state_file;

    private array $state;
    private string $timezone;

    public static function setUpBeforeClass(): void {
        self::$state_file = tempnam(sys_get_temp_dir(), 'wazuh');
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::$port = (int) substr(strrchr(stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);
        self::$server = proc_open(
            [PHP_BINARY, '-S', '127.0.0.1:' . self::$port, __DIR__ . '/fake_indexer.php'],
            [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
            $pipes,
            null,
            ['WAZUH_FAKE_INDEXER' => self::$state_file] + getenv()
        );
        for ($i = 0; $i < 50 && !($client = @fsockopen('127.0.0.1', self::$port)); $i++) {
            usleep(100000);
        }
        self::assertNotFalse($client, 'fake indexer not started');
        fclose($client);
    }

    public static function tearDownAfterClass(): void {
        proc_terminate(self::$server);
        unlink(self::$state_file);
    }

    protected function setUp(): void {
        parent::setUp();
        $this->timezone = date_default_timezone_get();
        $this->state = ['window' => 10000, 'fail_next_pages' => false, 'failed_shards' => 0, 'alerts' => [], 'vulnerabilities' => [], 'agents' => []];
    }

    protected function tearDown(): void {
        global $DB;

        $DB->setTimezone($this->timezone);
        parent::tearDown();
    }

    public static function vulnerabilityTabs(): array {
        return [[ComputerTab::class], [NetworkEqTab::class]];
    }

    public static function alertTabs(): array {
        return [[ComputerAlertsTab::class], [NetworkEqAlertsTab::class]];
    }

    private function device(string $tab): CommonDBTM {
        $device = $tab::newDeviceInstance();
        $device->getFromDB($device instanceof Computer ? $this->createComputer(0) : $this->createNetworkEquipment(0));
        return $device;
    }

    private function vulnerability(string $id, string $cve, string $agent = '001', string $severity = 'High'): array {
        return ['_id' => $id, '_source' => [
            'agent' => ['id' => $agent],
            'vulnerability' => ['id' => $cve, 'description' => 'd', 'severity' => $severity,
                'detected_at' => '2026-12-0' . (1 + count($this->state['vulnerabilities'])) . 'T10:00:00.000Z', 'published_at' => '2026-01-01T00:00:00Z'],
            'package' => ['name' => 'p', 'installed' => '2026-01-01T00:00:00Z'],
        ]];
    }

    private function alert(string $id, string $timestamp, string $agent = '001'): array {
        return ['_id' => $id, '_source' => ['agent' => ['id' => $agent], 'decoder' => ['name' => 'sshd'], 'timestamp' => $timestamp]];
    }

    /** A document of wazuh-states-vulnerabilities in Wazuh 5: no description, classification, enumeration nor reference. */
    private function vulnerability5(string $id, string $cve, string $agent = '001'): array {
        return ['_id' => $id, '_source' => [
            'wazuh' => ['agent' => ['id' => $agent, 'name' => 'web']],
            'vulnerability' => ['id' => $cve, 'severity' => 'High', 'detected_at' => '2026-12-20T10:00:00.000Z', 'category' => 'Packages',
                'score' => ['base' => 7.5], 'scanner' => ['vendor' => 'Wazuh', 'reference' => "https://cti.example/$cve"]],
            'package' => ['name' => 'p', 'version' => '1.0', 'path' => null],
        ]];
    }

    private function publish(): void {
        file_put_contents(self::$state_file, json_encode($this->state));
    }

    /** One run of the scheduled fetch for a device: a new session, so without cooldown. */
    private function fetch(string $tab, CommonDBTM $device, int $page_size = 500, string $url = 'http://127.0.0.1'): mixed {
        $this->publish();
        $this->clearCooldown();
        $tab::initWazuhConnection($url, self::$port, 'test', (new \GLPIKey())->encrypt('test'), []);
        $method = method_exists($tab, 'getAgentAlerts') ? 'queryAlertsByAgentIds' : 'queryVulnerabilitiesByAgentIds';
        ob_start();
        try {
            return $tab::$method(['001'], $device, $page_size);
        } finally {
            ob_end_clean();
        }
    }

    private function clearCooldown(): void {
        foreach (array_keys($_SESSION) as $key) {
            if (str_starts_with((string) $key, 'plugin_wazuh_last_')) {
                unset($_SESSION[$key]);
            }
        }
    }

    /** Stored findings of a device by key; the tree headers are left out. */
    private function findings(string $tab, CommonDBTM $device, string $field): array {
        $rows = (new $tab())->find([$tab::getDeviceForeignKeyField() => $device->getID(), $tab::getForeignKeyField() => ['<>', 0]], ['key']);
        return array_column($rows, $field, 'key');
    }

    private function headers(string $tab, CommonDBTM $device): array {
        $rows = (new $tab())->find([$tab::getDeviceForeignKeyField() => $device->getID(), $tab::getForeignKeyField() => 0], ['name']);
        return array_map(fn($row) => [$row['name'], (int) $row['is_discontinue']], array_values($rows));
    }

    #[DataProvider('vulnerabilityTabs')]
    public function testNewVulnerabilityKeepsTheOthersActive(string $tab): void {
        $device = $this->device($tab);
        $this->state['vulnerabilities'][] = $this->vulnerability('a', 'CVE-1');
        $this->fetch($tab, $device);
        $this->state['vulnerabilities'][] = $this->vulnerability('b', 'CVE-1');
        $this->fetch($tab, $device);

        $this->assertEquals(['a' => 0, 'b' => 0], $this->findings($tab, $device, 'is_discontinue'));
        $this->assertSame([['CVE-1', 0]], $this->headers($tab, $device));
    }

    #[DataProvider('vulnerabilityTabs')]
    public function testVulnerabilityNoLongerReportedIsDiscontinuedUntilItReturns(string $tab): void {
        $device = $this->device($tab);
        $this->state['vulnerabilities'] = $all = [$this->vulnerability('a', 'CVE-1'), $this->vulnerability('b', 'CVE-2')];
        $this->fetch($tab, $device);

        unset($this->state['vulnerabilities'][0]);
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 1, 'b' => 0], $this->findings($tab, $device, 'is_discontinue'));
        $this->assertSame([['CVE-1', 1], ['CVE-2', 0]], $this->headers($tab, $device));

        $this->state['vulnerabilities'] = [];
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 1, 'b' => 1], $this->findings($tab, $device, 'is_discontinue'));

        $this->state['vulnerabilities'] = $all;
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 0, 'b' => 0], $this->findings($tab, $device, 'is_discontinue'));
        $this->assertSame([['CVE-1', 0], ['CVE-2', 0]], $this->headers($tab, $device));
    }

    public function testIncompleteAnswerDoesNotDiscontinueVulnerabilities(): void {
        $device = $this->device(ComputerTab::class);
        $this->state['vulnerabilities'] = [$this->vulnerability('a', 'CVE-1'), $this->vulnerability('b', 'CVE-2'), $this->vulnerability('c', 'CVE-3')];
        $this->fetch(ComputerTab::class, $device);
        $complete = $this->state;

        $answers = [
            'next page fails' => ['fail_next_pages' => true],
            'failed shard' => ['failed_shards' => 1, 'vulnerabilities' => []],
            'no index' => ['vulnerabilities' => null],
        ];
        foreach ($answers as $case => $answer) {
            $this->state = $answer + $complete;
            $this->assertFalse($this->fetch(ComputerTab::class, $device, 2), $case);
            $this->assertEquals(['a' => 0, 'b' => 0, 'c' => 0], $this->findings(ComputerTab::class, $device, 'is_discontinue'), $case);
        }
    }

    public function testVulnerabilitiesBeyondTheResultWindowAreFetched(): void {
        $device = $this->device(ComputerTab::class);
        $this->state['window'] = 4;
        foreach (['a', 'b', 'c', 'd', 'e', 'f'] as $id) {
            $this->state['vulnerabilities'][] = $this->vulnerability($id, 'CVE-1');
        }
        $this->fetch(ComputerTab::class, $device, 2);
        $this->assertSame(['a', 'b', 'c', 'd', 'e', 'f'], array_keys($this->findings(ComputerTab::class, $device, 'id')));
    }

    public function testOnlyChangedVulnerabilitiesAreWritten(): void {
        global $DB;

        $device = $this->device(ComputerTab::class);
        $this->state['vulnerabilities'] = [$this->vulnerability('a', 'CVE-1'), $this->vulnerability('b', 'CVE-2')];
        $this->fetch(ComputerTab::class, $device);
        $DB->update(ComputerTab::getTable(), ['v_description' => 'untouched'], [ComputerTab::getDeviceForeignKeyField() => $device->getID()]);

        $this->state['vulnerabilities'][1]['_source']['vulnerability']['severity'] = 'Critical';
        $this->fetch(ComputerTab::class, $device);
        $this->assertSame(['a' => 'untouched', 'b' => 'd'], $this->findings(ComputerTab::class, $device, 'v_description'));
        $this->assertSame(['a' => 'High', 'b' => 'Critical'], $this->findings(ComputerTab::class, $device, 'v_severity'));
    }

    #[DataProvider('alertTabs')]
    public function testAlertsLeftByARunAreFetchedByTheNextOne(string $tab): void {
        // the order of the ids is not the order of the dates
        foreach (['f' => 6, 'e' => 1, 'd' => 5, 'c' => 2, 'b' => 4, 'a' => 3] as $id => $minute) {
            $this->state['alerts'][] = $this->alert($id, "2026-12-01T12:0$minute:00.000+0000");
        }
        $complete = $this->state;
        foreach (['result window' => ['window' => 4], 'next page fails' => ['fail_next_pages' => true]] as $case => $first_run) {
            $device = $this->device($tab);
            $this->state = $first_run + $complete;
            $this->fetch($tab, $device, 2);
            $this->assertLessThan(6, count($this->findings($tab, $device, 'id')), $case);

            $this->state = $complete;
            $this->fetch($tab, $device, 2);
            $this->assertSame(['a', 'b', 'c', 'd', 'e', 'f'], array_keys($this->findings($tab, $device, 'id')), $case);
            (new $tab())->deleteByCriteria([$tab::getDeviceForeignKeyField() => $device->getID()], true);
        }
    }

    public function testAlertTimesKeepTheirMomentInAnyTimezone(): void {
        global $DB;

        $device = $this->device(ComputerAlertsTab::class);
        $DB->setTimezone('America/Bogota');
        $this->state['alerts'][] = $this->alert('a', '2026-12-01T12:00:00.000+0200');
        $this->fetch(ComputerAlertsTab::class, $device);
        $this->assertSame(['a' => '2026-12-01 05:00:00'], $this->findings(ComputerAlertsTab::class, $device, 'source_timestamp'));

        // the next fetch runs in the session of a user with another timezone
        $DB->setTimezone('Asia/Tokyo');
        $this->state['alerts'][] = $this->alert('b', '2026-12-01T12:30:00.000+0200');
        $this->fetch(ComputerAlertsTab::class, $device);
        $this->assertSame(
            ['a' => '2026-12-01 19:00:00', 'b' => '2026-12-01 19:30:00'],
            $this->findings(ComputerAlertsTab::class, $device, 'source_timestamp')
        );
    }

    public static function allTabs(): array {
        return [...self::vulnerabilityTabs(), ...self::alertTabs()];
    }

    #[DataProvider('allTabs')]
    public function testTrashedFindingStaysInTheTrashbin(string $tab): void {
        $device = $this->device($tab);
        $this->state['alerts'][] = $this->alert('a', '2026-12-01T12:00:00.000+0000');
        $this->state['vulnerabilities'][] = $this->vulnerability('a', 'CVE-1');
        $this->fetch($tab, $device);
        $this->assertTrue((new $tab())->delete(['id' => $this->findings($tab, $device, 'id')['a']]));

        $this->state['vulnerabilities'][0]['_source']['vulnerability']['severity'] = 'Low';
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 1], $this->findings($tab, $device, 'is_deleted'));
    }

    private function linkedAgent(CommonDBTM $device, string $agent_id, array $fields = []): int {
        global $DB;

        $connection = $this->createConnection(0);
        $DB->update(Connection::getTable(), [
            'indexer_url' => 'http://127.0.0.1', 'indexer_port' => self::$port,
            'indexer_user' => 'test', 'indexer_password' => (new \GLPIKey())->encrypt('test'),
        ], ['id' => $connection]);
        return $this->createAgent($connection, 0, $fields + ['agent_id' => $agent_id, 'itemtype' => $device->getType(), 'item_id' => $device->getID()]);
    }

    private function runCron(string $tab): int {
        $this->publish();
        $this->clearCooldown();
        ob_start();
        try {
            return method_exists($tab, 'getAgentAlerts') ? $tab::cronFetchAlerts() : $tab::cronFetchVulnerabilities();
        } finally {
            ob_end_clean();
        }
    }

    #[DataProvider('allTabs')]
    public function testScheduledFetchContinuesAfterADeviceThatFails(string $tab): void {
        [$broken, $healthy] = [$this->device($tab), $this->device($tab)];
        $this->linkedAgent($broken, '001');
        $this->linkedAgent($broken, '002');
        $this->linkedAgent($healthy, '003');
        $this->state['alerts'][] = $this->alert('a', '2026-12-01T12:00:00.000+0000', '003');
        $this->state['vulnerabilities'][] = $this->vulnerability('a', 'CVE-1', '003');

        $this->assertSame(-1, $this->runCron($tab));
        $this->assertSame(['a'], array_keys($this->findings($tab, $healthy, 'id')));
    }

    private function apiConnection(): Connection {
        global $DB;

        $id = $this->createConnection(0);
        $DB->update(Connection::getTable(), [
            'server_url' => 'http://127.0.0.1', 'api_port' => self::$port, 'api_password' => (new \GLPIKey())->encrypt('test'),
        ], ['id' => $id]);
        return Connection::getById($id);
    }

    public function testAllPagesOfAgentsAreFetched(): void {
        foreach ([1, 500, 1000, 1203] as $count) {
            $this->state['agents'] = array_map(fn($i) => ['id' => sprintf('%03d', $i), 'name' => "a$i"], range(1, $count));
            $this->publish();
            $agents = WazuhAgent::fetchAgentsFromWazuh($this->apiConnection());
            $this->assertSame($this->state['agents'], $agents, "$count agents");
        }
    }

    public function testStoredUrlMayEndWithASlash(): void {
        $connection = $this->apiConnection();
        $connection->fields['server_url'] = 'http://127.0.0.1/';
        $this->state['agents'] = [['id' => '001', 'name' => 'a1']];
        $this->state['vulnerabilities'][] = $this->vulnerability('a', 'CVE-1');
        $this->publish();
        $this->assertSame($this->state['agents'], WazuhAgent::fetchAgentsFromWazuh($connection));

        $device = $this->device(ComputerTab::class);
        $this->fetch(ComputerTab::class, $device, 500, 'http://127.0.0.1/');
        $this->assertSame(['a'], array_keys($this->findings(ComputerTab::class, $device, 'id')));
    }

    public function testSyncFailsWhenAPageOfAgentsFails(): void {
        $this->state['agents'] = array_map(fn($i) => ['id' => sprintf('%03d', $i), 'name' => "a$i"], range(1, 501));
        $this->state['fail_next_pages'] = true;
        $this->publish();
        $this->assertFalse(WazuhAgent::syncAgent($this->apiConnection()));
    }

    #[DataProvider('vulnerabilityTabs')]
    public function testVulnerabilitiesOfWazuh5AreFetched(string $tab): void {
        $device = $this->device($tab);
        $this->state['vulnerabilities'] = [$this->vulnerability5('a', 'CVE-1'), $this->vulnerability5('b', 'CVE-2'), $this->vulnerability5('c', 'CVE-3', '002')];
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 0, 'b' => 0], $this->findings($tab, $device, 'is_discontinue'));
        $this->assertSame('https://cti.example/CVE-1', $this->findings($tab, $device, 'v_reference')['a']);
        $this->assertSame('p', $this->findings($tab, $device, 'p_name')['a']);

        unset($this->state['vulnerabilities'][0]);
        $this->fetch($tab, $device);
        $this->assertEquals(['a' => 1, 'b' => 0], $this->findings($tab, $device, 'is_discontinue'));
    }

    public function testTrashedAgentIsIgnored(): void {
        $device = $this->device(ComputerTab::class);
        $this->linkedAgent($device, '001', ['is_deleted' => 1]);
        $this->assertNull(WazuhAgent::getByDeviceTypeAndId('Computer', $device->getID()));
        $current = $this->linkedAgent($device, '002');
        $this->assertSame($current, (int) WazuhAgent::getByDeviceTypeAndId('Computer', $device->getID())?->getID());
    }
}

<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use Computer;
use GlpiPlugin\Wazuh\ComputerAlertsTab;
use GlpiPlugin\Wazuh\ComputerTab;
use GlpiPlugin\Wazuh\Connection;
use GlpiPlugin\Wazuh\NetworkEqAlertsTab;
use GlpiPlugin\Wazuh\NetworkEqTab;
use GlpiPlugin\Wazuh\WazuhAgent;
use Transfer;

class AgentEntityTest extends WazuhTestCase {

    private int $first;
    private int $second;
    private int $conn;

    protected function setUp(): void {
        parent::setUp();
        $this->first = $this->createEntity(0);
        $this->second = $this->createEntity(0);
        $this->login('glpi'); // reload the session with the new entities
        $this->conn = $this->createConnection(0);
    }

    private function link(int $agent_id, string $itemtype, int $item_id): bool {
        return (bool) (new WazuhAgent())->update(['id' => $agent_id, 'itemtype' => $itemtype, 'item_id' => $item_id]);
    }

    private function moveConnection(int $id, mixed $entity): bool {
        return (bool) (new Connection())->update(['id' => $id, 'entities_id' => $entity, '_transfer' => 1]);
    }

    private function entityOf(int $agent_id): int {
        return (int) $this->agent($agent_id)['entities_id'];
    }

    private function transfer(array $items, int $to): void {
        (new Transfer())->moveItems($items, $to, []);
    }

    public function testLinkMovesTheAgentToTheEntityOfTheDevice(): void {
        $agent = $this->createAgent($this->conn, 0);
        foreach ([$this->first, 0, $this->second] as $entity) {
            $this->assertTrue($this->link($agent, 'Computer', $pc = $this->createComputer($entity)));
            $this->assertLinked($agent, 'Computer', $pc);
            $this->assertSame($entity, $this->entityOf($agent));
        }
        $this->assertTrue($this->link($agent, 'NetworkEquipment', $net = $this->createNetworkEquipment($this->first)));
        $this->assertLinked($agent, 'NetworkEquipment', $net);
        $this->assertSame($this->first, $this->entityOf($agent));
        // unlinked: stays where it was
        $this->assertTrue($this->link($agent, '', 0));
        $this->assertNotLinked($agent);
        $this->assertSame($this->first, $this->entityOf($agent));
    }

    public function testLinkCannotPushAnAgentToAnInaccessibleEntity(): void {
        $agent = $this->createAgent($this->conn, $this->first);
        $pc = $this->createComputer(0);
        (new Computer())->update(['id' => $pc, 'is_recursive' => 1]);
        // the recursive computer of the parent entity is readable, its entity is not accessible
        $this->login($this->createUser($this->first, true));
        $this->assertTrue((new Computer())->can($pc, READ));
        $this->assertFalse($this->link($agent, 'Computer', $pc));
        $this->assertNotLinked($agent);
        $this->assertSame($this->first, $this->entityOf($agent));
    }

    public function testTransferMovesTheAgentAndRemovesTheLink(): void {
        $pc = $this->createComputer(0);
        $linked = $this->createAgent($this->conn, 0, ['itemtype' => 'Computer', 'item_id' => $pc]);
        $free = $this->createAgent($this->conn, 0);
        $this->transfer([WazuhAgent::class => [$linked => $linked, $free => $free]], $this->first);
        $this->assertSame([$this->first, $this->first], [$this->entityOf($linked), $this->entityOf($free)]);
        $this->assertNotLinked($linked);
    }

    public function testAgentFollowsItsDevice(): void {
        $pc = $this->createComputer(0);
        $net = $this->createNetworkEquipment(0);
        $agent_pc = $this->createAgent($this->conn, 0, ['itemtype' => 'Computer', 'item_id' => $pc]);
        $agent_net = $this->createAgent($this->conn, 0, ['itemtype' => 'NetworkEquipment', 'item_id' => $net]);
        (new Computer())->update(['id' => $pc, 'entities_id' => $this->first]);
        $this->transfer(['NetworkEquipment' => [$net => $net], WazuhAgent::class => [$agent_net => $agent_net]], $this->second);
        $this->assertSame([$this->first, $this->second], [$this->entityOf($agent_pc), $this->entityOf($agent_net)]);
        $this->assertLinked($agent_pc, 'Computer', $pc);
        $this->assertLinked($agent_net, 'NetworkEquipment', $net);
    }

    public function testRequestCannotChangeIdentityOrBypassTheTransfer(): void {
        $other = $this->createConnection($this->first);
        $agent = $this->createAgent($this->conn, 0, ['agent_id' => '005']);
        $move = ['id' => $agent, 'entities_id' => $this->first];
        (new WazuhAgent())->update($move + ['agent_id' => '001', Connection::getForeignKeyField() => $other]);
        $fields = $this->agent($agent);
        $this->assertSame(['005', $this->conn, 0], [$fields['agent_id'], (int) $fields[Connection::getForeignKeyField()], (int) $fields['entities_id']]);

        // forged _transfer: no access to the entity, not an integer, no transfer right
        (new WazuhAgent())->update(['entities_id' => $this->first . '.5', '_transfer' => 1] + $move);
        $this->login($this->createUser(0, false));
        (new WazuhAgent())->update($move + ['_transfer' => 1]);
        $this->login('glpi');
        $_SESSION['glpiactiveprofile']['transfer'] = 0;
        (new WazuhAgent())->update($move + ['_transfer' => 1]);
        $this->assertSame(0, $this->entityOf($agent));
    }

    public function testRecursiveAgentNeedsRecursiveAccessToTheNewEntity(): void {
        $agent = $this->createAgent($this->conn, $this->first, ['is_recursive' => 1]);
        $pc = $this->createComputer(0);
        $this->login($this->createUser(0, true));
        $_SESSION['glpiactiveprofile']['entities'] = [['id' => 0, 'is_recursive' => 0], ['id' => $this->first, 'is_recursive' => 1]];
        $this->assertFalse($this->link($agent, 'Computer', $pc));
        $this->assertSame($this->first, $this->entityOf($agent));
    }

    public function testSyncUpdatesTheAgentWhereverItIs(): void {
        FakeAgent::forceTable(WazuhAgent::getTable());
        FakeAgent::$agents = [['id' => '901', 'name' => 'synced', 'status' => 'active']];
        $find = fn() => (new WazuhAgent())->find(['agent_id' => '901', Connection::getForeignKeyField() => $this->conn]);

        $this->assertTrue(FakeAgent::syncAgent(Connection::getById($this->conn)));
        $agent = (int) key($find());
        $this->assertSame(0, $this->entityOf($agent));

        $this->assertTrue($this->link($agent, 'Computer', $pc = $this->createComputer($this->first)));
        $this->assertTrue($this->moveConnection($this->conn, $this->second));
        FakeAgent::$agents[0]['status'] = 'disconnected';
        $this->assertTrue(FakeAgent::syncAgent(Connection::getById($this->conn)));
        $this->assertCount(1, $find());
        $this->assertSame($this->first, $this->entityOf($agent));
        $this->assertSame('disconnected', $this->agent($agent)['status']);
        $this->assertLinked($agent, 'Computer', $pc);
    }

    public function testMigration(): void {
        $pc = $this->createComputer($this->first);
        $link = ['itemtype' => 'Computer', 'item_id' => $pc];
        $linked = $this->createAgent($this->conn, 0, $link + ['agent_id' => 'd1']);
        $duplicate = $this->createAgent($this->conn, $this->second, ['agent_id' => 'd1']);
        $other_connection = $this->createAgent($this->createConnection(0), 0, ['agent_id' => 'd1']);
        for ($i = 0; $i < 2; $i++) { // repeatable
            WazuhAgent::migrateEntities();
            $this->assertSame($this->first, $this->entityOf($linked));
            $this->assertLinked($linked, 'Computer', $pc);
            $this->assertSame([0, 1, 0], array_map(fn($id) => (int) $this->agent($id)['is_deleted'], [$linked, $duplicate, $other_connection]));
        }
    }

    public function testLinkNeedsReadAccessToTheDevice(): void {
        $agent = $this->createAgent($this->conn, 0);
        $pc = $this->createComputer($this->first);
        $this->login($this->createUser(0, false));
        $this->assertFalse($this->link($agent, 'Computer', $pc));
        $this->assertFalse($this->link($agent, 'Computer', 99999999));
        $this->assertNotLinked($agent);
    }

    public function testLinkedDeviceOfAChildEntityIsUsedForFetching(): void {
        $pc = $this->createComputer($this->first);
        $agent = $this->createAgent($this->conn, 0, ['itemtype' => 'Computer', 'item_id' => $pc]);
        $this->assertSame($agent, (int) WazuhAgent::getByDeviceTypeAndId('Computer', $pc)?->getID());
    }

    public function testTabCountDoesNotDependOnTheActiveEntity(): void {
        global $DB;

        foreach ([ComputerTab::class, ComputerAlertsTab::class, NetworkEqTab::class, NetworkEqAlertsTab::class] as $class) {
            $device = $class::newDeviceInstance() instanceof Computer ? $this->createComputer($this->first) : $this->createNetworkEquipment($this->first);
            $DB->insert($class::getTable(), [
                'name' => 'finding', 'key' => $this->unique('key'), 'entities_id' => $this->first,
                $class::getDeviceForeignKeyField() => $device, $class::getForeignKeyField() => 1,
            ]);
            $count = new \ReflectionMethod($class, 'countElements');
            foreach ([[0, true, 1], [$this->first, false, 1], [$this->second, false, 0]] as [$entity, $children, $expected]) {
                $this->setEntity($entity, $children);
                $this->assertSame($expected, (int) $count->invoke(new $class(), $device), "$class, active entity $entity");
            }
            $this->setEntity(0, true);
        }
    }

    public function testLinkAgentsUsesOnlyEntitiesOfTheUser(): void {
        $agent = $this->createAgent($this->createConnection($this->first), $this->first);
        $pc = $this->createComputer($this->first, $this->agent($agent)['name']);

        $this->login($this->createUser(0, false));
        WazuhAgent::linkAgents();
        $this->assertNotLinked($agent);

        $this->login($this->createUser(0, true));
        $this->setEntity(0, false);
        WazuhAgent::linkAgents();
        $this->assertLinked($agent, 'Computer', $pc);
    }

    public function testSyncAgentsUsesOnlyConnectionsOfTheUser(): void {
        global $DB;

        // no real server is contacted: only an unresolvable one stays active
        $DB->update(Connection::getTable(), ['is_conn_active' => 0], [new \Glpi\DBAL\QueryExpression('true')]);
        $this->createConnection($this->first);

        $this->login($this->createUser(0, false));
        WazuhAgent::syncAgents();
        $this->assertSame([], $_SESSION['MESSAGE_AFTER_REDIRECT']);

        $this->login($this->createUser(0, true));
        WazuhAgent::syncAgents();
        $this->assertNotSame([], $_SESSION['MESSAGE_AFTER_REDIRECT']);
    }

    public function testEntityOfConnectionMustBeAnInteger(): void {
        $this->assertFalse($this->moveConnection($this->conn, $this->first . '.5'));
        $this->assertFalse($this->moveConnection($this->conn, '-1'));
        $this->assertTrue($this->moveConnection($this->conn, (string) $this->first));
    }

    public function testMovingARecursiveConnectionNeedsRecursiveAccess(): void {
        $recursive = $this->createConnection($this->first, true);
        $plain = $this->createConnection($this->first, false);
        $name = $this->createUser($this->first, true);
        (new \Profile_User())->add([
            'users_id' => getItemByTypeName('User', $name, true),
            'profiles_id' => getItemByTypeName('Profile', 'Super-Admin', true),
            'entities_id' => $this->second,
            'is_recursive' => 0,
        ]);
        $this->login($name);
        $this->assertFalse($this->moveConnection($recursive, $this->second));
        $this->assertTrue($this->moveConnection($plain, $this->second));
    }

    private const TABS = [ComputerTab::class, ComputerAlertsTab::class, NetworkEqTab::class, NetworkEqAlertsTab::class];

    private function createDeviceOf(string $tab, int $entity): \CommonDBTM {
        $device = $tab::newDeviceInstance();
        $device->getFromDB($device instanceof Computer ? $this->createComputer($entity) : $this->createNetworkEquipment($entity));
        return $device;
    }

    private function createFinding(string $tab, int $device_id, int $entity, int $parent = 0, ?string $key = null): int {
        global $DB;

        $DB->insert($tab::getTable(), [
            'name' => 'finding', 'key' => $key ?? $this->unique('key'), 'entities_id' => $entity,
            $tab::getDeviceForeignKeyField() => $device_id, $tab::getForeignKeyField() => $parent,
        ]);
        return (int) $DB->insertId();
    }

    private function findingEntity(string $tab, int $id): int {
        $finding = new $tab();
        $this->assertTrue($finding->getFromDB($id));
        return (int) $finding->fields['entities_id'];
    }

    public function testFindingsFollowTheirDevice(): void {
        foreach (self::TABS as $tab) {
            $device = $this->createDeviceOf($tab, 0);
            $other = $this->createDeviceOf($tab, 0);
            $parent = $this->createFinding($tab, $device->getID(), 0);
            $child = $this->createFinding($tab, $device->getID(), 0, $parent);
            $foreign = $this->createFinding($tab, $other->getID(), 0);
            // the same finding stored again in the new entity, and one stored in two old entities
            $old = $this->createFinding($tab, $device->getID(), 0, $parent, 'dup_a');
            $this->createFinding($tab, $device->getID(), $this->first, $parent, 'dup_a');
            $this->createFinding($tab, $device->getID(), 0, $parent, 'dup_b');
            $newest = $this->createFinding($tab, $device->getID(), $this->second, $parent, 'dup_b');

            $this->assertTrue($device->update(['id' => $device->getID(), 'entities_id' => $this->first]));
            $this->assertSame(
                [$this->first, $this->first, 0, 0, $this->first],
                array_map(fn($id) => $this->findingEntity($tab, $id), [$parent, $child, $foreign, $old, $newest]),
                $tab
            );
        }
    }

    public function testBrowseViewGivesNoTreeDataOfAnUnreadableDevice(): void {
        if (!is_dir(GLPI_ROOT . '/public/lib')) {
            $this->markTestSkipped('Rendering needs the built GLPI assets (public/lib).');
        }
        foreach (self::TABS as $tab) {
            $device_id = $this->createDeviceOf($tab, $this->second)->getID();
            $parent = $this->createFinding($tab, $device_id, $this->second);
            $child = $this->createFinding($tab, $device_id, $this->second, $parent);
            // the tree data is sent only with a listed row: one left in the entity of the user
            $this->createFinding($tab, $device_id, $this->first);
            foreach (['glpi' => true, $this->createUser($this->first, true) => false] as $user => $expected) {
                $this->login($user);
                $params = \Search::manageParams($tab, $tab::getDeviceSearchParams($device_id), false);
                ob_start();
                try {
                    $tab::showBrowseView($tab, $params);
                } finally {
                    $html = ob_get_clean();
                }
                $this->assertStringContainsString('_tree_parent_map', $html);
                $this->assertSame($expected, str_contains($html, 'u0022' . $child . '\\u0022'), "$tab as $user");
            }
            $this->login('glpi');
        }
    }

    public function testSyscheckDirectoryIsStoredInTheEntityOfTheDevice(): void {
        foreach ([ComputerAlertsTab::class, NetworkEqAlertsTab::class] as $tab) {
            $device = $this->createDeviceOf($tab, $this->first);
            $data = [
                'name' => 'syscheck_integrity_changed',
                'syscheck' => json_encode(['path' => '/etc/ssh/sshd_config'], JSON_UNESCAPED_SLASHES),
                $tab::getDeviceForeignKeyField() => $device->getID(),
            ];
            $create = new \ReflectionMethod($tab, 'createParentItem');
            $ids = [];
            foreach ([0, $this->second, $this->first] as $active) {
                $this->setEntity($active, true);
                $ids[] = $create->invoke(null, $data, new $tab(), $this->first);
            }
            $this->assertCount(1, array_unique($ids), $tab);
            $this->assertSame($this->first, $this->findingEntity($tab, (int) $ids[0]));
            $this->setEntity(0, true);
        }
    }

    public function testFetchCooldownIsPerDevice(): void {
        foreach ([ComputerAlertsTab::class => 'queryAlertsByAgentIds', ComputerTab::class => 'queryVulnerabilitiesByAgentIds'] as $tab => $method) {
            $tab::initWazuhConnection('https://wazuh.invalid', 9200, 'test', (new \GLPIKey())->encrypt('test'), []);
            [$one, $two] = [$this->createDeviceOf($tab, 0), $this->createDeviceOf($tab, 0)];
            $early = function ($device) use ($tab, $method): bool {
                ob_start();
                try {
                    $result = $tab::$method(['001'], $device);
                } finally {
                    ob_end_clean();
                }
                return is_array($result) && ($result['error'] ?? '') === 'To early.';
            };
            $this->assertFalse($early($one));
            $this->assertTrue($early($one));
            $this->assertFalse($early($two), 'same agent id on another server');
            $this->setEntity($this->first, true);
            $this->assertTrue($early($one), 'changing the active entity does not reset it');
            $this->setEntity(0, true);
        }
    }
}

/** Agent whose Wazuh API answer is given by the test. */
class FakeAgent extends WazuhAgent {
    public static array $agents = [];

    public static function fetchAgentsFromWazuh(Connection $config) {
        return self::$agents;
    }
}

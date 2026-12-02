<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use Auth;
use Computer;
use Entity;
use GlpiPlugin\Wazuh\Connection;
use GlpiPlugin\Wazuh\WazuhAgent;
use NetworkEquipment;
use PHPUnit\Framework\TestCase;
use Profile;
use Profile_User;
use Session;
use User;

/**
 * Base of the plugin tests: every test runs as a logged-in user, in a transaction
 * of the test database that is rolled back afterwards.
 */
abstract class WazuhTestCase extends TestCase {

    private static int $sequence = 0;

    public static function currentDatabase(): string {
        global $DB;

        return (string) $DB->doQuery('SELECT DATABASE() AS db')->fetch_assoc()['db'];
    }

    protected function setUp(): void {
        global $DB, $GLPI_CACHE;

        $current = self::currentDatabase();
        if ($current !== WAZUH_TEST_DB) {
            $this->fail("Not connected to the test database (connected to '$current').");
        }
        $GLPI_CACHE->clear();
        $DB->beginTransaction();
        $this->login('glpi');
    }

    protected function tearDown(): void {
        global $DB;

        // the test transaction and any nested one a failing test left open
        try {
            for ($i = 0; $i < 20; $i++) {
                $DB->rollBack();
            }
        } catch (\RuntimeException) {
            // no transaction left
        }
        Session::destroy();
    }

    /** Loads a session for the user without checking a password (as GLPI's own tests do). */
    protected function login(string $name, bool $all_entities = true): void {
        Session::destroy();
        Session::start();

        $user = new User();
        $this->assertTrue($user->getFromDBbyName($name), "user $name");
        $auth = new Auth();
        $auth->user = $user;
        $auth->auth_succeded = true;
        Session::init($auth);
        $this->assertSame((int) $user->getID(), (int) Session::getLoginUserID());
        if ($all_entities) {
            Session::changeActiveEntities('all');
        }
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
    }

    protected function setEntity(int $entity_id, bool $with_children): void {
        $this->assertTrue(Session::changeActiveEntities($entity_id, $with_children));
    }

    protected function unique(string $prefix): string {
        return $prefix . '_' . getmypid() . '_' . (++self::$sequence);
    }

    protected function createEntity(int $parent_id = 0): int {
        $id = (new Entity())->add(['name' => $this->unique('wz_entity'), 'entities_id' => $parent_id]);
        $this->assertGreaterThan(0, (int) $id);
        return (int) $id;
    }

    /** A user holding $profile_name on $entity_id only (recursive or not). */
    protected function createUser(int $entity_id, bool $recursive = false, string $profile_name = 'Super-Admin'): string {
        $profiles = (new Profile())->find(['name' => $profile_name]);
        $this->assertCount(1, $profiles);
        $name = $this->unique('wz_user');
        $user_id = (new User())->add(['name' => $name]);
        $this->assertGreaterThan(0, (int) $user_id);
        // only the profile under test: drop what the default rules assigned
        (new Profile_User())->deleteByCriteria(['users_id' => $user_id]);
        $this->assertGreaterThan(0, (int) (new Profile_User())->add([
            'users_id' => $user_id,
            'profiles_id' => (int) key($profiles),
            'entities_id' => $entity_id,
            'is_recursive' => (int) $recursive,
        ]));
        return $name;
    }

    protected function createComputer(int $entity_id, ?string $name = null): int {
        $id = (new Computer())->add(['name' => $name ?? $this->unique('wz_pc'), 'entities_id' => $entity_id]);
        $this->assertGreaterThan(0, (int) $id);
        return (int) $id;
    }

    protected function createNetworkEquipment(int $entity_id, ?string $name = null): int {
        $id = (new NetworkEquipment())->add(['name' => $name ?? $this->unique('wz_net'), 'entities_id' => $entity_id]);
        $this->assertGreaterThan(0, (int) $id);
        return (int) $id;
    }

    /** Fixtures are inserted directly: users can neither create agents nor choose their entity. */
    protected function createConnection(int $entity_id, bool $recursive = false, bool $active = true): int {
        global $DB;

        $DB->insert(Connection::getTable(), [
            'name' => $this->unique('wz_conn'),
            'server_url' => 'https://wazuh.invalid',
            'api_username' => 'test',
            'api_password' => '',
            'entities_id' => $entity_id,
            'is_recursive' => (int) $recursive,
            'is_conn_active' => (int) $active,
        ]);
        return (int) $DB->insertId();
    }

    protected function createAgent(int $connection_id, int $entity_id, array $fields = []): int {
        global $DB;

        $DB->insert(WazuhAgent::getTable(), $fields + [
            'name' => $this->unique('wz_agent'),
            'agent_id' => $this->unique('a'),
            Connection::getForeignKeyField() => $connection_id,
            'entities_id' => $entity_id,
            'is_recursive' => 0,
            'item_id' => 0,
        ]);
        return (int) $DB->insertId();
    }

    protected function agent(int $id): array {
        $agent = new WazuhAgent();
        $this->assertTrue($agent->getFromDB($id));
        return $agent->fields;
    }

    protected function assertLinked(int $agent_id, string $itemtype, int $item_id): void {
        $fields = $this->agent($agent_id);
        $this->assertSame([$itemtype, $item_id], [(string) $fields['itemtype'], (int) $fields['item_id']]);
    }

    protected function assertNotLinked(int $agent_id): void {
        $this->assertSame(0, (int) $this->agent($agent_id)['item_id']);
    }
}

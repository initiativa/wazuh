<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use CronTask;
use GlpiPlugin\Wazuh\WazuhAgent;
use GlpiPlugin\Wazuh\WazuhProfile;

class RegressionTest extends WazuhTestCase {

    public function testUpgradeKeepsTheRightsOfTheProfile(): void {
        global $DB;

        $where = ['profiles_id' => $_SESSION['glpiactiveprofile']['id'], 'name' => WazuhAgent::$rightname];
        $DB->update('glpi_profilerights', ['rights' => READ], $where);
        WazuhProfile::initProfile();
        $this->assertSame([READ], array_values(array_column(getAllDataFromTable('glpi_profilerights', $where), 'rights')));

        $DB->delete('glpi_profilerights', $where);
        WazuhProfile::initProfile();
        $this->assertSame([ALLSTANDARDRIGHT], array_values(array_column(getAllDataFromTable('glpi_profilerights', $where), 'rights')));
    }

    public function testScheduledTasksHaveADescription(): void {
        global $DB;

        $tasks = $DB->request(['FROM' => CronTask::getTable(), 'WHERE' => ['itemtype' => ['LIKE', 'GlpiPlugin%Wazuh%']]]);
        $this->assertGreaterThan(0, count($tasks));
        foreach ($tasks as $task) {
            $this->assertNotEmpty($task['itemtype']::cronInfo($task['name'])['description'] ?? '', $task['name']);
        }
    }
}

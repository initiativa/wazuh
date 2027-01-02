<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use CommonDBTM;
use Glpi\Security\ContentSecurityPolicy\CspState;
use GlpiPlugin\Wazuh\ComputerAlertsTab;
use GlpiPlugin\Wazuh\ComputerTab;
use GlpiPlugin\Wazuh\Connection;
use GlpiPlugin\Wazuh\WazuhAgent;

/** The pages of the plugin follow the Content Security Policy of GLPI (12.0.4 and later). */
class CspTest extends WazuhTestCase {

    public function testPluginKeepsThePolicyEnabled(): void {
        $this->assertTrue(plugin_version_wazuh()['csp_compliant'] ?? null);
    }

    private function createFinding(string $tab, int $device_id, int $parent = 0): int {
        global $DB;

        $DB->insert($tab::getTable(), [
            'name' => 'finding', 'key' => $this->unique('key'), 'entities_id' => 0,
            $tab::getDeviceForeignKeyField() => $device_id, $tab::getForeignKeyField() => $parent,
        ]);
        return (int) $DB->insertId();
    }

    private function assertFollowsThePolicy(string $page, string $html): void {
        $document = new \DOMDocument();
        @$document->loadHTML('<?xml encoding="utf-8"?>' . $html);
        $xpath = new \DOMXPath($document);
        $describe = fn(string $query): array => array_map(
            fn(\DOMNode $node) => substr($document->saveHTML($node), 0, 150),
            iterator_to_array($xpath->query($query))
        );
        $this->assertGreaterThan(0, $xpath->query('//*')->length, $page);
        $this->assertSame([], $describe('//*[@*[starts-with(name(), "on")]]'), "$page: inline event handlers");
        $this->assertSame([], $describe('//@href[starts-with(., "javascript:")]/..'), "$page: javascript: URLs");
        if (class_exists(CspState::class)) {
            $this->assertSame([], $describe('//script[not(@nonce) or @nonce=""]'), "$page: scripts without nonce");
        }
    }

    public function testPagesHaveNoInlineCode(): void {
        if (!is_dir(GLPI_ROOT . '/public/lib')) {
            $this->markTestSkipped('Rendering needs the built GLPI assets (public/lib).');
        }
        $connection = $this->createConnection(0);
        $device = $this->createComputer(0);
        $form = function (CommonDBTM $item, int $id): void {
            $item->getFromDB($id);
            $item->showForm($id);
        };
        $pages = [
            'connection' => fn() => $form(new Connection(), $connection),
            'agent' => fn() => $form(new WazuhAgent(), $this->createAgent($connection, 0)),
        ];
        foreach ([ComputerTab::class, ComputerAlertsTab::class] as $tab) {
            $finding = $this->createFinding($tab, $device, $this->createFinding($tab, $device));
            $pages["$tab form"] = fn() => $form(new $tab(), $finding);
            $pages["$tab tree"] = fn() => $tab::showBrowseView($tab, \Search::manageParams($tab, $tab::getDeviceSearchParams($device), false));
        }
        foreach ($pages as $name => $show) {
            ob_start();
            try {
                $show();
            } finally {
                $html = ob_get_clean();
            }
            $this->assertFollowsThePolicy($name, $html);
        }
    }
}

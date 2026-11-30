<?php

/**
 * -------------------------------------------------------------------------
 * Wazuh plugin for GLPI
 * Copyright (C) 2025 by the Wazuh Development Team.
 * -------------------------------------------------------------------------
 *
 * LICENSE
 *
 * This file is part of Wazuh GLPI Plugin.
 *
 * Wazuh is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * Wazuh is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Wazuh. If not, see <http://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * --------------------------------------------------------------------------
 */

if (!defined('PLUGIN_WAZUH_DIR')) {
    define('PLUGIN_WAZUH_DIR', __DIR__);
}

//require_once (PLUGIN_WAZUH_DIR .  "/vendor/autoload.php");

use GlpiPlugin\Wazuh\PluginLogger;
use GlpiPlugin\Wazuh\PluginConfig;
use GlpiPlugin\Wazuh\Connection;
use GlpiPlugin\Wazuh\ComputerTab;
use GlpiPlugin\Wazuh\NetworkEqTab;

/**
 * Plugin install process
 *
 * @return boolean
 */
function plugin_wazuh_install() {
    PluginLogger::dev(__FUNCTION__ . " Installing " . PLUGIN_WAZUH_VERSION);

    $version = getOldVersion();
    PluginLogger::debug(__FUNCTION__ . " Version: " . $version);
    
    $migration = new \Migration(PLUGIN_WAZUH_VERSION);
    $migration->displayMessage("Migrating tables to " . PLUGIN_WAZUH_VERSION);

    \GlpiPlugin\Wazuh\Connection::install($migration, $version);
    \GlpiPlugin\Wazuh\WazuhAgent::install($migration, $version);
    \GlpiPlugin\Wazuh\WazuhAgentAssetsRelation::install($migration);
    \GlpiPlugin\Wazuh\ComputerTab::install($migration, $version);
    \GlpiPlugin\Wazuh\NetworkEqTab::install($migration, $version);
    \GlpiPlugin\Wazuh\ComputerAlertsTab::install($migration, $version);
    \GlpiPlugin\Wazuh\NetworkEqAlertsTab::install($migration, $version);

    \GlpiPlugin\Wazuh\WazuhProfile::migrateFindingRight();
    \GlpiPlugin\Wazuh\WazuhProfile::initProfile();

    $migration->executeMigration();
    return true;
}

/**
 * Plugin upgrade process
 * @param type $old_version
 * @return bool
 */
function plugin_myplugin_upgrade($old_version) {
    PluginLogger::dev(__FUNCTION__ . " ############# Upgrading from $old_version.");

    return true;
}

/**
 * Plugin uninstall process
 *
 * @return boolean
 */
function plugin_wazuh_uninstall() {
    PluginLogger::dev(__FUNCTION__ . " Uninstalling.");
    
    $migration = new Migration(PLUGIN_WAZUH_VERSION);
    $migration->displayMessage("Uninstalling tables from " . PLUGIN_WAZUH_VERSION);
    
    \GlpiPlugin\Wazuh\WazuhAgent::uninstall($migration);
    \GlpiPlugin\Wazuh\Connection::uninstall($migration);
    \GlpiPlugin\Wazuh\WazuhAgentAssetsRelation::uninstall($migration);
    \GlpiPlugin\Wazuh\ComputerTab::uninstall($migration);
    \GlpiPlugin\Wazuh\NetworkEqTab::uninstall($migration);
    \GlpiPlugin\Wazuh\ComputerAlertsTab::uninstall($migration);
    \GlpiPlugin\Wazuh\NetworkEqAlertsTab::uninstall($migration);

    plugin_wazuh_cleanupProfilesAndPreferences($migration);

    return true;
}

/**
 * Removes the plugin rights from all profiles and the display preferences of plugin itemtypes,
 * so a later reinstall does not silently inherit old grants.
 */
function plugin_wazuh_cleanupProfilesAndPreferences(Migration $migration): void {
    $migration->displayMessage("Removing plugin rights from profiles.");
    \ProfileRight::deleteProfileRights([
        \GlpiPlugin\Wazuh\WazuhAgent::$rightname,
        \GlpiPlugin\Wazuh\Connection::$rightname,
        \GlpiPlugin\Wazuh\PluginConfig::FINDING_RIGHTNAME,
    ]);

    $migration->displayMessage("Cleaning display preferences.");
    (new \DisplayPreference())->deleteByCriteria([
        'itemtype' => [
            \GlpiPlugin\Wazuh\WazuhAgent::class,
            \GlpiPlugin\Wazuh\Connection::class,
            \GlpiPlugin\Wazuh\ComputerTab::class,
            \GlpiPlugin\Wazuh\NetworkEqTab::class,
            \GlpiPlugin\Wazuh\ComputerAlertsTab::class,
            \GlpiPlugin\Wazuh\NetworkEqAlertsTab::class,
        ],
    ]);
}


function plugin_wazuh_getDropdown()
{
    $plugin = new Plugin();

    if ($plugin->isActivated(PluginConfig::APP_CODE)) {
        return [
//            Connection::class => Connection::getTypeName(Session::getPluralNumber()),
            ComputerTab::class => "Computer " . ComputerTab::getTypeName(Session::getPluralNumber()),
            NetworkEqTab::class => "Network Eq " . NetworkEqTab::getTypeName(Session::getPluralNumber()),
        ];
    }

    return [];
}

function getOldVersion(): string | false {
    $plugin = new \Plugin();
    
    if ($plugin->getFromDBbyDir(PluginConfig::APP_CODE)) {
        return $plugin->fields['version'];
    }
    return false;
}

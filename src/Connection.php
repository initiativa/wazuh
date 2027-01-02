<?php

/*
 * Copyright (C) 2025 w-tomasz
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

namespace GlpiPlugin\Wazuh;

use CommonDBTM;
use Exception;
use Glpi\Application\View\TemplateRenderer;
use GLPIKey;
use GlpiPlugin\Wazuh\Traits\FieldValidation;
use ITILCategory;
use Migration;

/**
 *
 * @author w-tomasz
 */

class Connection extends CommonDBTM implements Upgradeable {
    use FieldValidation;
    use DefaultsTrait;

    public static string $rightname = 'plugin_wazuh_connection';

    public bool $dohistory = true;

    public static array $undisclosedFields = ['api_password', 'indexer_password'];

    #[\Override]
    public static function getTypeName($nb = 0): string {
        return _n("Wazuh Config", "Wazuh Config's", $nb, PluginConfig::APP_CODE);
    }

    public static function getSectorizedDetails(): array {
        return ['config', self::class];
    }

    #[\Override]
    public function prepareInputForAdd($input): array|false {
        if (!$this->validateInput($input)) {
            return false;
        }

        return $this->prepareInput($input);
    }

    #[\Override]
    public function prepareInputForUpdate($input): array|false {
        if (!$this->validateInput($input)) {
            return false;
        }

        return $this->prepareInput($input);
    }

    private function prepareInput($input) {
        foreach (static::$undisclosedFields as $field_name) {
            // explicit "clear stored password" checkbox (like core's _blank_passwd)
            if (!$this->isNewItem() && !empty($input['_blank_' . $field_name])) {
                $input[$field_name] = '';
                continue;
            }
            if (!$this->isNewItem() && array_key_exists($field_name, $input) && ($input[$field_name] ?? '') === '') {
                unset($input[$field_name]);
                continue;
            }
            if (array_key_exists($field_name, $input) && !empty($input[$field_name]) && $input[$field_name] !== 'NULL') {
                $input[$field_name] = (new GLPIKey())->encrypt($input[$field_name]);
            }
        }
        return $input;
    }

    #[\Override]
    public function post_getEmpty() {
        $this->fields['sync_interval'] = DAY_TIMESTAMP; // GLPI does not read the default of the column
    }

    /**
     * cURL TLS options for every outbound call to this Wazuh connection.
     * Certificate and host name verification are on unless the connection explicitly disables it;
     * an optional PEM CA bundle allows self-signed Wazuh certificates without disabling verification.
     */
    public function getCurlTlsOptions(): array {
        if (!(bool) ($this->fields['tls_verify'] ?? true)) {
            return [
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_SSL_VERIFYHOST => 0,
            ];
        }

        $options = [
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ];
        $ca_pem = trim((string) ($this->fields['tls_ca_pem'] ?? ''));
        if ($ca_pem !== '') {
            // a file, not CURLOPT_CAINFO_BLOB: RHEL 9 has curl 7.76, which does not support it
            $options[CURLOPT_CAINFO] = self::writeCaFile($ca_pem);
        }
        return $options;
    }

    /** Written again on each use, as GLPI cleans its temporary directory. A failed write makes cURL refuse the connection. */
    private static function writeCaFile(string $ca_pem): string {
        $file = GLPI_TMP_DIR . '/wazuh_ca_' . hash('sha256', $ca_pem) . '.pem';
        // renamed, so that a parallel request never reads half a file
        $new_file = tempnam(GLPI_TMP_DIR, 'wazuh_ca_');
        file_put_contents($new_file, $ca_pem);
        rename($new_file, $file);
        return $file;
    }

    /**
     * Builds an outbound URL from the parsed components of a stored base URL (scheme and host only),
     * so a path, query or port stored in the URL can never change the request target.
     */
    public static function buildEndpointUrl(?string $base_url, $port, string $path = ''): string {
        $parts = parse_url((string) $base_url) ?: [];
        $scheme = strtolower($parts['scheme'] ?? 'https');
        $host = $parts['host'] ?? '';
        $port = (int) $port;
        return $scheme . '://' . $host . ($port > 0 ? ':' . $port : '') . $path;
    }

    private static function isValidPemBundle(string $pem): bool {
        if (!preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $pem, $matches)) {
            return false;
        }
        foreach ($matches[0] as $certificate) {
            if (@openssl_x509_read($certificate) === false) {
                return false;
            }
        }
        return true;
    }

    public static function getHistoryChangeWhenUpdateField($field) {
       return true;
    }


    #[\Override]
    public static function getIcon(): string {
        return "fa-solid fa-satellite-dish";
    }

    #[\Override]
    public function rawSearchOptions(): array {
        $tab = parent::rawSearchOptions();

        $tab[] = [
            "id" => 3,
            "name" => __("URL", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "server_url",
            "searchtype" => "contains",
            "datatype" => "itemlink",
            "massiveaction" => false,
        ];

        $tab[] = [
            "id" => 4,
            "name" => __("Port", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "api_port",
            "searchtype" => "contains",
            "datatype" => "text",
            "massiveaction" => false,
        ];

        $tab[] = [
            "id" => 5,
            "name" => __("Username", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "api_username",
            "searchtype" => "contains",
            "datatype" => "text",
            "massiveaction" => false,
        ];

        $tab[] = [
            "id" => 6,
            "name" => __("Sync interval", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "sync_interval",
            "searchtype" => "eq",
            "datatype" => "number",
            "massiveaction" => false,
        ];

        $tab[] = [
            "id" => 7,
            "name" => __("Last Sync", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "last_sync",
            "searchtype" => "eq",
            "datatype" => "datetime",
            "massiveaction" => false,
        ];

        $tab[] = [
            "id" => 8,
            "name" => __("Active", PluginConfig::APP_CODE),
            "table" => self::getTable(),
            "field" => "is_conn_active",
            "searchtype" => "eq",
            "datatype" => "bool",
            "massiveaction" => false,
        ];

        return $tab;
    }

    #[\Override]
    public function defineTabs($options = []): array
    {
        $tabs = parent::defineTabs($options);

        $this->addStandardTab(Connection::class, $tabs, $options);
        $this->addStandardTab('Log', $tabs, $options);

        return $tabs;
    }

   /**
    * @param integer $ID
    * @param array $options
    * @return boolean
    */
   #[\Override]
   function showForm($ID, array $options = []): bool {
        global $CFG_GLPI;

        $this->initForm($ID, $options);

        TemplateRenderer::getInstance()->display("@wazuh/connection.form.twig",
                [
                    "item" => $this,
                    "params" => $options,
                    'additional_field_options' => self::getAdditionalFieldOptions(),
                ]
        );
        return true;
   }

    /**
     * @param Migration $migration
     * @param string $version
     * @return boolean
     */
    static function install(Migration $migration, string $version): bool {
        global $DB;

        $table = self::getTable();
        $default_charset = \DBConnection::getDefaultCharset();
        $default_collation = \DBConnection::getDefaultCollation();
        $default_key_sign = \DBConnection::getDefaultPrimaryKeySignOption();
        $entity_fkey = \Entity::getForeignKeyField();

        if (!$DB->tableExists($table)) {
            $migration->displayMessage("Installing $table");

            $query = "CREATE TABLE IF NOT EXISTS `$table` (
                     `id` int {$default_key_sign} NOT NULL AUTO_INCREMENT,
                     `name` varchar(255) COLLATE {$default_collation} NOT NULL,
                     `server_url` varchar(255) COLLATE {$default_collation} NOT NULL,
                     `api_port` varchar(5) COLLATE {$default_collation} NOT NULL DEFAULT '55000',
                     `api_username` varchar(255) COLLATE {$default_collation} NOT NULL,
                     `api_password` varchar(255) COLLATE {$default_collation} NOT NULL,
                     `indexer_url` varchar(255) COLLATE {$default_collation} DEFAULT NULL,
                     `indexer_port` varchar(5) COLLATE {$default_collation} DEFAULT NULL,
                     `indexer_user` varchar(255) COLLATE {$default_collation} DEFAULT NULL,
                     `indexer_password` varchar(255) COLLATE {$default_collation} DEFAULT NULL,
                     `sync_interval` int UNSIGNED NOT NULL DEFAULT '86400',
                     `last_sync` timestamp DEFAULT NULL,
                     `date_mod` timestamp DEFAULT CURRENT_TIMESTAMP,
                     `date_creation` timestamp DEFAULT CURRENT_TIMESTAMP,
                     {$entity_fkey} int {$default_key_sign} NOT NULL DEFAULT '0',
                     `is_recursive` tinyint(1) NOT NULL DEFAULT '0',
                     `is_deleted` tinyint(1) NOT NULL DEFAULT '0',
                     PRIMARY KEY (`id`),
                     KEY {$entity_fkey} ({$entity_fkey}),
                     KEY `date_mod` (`date_mod`),
                     KEY `date_creation` (`date_creation`),
                     KEY `is_recursive` (`is_recursive`),
                     KEY `is_deleted` (`is_deleted`)
                  ) ENGINE=InnoDB DEFAULT CHARSET={$default_charset} COLLATE={$default_collation}";
            $DB->doQuery($query);

        }

        if (version_compare('0.0.5', $version, '<=')) {
            $itil_category_fkey = \ITILCategory::getForeignKeyField();
            $migration->addField($table, $itil_category_fkey, "fkey");
            $migration->addKey($table, $itil_category_fkey, $itil_category_fkey);
        }

        if (version_compare('0.0.8', $version, '<=')) {
            $migration->addField($table, 'is_conn_active', "tinyint(1) NOT NULL DEFAULT '1'");
            $migration->addKey($table, 'is_conn_active', 'is_conn_active');
        }

        $migration->addField($table, 'tls_verify', "tinyint(1) NOT NULL DEFAULT '1'");
        $migration->addField($table, 'tls_ca_pem', 'text');

        $migration->migrationOneTable($table);
        self::defaultsConfigData($table);

        $migration->updateDisplayPrefs(
            [
                'GlpiPlugin\Wazuh\Connection' => [3,4,5,6,7,8]
            ],
        );

        return true;
    }

    /**
     * @param object $migration
     * @return boolean
     */
    static function uninstall(Migration $migration): bool {
        global $DB;

        $table = self::getTable();
        if ($DB->tableExists($table)) {
            $migration->displayMessage("Uninstalling $table");
            $migration->dropTable($table);
        }

        return true;
    }

    public function validateInput(array $input): bool {
        $validation_errors = [];

        // entity and recursion: GLPI checks UPDATE against the connection's current entity only
        $entity_fkey = \Entity::getForeignKeyField();
        $current_entity = $this->isNewItem() ? null : (int) $this->fields[$entity_fkey];
        $target_entity = (int) ($input[$entity_fkey] ?? $current_entity ?? \Session::getActiveEntity());
        self::validateEntity($input, $validation_errors, $entity_fkey);
        // a moved connection keeps its stored flag: check it for the new entity too
        self::validateRecursive(
            $current_entity === null || $current_entity === $target_entity ? $input : $input + ['is_recursive' => $this->fields['is_recursive']],
            $validation_errors,
            $target_entity,
            $current_entity !== null && $current_entity === $target_entity ? (int) $this->fields['is_recursive'] : null
        );

        self::validateUrl($input, $validation_errors, 'server_url');
        self::validateUrl($input, $validation_errors, 'indexer_url');
        self::validateIntMinMax($input, $validation_errors, 'api_port');
        self::validateIntMinMax($input, $validation_errors, 'indexer_port');
        self::validateIntMinMax($input, $validation_errors, 'sync_interval', 60, 4294967295); // the column is an unsigned int
        self::validateTextLength($input, $validation_errors, 'name', 2);
        self::validateTextLength($input, $validation_errors, 'api_username', 0);
        self::validateTextLength($input, $validation_errors, 'api_password', 0);
        self::validateTextLength($input, $validation_errors, 'indexer_user', 0);
        self::validateTextLength($input, $validation_errors, 'indexer_password', 0);
        self::validateDropdown($input, $validation_errors, 'itilcategories_id', ItilCategory::getTable(), self::ENTITY_CRITERIA());
        self::validateYesNo($input, $validation_errors, 'is_conn_active');
        self::validateYesNo($input, $validation_errors, 'tls_verify');
        self::validateYesNo($input, $validation_errors, '_blank_api_password');
        self::validateYesNo($input, $validation_errors, '_blank_indexer_password');
        if (isset($input['last_sync'])) {
            self::validate('last_sync', $validation_errors, [self::class, self::DATETIME_OR_EMPTY], (string) $input['last_sync']);
        }
        self::validateTextLength($input, $validation_errors, 'tls_ca_pem', 0, 65535);
        if (trim((string) ($input['tls_ca_pem'] ?? '')) !== '' && !self::isValidPemBundle($input['tls_ca_pem'])) {
            $validation_errors['tls_ca_pem'] = __('Invalid CA certificate: paste one or more PEM certificates (-----BEGIN CERTIFICATE-----).', 'wazuh');
        }

        return self::setAdditionalFieldOptions($validation_errors);
    }

}

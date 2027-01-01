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
use CommonGLPI;
use CommonTreeDropdown;
use Computer;
use Entity;
use Glpi\Application\View\TemplateRenderer;
use Glpi\DBAL\QueryExpression;
use Glpi\Features\TreeBrowseInterface;
use GlpiPlugin\Conformitas\Assets\ApplicationSystems;
use Html;
use MassiveAction;
use NetworkEquipment;
use Search;
use Session;
use Ticket;

if (!defined('GLPI_ROOT')) {
   die("No access.");
}

/**
 * Wazuh computer vulenrable tab
 *
 * @author w-tomasz
 */
abstract class DeviceTab extends CommonTreeDropdown implements Upgradeable, TreeBrowseInterface {

    /**
     * Menu sector of these records: the device type they belong to (Assets > Computers / Network devices),
     * so their list and form pages show that breadcrumb and highlight that menu entry.
     */
    #[\Override]
    public static function getSectorizedDetails(): array {
        return ['assets', get_class(static::newDeviceInstance())];
    }

    /** Vulnerability / alert records use a dedicated plugin right, not core 'dropdown'. */
    public static string $rightname = PluginConfig::FINDING_RIGHTNAME;

    /** A record is visible only to users who may read its linked Computer / NetworkEquipment. */
    #[\Override]
    public function canViewItem(): bool {
        if (!parent::canViewItem()) {
            return false;
        }
        $device_id = (int) ($this->fields[static::getDeviceForeignKeyField()] ?? 0);
        return $device_id > 0 && static::newDeviceInstance()->can($device_id, READ);
    }

    // Records are created and updated by the Wazuh fetch (cron / tab display): no interactive create/edit.
    // Cleaning (trash / purge) is allowed to profiles holding DELETE / PURGE on the finding right.
    #[\Override]
    public static function canCreate(): bool {
        return false;
    }

    #[\Override]
    public static function canUpdate(): bool {
        return false;
    }

    #[\Override]
    public function canDeleteItem(): bool {
        return parent::canDeleteItem() && $this->canViewItem();
    }

    #[\Override]
    public function canPurgeItem(): bool {
        return parent::canPurgeItem() && $this->canViewItem();
    }
    use IndexerRequestsTrait;

    public bool $dohistory = true;

    #[\Override]
    function getTabNameForItem(CommonGLPI $item, $withtemplate = 0): array|string {
        if (!$withtemplate && static::canView() && ($item instanceof Computer || $item instanceof NetworkEquipment)) {
            global $DB;
            $count = $this->countElements($item->getID());
            return self::createTabEntry(static::getTypeName($count), $count);
        }
        return '';
    }

    abstract public static function getAgentVulnerabilities(CommonGLPI $device): array | false;
    abstract protected function countElements($device_id);

    /**
     * Search parameters of this tab for a device: the defaults, or the submitted state
     * (trashbin, sort, paging, extra criteria) always restricted to that device.
     */
    public static function getDeviceSearchParams(int $device_id, ?array $submitted = null): array {
        $device_criterion = ['field' => 7, 'searchtype' => 'equals', 'value' => $device_id];
        if ($submitted === null || isset($submitted['reset'])) {
            return ['reset' => 'reset', 'sort' => '2', 'order' => 'DESC', 'browse' => 1, 'criteria' => [$device_criterion]];
        }
        $other = array_filter((array) ($submitted['criteria'] ?? []), fn($c) => is_array($c) && (string) ($c['field'] ?? '') !== '7');
        $submitted['criteria'] = array_merge([$device_criterion], array_values($other));
        $submitted['browse'] = 1;
        return $submitted;
    }

    /**
     * Shows this tab's search for a device. Its form (trashbin toggle, criteria, sort, paging) goes to
     * front/devicetab.search.php, which stores the state and returns to the device page with this tab open,
     * so the user stays on the device. The state is kept while the same device is shown.
     */
    protected static function showDeviceSearch(CommonGLPI $item): void {
        global $CFG_GLPI;

        $itemtype = static::class;
        $device_id = (int) $item->getID();
        if (($_SESSION['plugin_wazuh_tabsearch'][$itemtype] ?? null) !== $device_id) {
            Search::manageParams($itemtype, static::getDeviceSearchParams($device_id));
            $_SESSION['plugin_wazuh_tabsearch'][$itemtype] = $device_id;
        }
        // ajax/common.tabs.php puts empty sort/order in $_GET, which would override the stored sorting
        foreach (['sort', 'order'] as $key) {
            if (($_GET[$key] ?? null) === '') {
                unset($_GET[$key]);
            }
        }
        $target = $CFG_GLPI['root_doc'] . '/plugins/wazuh/front/devicetab.search.php?'
            . http_build_query(['itemtype' => $itemtype, 'device_id' => $device_id]);
        \Glpi\Search\SearchEngine::show($itemtype, ['target' => $target]);
    }

    /**
     * Refreshes the count badge of this tab in the already rendered tab list: the badge is computed
     * at page load, before this tab content fetched new data from Wazuh.
     */
    protected static function displayTabCountUpdate(CommonGLPI $item): void {
        $count = (new static())->countElements($item->getID());
        echo Html::scriptBlock(sprintf('wazuhUpdateTabCount(%s, %d);', json_encode(static::class . '$1'), $count));
    }
    abstract static protected function getUpsertStatement(): string;
    abstract static protected function bindStatement($stmt, $result, \CommonDBTM $device): bool;

    public function getForbiddenStandardMassiveAction(): array {
        $forbidden   = parent::getForbiddenStandardMassiveAction();
        $forbidden[] = 'update';
        $forbidden[] = 'CommonDBConnexity:unaffect';
        $forbidden[] = 'CommonDBConnexity:affect';
        return $forbidden;
    }
    
    static function cronInfo($name): array {
        switch ($name) {
            case 'fetchvulenrabilities' :
                return array('description' => __('Fetch vulnerabilities information for linked with Wazuh\'s Agents, Computers and NetworkEquipments.'),
                    'parameter'   => __('None'));
        }
        return [];
    }

    static function cronFetchVulnerabilities($task = null): int
    {
        return self::fetchAllDevices(ExtApi::fetchLatestVulnerabilities(...), $task);
    }

    /**
     * @param integer $ID
     * @param array $options
     * @return boolean
     */
    #[\Override]
    function showForm($ID, array $options = []): bool
    {
        global $CFG_GLPI;

        $this->initForm($ID, $options);
//        $this->showFormHeader($options);

        $options['formfooter'] = true;
        $options['formactions'] = [
            Html::submit(__('Save'), ['name' => 'update', 'class' => 'btn btn-primary me-2']),
            sprintf('<a class="btn btn-outline-secondary" href="%s">%s</a>', htmlescape('front/vulnerability.php'), htmlescape(__('Back to list')))
        ];

        TemplateRenderer::getInstance()->display('@wazuh/device_tab.html.twig', [
            'item' => $this,
            'params' => $options,
        ]);
        return true;
    }

    static function showBrowseView(string $itemtype, array $params, $update = false): void {
        $item_id = $params['criteria'][0]['value'];

        // Trashbin view: deleted records are usually leaves of the tree (single alerts / vulnerabilities),
        // which the root-only tree query would never show. List them flat for this device instead.
        if (!empty($params['is_deleted'])) {
            $params['criteria'] = [
                [
                    'field' => 7,
                    'searchtype' => 'equals',
                    'value' => $item_id
                ],
            ];
            $data = Search::getDatas($itemtype, $params);
            $data['device_id'] = $item_id;
            $data['parent_map'] = [];
            $data['has_child_ids'] = [];
            $data['child_map'] = [];
            (new TreeSearchOutput())->displayData($data, $params);
            return;
        }
        $params['criteria'][] = [
            'field' => 20,
            'searchtype' => 'equals',
            'value' => 0
        ];

        PluginLogger::debug(__FUNCTION__ . " : " . json_encode($params));
        $data = Search::getDatas($itemtype, $params);

        global $DB;

        // the device id comes from the request: no tree data of a device the user cannot read
        $device_id = (int) $item_id;
        if ($device_id <= 0 || !static::newDeviceInstance()->can($device_id, READ)) {
            $device_id = 0;
        }

        $parent_map = [];
        $criteria = [
            'SELECT' => ['id', static::getForeignKeyField() . ' as parent_id'],
            'FROM' => static::getTable(),
            'WHERE' => [
                static::getDeviceForeignKeyField() => $device_id,
                'is_deleted' => 0,
                static::getForeignKeyField() => ['<>', 0],
            ]
        ];

        $iterator = $DB->request($criteria);
        foreach ($iterator as $row) {
            $parent_map[$row['id']] = $row['parent_id'];
        }
        $data['parent_map'] = $parent_map;

        $criteria = [
            'SELECT' => [static::getForeignKeyField() . ' as parent_id', new QueryExpression('COUNT(*) as total')],
            'FROM' => static::getTable(),
            'WHERE' => [
                static::getDeviceForeignKeyField() => $device_id,
                'is_deleted' => 0,
                static::getForeignKeyField() => ['<>', 0],
            ],
            'GROUPBY' => static::getForeignKeyField()
        ];

        $has_child_ids = [];
        $child_map = [];

        $iterator = $DB->request($criteria);
        foreach ($iterator as $row) {
            $has_child_ids[] = $row['parent_id'];
            $child_map[$row['parent_id']] = $row['total'];
        }

        $data['device_id'] = $item_id;
        $data['has_child_ids'] = $has_child_ids;
        $data['child_map'] = $child_map;
        $treeSearch = new TreeSearchOutput();
        unset($data['search']['criteria'][1]);
        $treeSearch->displayData($data, $params);
    }

    protected static function findArrayPositionById(array $array, int $id): int|false {
        foreach ($array as $i => $row) {
            if (isset($row['raw']['id'])) {
                if ($id == $row['raw']['id']) {
                    return $i;
                }
            }
        }
        
        PluginLogger::debug(__FUNCTION__ . " $id not found.");
        return false;
    }

    protected static function arrayInsertAfter($array, $position, $insert_array): array {
        if (empty($insert_array) || $position === false) {
            return $array;
        }
        $first_part = array_slice($array, 0, $position + 1, true);
        $second_part = array_slice($array, $position + 1, null, true);

        return array_merge($first_part, $insert_array, $second_part);
    }

    private static function getSeverityValue(string|null $severity): int | null {
        $levels = [
            'very low' => 1,
            'low' => 2,
            'medium' => 3,
            'high' => 4,
            'very high' => 5,
            'critical' => 6
        ];
        if ($severity === null) {
            return 3;
        }
        return $levels[strtolower($severity)] ?? 3;
    }

    /** Active vulnerabilities of a device: what tells if a fetched one has to be written, by key. */
    protected static function getActiveFindings(int $device_id): array
    {
        global $DB;
        $findings = [];
        $rows = $DB->request([
            'SELECT' => ['key', 'v_detected', 'v_severity'],
            'FROM' => static::getTable(),
            'WHERE' => [
                static::getDeviceForeignKeyField() => $device_id,
                static::getForeignKeyField() => ['<>', 0],
                'is_discontinue' => 0,
            ],
        ]);
        foreach ($rows as $row) {
            $findings[$row['key']] = [$row['v_detected'], $row['v_severity']];
        }
        return $findings;
    }

    /** Discontinues the vulnerabilities of a device that Wazuh no longer reports ($seen: reported keys). */
    protected static function discontinueMissing(int $device_id, array $seen): void
    {
        global $DB;
        $table = static::getTable();
        $parent_fkey = static::getForeignKeyField();
        $active = [static::getDeviceForeignKeyField() => $device_id, 'is_discontinue' => 0];

        $missing = [];
        foreach ($DB->request(['SELECT' => ['id', 'key'], 'FROM' => $table, 'WHERE' => $active]) as $row) {
            if (!isset($seen[$row['key']])) {
                $missing[] = $row['id'];
            }
        }
        foreach (array_chunk($missing, 1000) as $ids) {
            $DB->update($table, ['is_discontinue' => 1], ['id' => $ids]);
        }

        // tree headers are never reported: they are active while one of their vulnerabilities is
        $headers = $DB->request([
            'SELECT' => $parent_fkey,
            'DISTINCT' => true,
            'FROM' => $table,
            'WHERE' => $active + ['is_deleted' => 0, $parent_fkey => ['<>', 0]],
        ]);
        foreach (array_chunk(array_column(iterator_to_array($headers, false), $parent_fkey), 1000) as $ids) {
            $DB->update($table, ['is_discontinue' => 0], ['id' => $ids]);
        }
    }

    protected static function createParentItem(array $item_data, CommonDBTM $item, int $entity_id): int | false {
        if ($item instanceof ComputerTab) {
            $fkey = \Computer::getForeignKeyField();
        } else {
            $fkey = \NetworkEquipment::getForeignKeyField();
        }

        $founded = $item->find([
            'name' => $item_data['name'],
            'is_deleted' => 0,
            $fkey => $item_data[$fkey],
            Entity::getForeignKeyField() => $entity_id,
            static::getForeignKeyField() => 0
        ], ['id']);

        if ($founded) {
            return reset($founded)['id'];
        }


        $id = $item->add([
            'name' => $item_data['name'],
            Entity::getForeignKeyField() => $entity_id,
            $fkey => $item_data[$fkey]
        ]);

        if (!$id) {
            global $DB;
            PluginLogger::warning(__FUNCTION__ . " " . $DB->error());
        }

        return $id;
        
    }

    protected static function getAvgUrgencyLevel($iids): int | null {
        global $DB;
        $default = 3;

        $table = static::getTable();
        
        $key = array_keys($iids)[0];
        $ids = array_map('intval', array_values($iids[$key]));

        PluginLogger::debug(__FUNCTION__ . " table: " . $table . " :::::: " . json_encode($ids));

         $criteria = [
            'SELECT' => ['v_severity'],
            'FROM' => $table,
             'WHERE' => [
                 'id' => $ids,
                 'is_deleted' => 0,
                 ]
        ];

        $data = [];
        $average = 0;
        $iterator = $DB->request($criteria);
        $size = count($iterator);
        if ($size === 0) {
            return $default;
        }
        foreach ($iterator as $record) {
            $average += self::getSeverityValue($record['v_severity']);
        }

        $result = (int)($average / $size);
        if ($result < 1 || $result > 6) {
            PluginLogger::error("Average urgency level outof expecting values. Avg=$average, Size=$size, Result=$result");
            throw new \RuntimeException("Average urgency level outof expecting values.");
        }
        
        return $result;

    }
    
    #[\Override]
    static function showMassiveActionsSubForm(\MassiveAction $ma) {
        PluginLogger::debug(__FUNCTION__ . " "  . $ma->getAction() . " ----- " . json_encode($ma->getItems()));
        switch ($ma->getAction()) {
            case "create_ticket":
                self::createTicketForm($ma);
                break;
        }
        return parent::showMassiveActionsSubForm($ma);
    }

    protected abstract static function getConnectionId($iids): int;
    
    private static function getConnectionItilCategory(int $connection_id): int {
        if ($connection_id === 0) {
            return 0;
        }
        global $DB;

        $table = Connection::getTable();
        $criteria = [
            'SELECT' => [\ITILCategory::getForeignKeyField()],
            'FROM' => $table,
            'WHERE' => [
                'id' => $connection_id,
                'is_deleted' => 0,
            ]
        ];
        $iterator = $DB->request($criteria);
        $size = count($iterator);
        if ($size === 0 || $size > 1) {
            return 0;
        }
        $connection = $iterator->current();
        $category_id = $connection[\ITILCategory::getForeignKeyField()] ?? 0;
        return $category_id;
    }
    
    
    private static function createTicketForm(MassiveAction $ma) {
        $connection_id = static::getConnectionId($ma->getItems());
        
        echo "<div class='d-flex flex-column align-items-center gap-2 mb-2'>";

        echo "<div class='d-flex gap-2 align-items-baseline'>";
        echo "<label for='ticket_title'>" . __('Title', PluginConfig::APP_CODE) . ":</label>";
        echo Html::input(
                'ticket_title',
                [
                    'id' => 'ticket_title',
                    'value' => static::getDefaultTicketTitle(),
                    'class' => 'form-control',
                    'required' => true,
                    'display' => false
                ]
        );

        echo "<label for='ticket_urgency'>" . __('Urgency', PluginConfig::APP_CODE) . ":</label>";
        $uparams = [
            'name' => 'ticket_urgency',
            'value' => static::getAvgUrgencyLevel($ma->getItems()),
            'display' => false
        ];
        echo \Ticket::dropdownUrgency($uparams);


        echo "<label class='no-wrap' for='ticket_category'>" . __('ITIL Category', PluginConfig::APP_CODE) . ":</label>";
        $cparams = [
            'name' => 'ticket_category',
            'entity' => $_SESSION['glpiactive_entity'],
            'value' => self::getConnectionItilCategory($connection_id),
            'display' => false
        ];
        echo \ITILCategory::dropdown($cparams);
        
        echo "</div>";
        echo "<span class='align-self-start'>" . __("Additional ticket comment:", PluginConfig::APP_CODE) . "</span>";
        echo Html::textarea([
            "name" => "ticket_comment",
            "value" => "",
            "cols" => 50,
            "rows" => 4,
            "display" => false
        ]);
        echo Entity::dropdown([
            'name' => 'entities_id',
            'value' => \Session::getActiveEntity(),
            'entity' => $_SESSION['glpiactiveentities'],
            'rand' => mt_rand(),
            'display' => false
        ]);
    }
    
    #[\Override]
    public function rawSearchOptions(): array
    {
        $tab = parent::rawSearchOptions();

//        $tab[] = [
//            'id' => 2,
//            'name' => __('Id', PluginConfig::APP_CODE),
//            'table' => static::getTable(),
//            'field' => 'id',
//            'datatype' => 'number',
//            'massiveaction' => false,
//        ];

        $tab[] = [
            'id' => 3,
            'name' => __('Key', PluginConfig::APP_CODE),
            'table' => static::getTable(),
            'field' => 'key',
            'datatype' => 'string',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 4,
            'name' => __('Severity', PluginConfig::APP_CODE),
            'table' => static::getTable(),
            'field' => 'v_severity',
            'datatype' => 'string',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 5,
            'table' => static::getTable(),
            'field' => 'v_description',
            'name' => __('Description', PluginConfig::APP_CODE),
            'datatype' => 'text',
            'massiveaction' => false
        ];

        $tab[] = [
            'id' => 6,
            'table' => static::getTable(),
            'field' => 'v_reference',
            'name' => __('Reference', PluginConfig::APP_CODE),
            'datatype' => 'weblink',
            'massiveaction' => false
        ];

        $tab[] = [
            'id' => 8,
            'table' => Ticket::getTable(),
            'field' => 'id',
            'name' => __('Ticket', PluginConfig::APP_CODE),
            'datatype' => 'itemlink',
            'linkfield' => Ticket::getForeignKeyField(),
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 9,
            'table' => Ticket::getTable(),
            'field' => 'status',
            'name' => __('Ticket Status', PluginConfig::APP_CODE),
            'datatype' => 'text',
            'linkfield' => Ticket::getForeignKeyField(),
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 10,
            'table' => static::getTable(),
            'field' => 'is_discontinue',
            'name' => __('Discontinued', PluginConfig::APP_CODE),
            'datatype' => 'bool',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 11,
            'table' => static::getTable(),
            'field' => 'v_detected',
            'name' => __('Detected', PluginConfig::APP_CODE),
            'datatype' => 'datetime',
            'massiveaction' => false,
        ];

        $tab[] = [
            'id' => 12,
            'table' => static::getTable(),
            'field' => 'v_published',
            'name' => __('Published', PluginConfig::APP_CODE),
            'datatype' => 'datetime',
            'massiveaction' => false,
        ];
        
        $tab[] = [
            'id' => 20,
            'table' => static::getTable(),
            'field' => static::getForeignKeyField(),
            'name' => __('ParentId', PluginConfig::APP_CODE),
            'datatype' => 'number',
            'massiveaction' => false,
        ];

//        $tab[] = [
//            'id' => 13,
//            'table' => static::getTable(),
//            'field' => 'date_creation',
//            'name' => __('Fetched', PluginConfig::APP_CODE),
//            'datatype' => 'datetime',
//            'massiveaction' => false,
//        ];

        return $tab;
    }

    public static function getTreeCategoryList(string $itemtype, array $params): array {
        // Seems implementation is no needed while our own showBrowserView is in operation
        return [];
    }

    public static function getCategoryItem(string $itemtype): ?CommonDBTM {
        // Seems implementation is no needed while our own showBrowserView is in operation
        return null;
    }

}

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

use Computer;
use DateTime;
use DateTimeZone;
use Exception;
use NetworkEquipment;
use Session;
use CommonDBTM;
use Html;

/**
 * Request helper
 *
 * @author w-tomasz
 */
trait IndexerRequestsTrait {
    private static $indexerUrl;
    private static $username;
    private static $password;
    private static $isInitialized = false;
    private static array $tlsOptions = [];

    /**
     * Initializes the Wazuh connection parameters
     * 
     * @param string $indexerUrl Wazuh indexer URL
     * @param string $username Authentication username
     * @param string $password Authentication password
     * @param array $tlsOptions cURL TLS options, see Connection::getCurlTlsOptions()
     * @return bool Initialization status
     */
    public static function initWazuhConnection($indexerUrl, $indexer_port, $username, $password, array $tlsOptions) {
        self::$indexerUrl = Connection::buildEndpointUrl($indexerUrl, $indexer_port);
        self::$username = $username;
        self::$password = (new \GLPIKey)->decrypt($password);
        self::$tlsOptions = $tlsOptions;
        self::$isInitialized = true;

        return true;
    }

    /**
     * Checks if the connection parameters are initialized
     * 
     * @return bool True if initialized, false otherwise
     */
    public static function isConnectionInitialized() {
        return self::$isInitialized;
    }

    /**
     * Scheduled fetch: runs $fetch for every device linked to an agent. A device that fails does not stop the others.
     *
     * @return int cron status: 0, or -1 (partially processed) when a device failed
     */
    protected static function fetchAllDevices(callable $fetch, ?\CronTask $task): int {
        $status = 0;
        foreach ([Computer::class, NetworkEquipment::class] as $itemtype) {
            $agents = (new WazuhAgent())->find(['itemtype' => $itemtype, 'is_deleted' => 0]);
            foreach (array_unique(array_column($agents, 'item_id')) as $device_id) {
                $device = new $itemtype();
                if (!$device->getFromDB($device_id)) {
                    continue;
                }
                try {
                    $fetch($device);
                } catch (\Throwable $e) {
                    $status = -1;
                    PluginLogger::error("Fetch failed for $itemtype $device_id: " . $e->getMessage());
                    $task?->log("$itemtype $device_id: " . $e->getMessage());
                }
            }
        }
        return $status;
    }

    private static function checkHostAvailability($host, $timeout = 5) {
        $ch = curl_init($host);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, $timeout);
        curl_setopt($ch, CURLOPT_TIMEOUT, $timeout);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_NOBODY, true);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);

        return $response !== false && $httpCode < 400;
    }

    /**
     * Executes a query to Wazuh Indexer
     * 
     * @param array $query Query in JSON/array format
     * @return array Server response
     */
    private static function executeQuery(array $query, CommonDBTM $device, $index = '/wazuh-states-vulnerabilities-*/_search'): array {
        if (!self::$isInitialized) {
            return ['success' => false, 'error' => 'Connection not initialized'];
        }

        $endpoint = self::$indexerUrl . $index;
        PluginLogger::dev($endpoint . " Query: " . json_encode($query));

        $ch = curl_init($endpoint);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, "POST");
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($query));
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_USERPWD, self::$username . ":" . self::$password);
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            'Content-Type: application/json',
            'Content-Length: ' . strlen(json_encode($query))
        ]);
        curl_setopt_array($ch, self::$tlsOptions);
        
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5);
        curl_setopt($ch, CURLOPT_TIMEOUT, 30);

        $response = curl_exec($ch);
        $error = curl_error($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if ($error) {
            PluginLogger::error(__FUNCTION__ . " HttpCode: $httpCode. $endpoint. $error");
            Session::addMessageAfterRedirect(htmlescape($error), true, ERROR);
            echo Html::scriptBlock("$(function() { displayAjaxMessageAfterRedirect(); }); ");
            return [
                'success' => false,
                'error' => $error,
                'http_code' => $httpCode
            ];
        }

        if ($httpCode < 200 || $httpCode >= 300) {
            $error_data = json_decode((string) $response, true);
            $reason = $error_data['error']['reason'] ?? $error_data['error']['type'] ?? null;
            if ($reason === null && is_string($error_data['error'] ?? null)) {
                $reason = $error_data['error'];
            }
            PluginLogger::error(__FUNCTION__ . " HttpCode: $httpCode. $endpoint. " . ($reason ?? (string) $response));
            // reason comes from the indexer and session messages are rendered as HTML: escape it
            Session::addMessageAfterRedirect(
                htmlescape(sprintf(__('Wazuh indexer error (HTTP %1$d): %2$s', 'wazuh'), $httpCode, $reason ?? '-')),
                true,
                ERROR
            );
            echo Html::scriptBlock("$(function() { displayAjaxMessageAfterRedirect(); }); ");
        }

        $data = json_decode($response, true);
        $is_partial = ($data['timed_out'] ?? false) || ($data['_shards']['failed'] ?? 0) > 0;
        if ($is_partial) {
            PluginLogger::error(__FUNCTION__ . " Partial answer ignored. $endpoint.");
        }

        return [
            'success' => ($httpCode >= 200 && $httpCode < 300) && !$is_partial,
            'data' => $data,
            'http_code' => $httpCode
        ];
    }

    protected static function getLatestDeviceAlertDetectionDate(CommonDBTM $device): string {
        $clazz = static::class;
        $item = new $clazz;

        if ($device instanceof \Computer) {
            $records = $item->find(
                    ['computers_id' => $device->getID()],
                    ['source_timestamp DESC'],
                    1
            );
        }

        if ($device instanceof \NetworkEquipment) {
            $records = $item->find(
                    ['networkequipments_id' => $device->getID()],
                    ['source_timestamp DESC'],
                    1
            );
        }

        $latestRecord = reset($records);
        if (isset($latestRecord['source_timestamp'])) {
            // stored in the session timezone, see convertIsoToMysqlDatetime()
            return gmdate('Y-m-d\TH:i:s\Z', strtotime($latestRecord['source_timestamp']));
        } else {
            return 'now-7d/d';
        }
    }

    public static function getTotalSize($query, CommonDBTM $device, $index = '/wazuh-states-vulnerabilities-*/_search'): int | bool {
        $query['size'] = 1;
        $query['from'] = 0;
        $result = self::executeQuery($query, $device, $index);
        if ($result['success']) {
            PluginLogger::dev("Total query result size: " . count($result['data']['hits']['hits']));
            return $result['data']['hits']['total']['value'];
        } else {
            PluginLogger::dev("No SUCCESS: \n" . json_encode($result, JSON_PRETTY_PRINT));
            return false;
        }
    }
    
    /**
     * Prepare API query by agent ids
     * @param type $agentIds
     * @return string query
     */
    public static function getQueryByAgentIds(array $agentIds, CommonDBTM $computer): array {
        PluginLogger::debug("Quering Wazuh Indexer for agent: " . json_encode($agentIds));

        $a = $agentIds;
        if (count($agentIds) == 1) {
            $a = $agentIds[0];
        }

        $query = [
            "sort" => [
                [
                    "_id" => [
                        "order" => "desc"
                    ]
                ]
            ],
            "query" => [
                "bool" => [
                    "must" => [
                        [
                            // the index pattern matches Wazuh 4 and 5, but the agent id moved in Wazuh 5
                            "bool" => [
                                "should" => [
                                    ["term" => ["agent.id" => $a]],
                                    ["term" => ["wazuh.agent.id" => $a]]
                                ],
                                "minimum_should_match" => 1
                            ]
                        ]
                    ]
                ]
            ]
        ];
        return $query;
    }

    
     /**
     * Prepare API query by agent ids
     * @param type $agentIds
     * @return string query
     */
    public static function getAlertsQueryByAgentIds(array $agentIds, CommonDBTM $computer): array {
        $latestDtStr = static::getLatestDeviceAlertDetectionDate($computer);
        $agentIdsStr = json_encode($agentIds);
        PluginLogger::debug("Alerts Wazuh Indexer for agent: $agentIdsStr after: $latestDtStr");

        $a = $agentIds;
        if (count($agentIds) == 1) {
            $a = $agentIds[0];
        }

        $query = [
            // oldest first: the next fetch starts from the latest stored alert, so it resumes an interrupted one
            "sort" => [
                [
                    "timestamp" => [
                        "order" => "asc"
                    ]
                ],
                [
                    "_id" => [
                        "order" => "asc"
                    ]
                ]
            ],
            "query" => [
                "bool" => [
                    "must" => [
                        [
                            "term" => [
                                "agent.id" => $a
                            ]
                        ],
                        [
                            "range" => [
                                "timestamp" => [
                                    'gte' => $latestDtStr,
                                    'lte' => 'now'
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ];
        return $query;
    }

    /**
     * Retrieves vulnerabilities by agent ID
     * 
     * @param string|array $agentIds Agent ID or array of agent IDs
     * @param int $pageSize Maximum number of results
     * @param int $offset Offset for pagination (default 0)
     * @return array Query result
     */
    public static function queryVulnerabilitiesByAgentIds($agentIds, CommonDBTM $device, $pageSize = 500): array | false {
        global $DB;
        if (!self::$isInitialized) {
            return ['success' => false, 'error' => 'Connection not initialized'];
        }

        $currentTime = time();
        $session_key = PluginConfig::VQUERY_TIME_SESSION_KEY . '_' . $agentIds[0] . '_' . $device->getType() . '_' . $device->getID();

        $lastExecutionTime = isset($_SESSION[$session_key]) ? $_SESSION[$session_key] : -1;

        // 5 minutes = 300 seconds
        if ($currentTime - $lastExecutionTime < 300) {
            return ['success' => false, 'error' => 'To early.'];
        }

        $_SESSION[$session_key] = $currentTime;

        $query = self::getQueryByAgentIds($agentIds, $device);
        
        $query['size'] = $pageSize;
        $known = static::getActiveFindings($device->getID());
        $seen = [];

        do {
            $result = self::executeQuery($query, $device);
            // no shards: no such index, which does not mean that the device has no vulnerabilities
            if (!$result['success'] || empty($result['data']['_shards']['total'])) {
                return false;
            }
            $hits = $result['data']['hits']['hits'];
            foreach ($hits as $res) {
                // Wazuh 5 sends no description, dates only when known, and its own link
                $res['_source']['vulnerability'] += [
                    'description' => '', 'detected_at' => null, 'published_at' => null,
                    'reference' => $res['_source']['vulnerability']['scanner']['reference'] ?? '',
                ];
                $seen[$res['_id']] = true;
                $state = [
                    self::convertIsoToMysqlDatetime($res['_source']['vulnerability']['detected_at']),
                    $res['_source']['vulnerability']['severity'] ?? '',
                ];
                if (($known[$res['_id']] ?? null) !== $state) {
                    static::createItem($res, $device);
                }
            }
            $query['search_after'] = end($hits)['sort'] ?? null;
        } while (count($hits) === $pageSize);

        static::discontinueMissing($device->getID(), $seen);
        return ['success' => true, 'data' => 'Fetch completed.'];
    }

    public static function getLatestMonitoringTime(array $agentIds, \CommonDBTM $device): string | false {
        $query = [
            "size" => 1,
            "from" => 0,
            "sort" => [
                [
                    "timestamp" => [
                        "order" => "desc"
                    ]
                ]
            ],
            "query" => [
                "bool" => [
                    "must" => [
                        [
                            "term" => [
                                "id" => $agentIds[0]
                            ]
                        ]
                    ]
                ]
            ]
        ];
        
        $result = self::executeQuery($query, $device, '/wazuh-monitoring-*/_search');
        if ($result['success']) {
            $source = $result['data']['hits']['hits'][0]['_source'] ?? false;
            $isoDateTime = $source['timestamp'] ?? false;
            if ($isoDateTime) {
                PluginLogger::debug(__FUNCTION__ . " Latest time fetched: $isoDateTime");
                return self::convertIsoToMysqlDatetime($isoDateTime);
            }
        }
        return false;
    }

    /**
     * Retrieves alerts by agent ID
     * 
     * @param string|array $agentIds Agent ID or array of agent IDs
     * @param int $pageSize Maximum number of results
     * @param int $offset Offset for pagination (default 0)
     * @return array Query result
     */
    public static function queryAlertsByAgentIds(array $agentIds, CommonDBTM $device, $pageSize = 500): array | false {
        global $DB;
        if (!self::$isInitialized) {
            return ['success' => false, 'error' => 'Connection not initialized'];
        }

        $currentTime = time();
        $session_key = PluginConfig::VQUERY_ALERT_TIME_SESSION_KEY . '_' . $agentIds[0] . '_' . $device->getType() . '_' . $device->getID();

        $lastExecutionTime = $_SESSION[$session_key] ?? -1;

        // 5 minutes = 300 seconds
        if ($currentTime - $lastExecutionTime < 300) {
            PluginLogger::dev("To early: " . $currentTime - $lastExecutionTime);
            return ['success' => false, 'error' => 'To early.'];
        }

        $_SESSION[$session_key] = $currentTime;

        $query = self::getAlertsQueryByAgentIds($agentIds, $device);
        
        $total = self::getTotalSize($query, $device, '/wazuh-alerts-*/_search');
        if (!$total) {
            return false;
        }
        $totalPages = ceil($total / $pageSize);

        PluginLogger::dev(" Total size: " . $total);

        for ($page = 0; $page < $totalPages; $page++) {
            $from = $page * $pageSize;

            $query['size'] = $pageSize;
            $query['from'] = $from;

            $result = self::executeQuery($query, $device, '/wazuh-alerts-*/_search');
            if ($result['success']) {
                foreach ($result['data']['hits']['hits'] as $res) {
                    static::createItem($res, $device);
                }
            } else {
                return false;
            }
            usleep(100000);
        }
        return ['success' => true, 'error' => 'Fetch completed.'];
    }

    
    protected static function convertIsoToMysqlDatetime($isoDate): ?string {
        if (empty($isoDate) || $isoDate === '0000-00-00T00:00:00Z' || $isoDate === '0000-00-00T00:00:00.000Z') {
            return null;
        }

        try {
            $dateTime = new DateTime($isoDate, new DateTimeZone('UTC'));
            // GLPI keeps the PHP and the database session in the same timezone
            $dateTime->setTimezone(new DateTimeZone(date_default_timezone_get()));
            $year = (int) $dateTime->format('Y');

            if ($year <= 1) {
                return null;
            }

            return $dateTime->format('Y-m-d H:i:s');
        } catch (Exception $e) {
            return null;
        }
    }
    
    protected static function array_getvalue(array $res, array $path) {
        $current = $res;
        foreach ($path as $key) {
            if (!isset($current[$key])) {
                PluginLogger::warning(__FUNCTION__ . " *** No key $key in path " . json_encode($path));
                return null;
            }
            $current = $current[$key];
        }
        return $current;
    }
}

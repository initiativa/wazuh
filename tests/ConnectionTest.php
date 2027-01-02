<?php
// SPDX-License-Identifier: GPL-3.0-or-later

namespace GlpiPlugin\Wazuh\Tests;

use GlpiPlugin\Wazuh\Connection;

class ConnectionTest extends WazuhTestCase {

    public function testDefaultSyncIntervalIsAccepted(): void {
        $connection = new Connection();
        $connection->getEmpty();
        $input = ['name' => 'wazuh', 'sync_interval' => $connection->fields['sync_interval']];

        $this->assertTrue($connection->validateInput($input));
        $this->assertFalse($connection->validateInput(['sync_interval' => 59] + $input));
    }

    /** The CA of the connection is trusted, and only that one. */
    public function testCaCertificateOfTheConnectionIsUsed(): void {
        [$ca, $key] = $this->selfSignedCertificate();
        [$other_ca] = $this->selfSignedCertificate();
        $pem = tempnam(sys_get_temp_dir(), 'wz');
        file_put_contents($pem, $ca . $key);
        $server = proc_open([PHP_BINARY, '-r', '
            $s = stream_socket_server("ssl://127.0.0.1:0", $e, $m, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
                stream_context_create(["ssl" => ["local_cert" => $argv[1]]]));
            echo stream_socket_get_name($s, false), "\n";
            while (true) {
                if ($c = @stream_socket_accept($s, 20)) { fread($c, 4096); fwrite($c, "HTTP/1.0 200 OK\r\n\r\nok"); fclose($c); }
            }', $pem], [1 => ['pipe', 'w']], $pipes);
        try {
            $port = (int) substr(strrchr(trim(fgets($pipes[1])), ':'), 1);
            $this->assertSame('ok', $this->get($port, $ca));
            $this->assertFalse($this->get($port, $other_ca));
            $this->assertFalse($this->get($port, ''));
        } finally {
            proc_terminate($server);
            unlink($pem);
        }
    }

    private function get(int $port, string $ca): string|bool {
        $connection = new Connection();
        $connection->fields = ['tls_verify' => 1, 'tls_ca_pem' => $ca];
        $ch = curl_init("https://localhost:$port/");
        curl_setopt_array($ch, $connection->getCurlTlsOptions() + [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10]);
        return curl_exec($ch);
    }

    private function selfSignedCertificate(): array {
        $key = openssl_pkey_new(['private_key_bits' => 2048]);
        $options = ['digest_alg' => 'sha256'];
        $certificate = openssl_csr_sign(openssl_csr_new(['commonName' => 'localhost'], $key, $options), null, $key, 1, $options);
        openssl_x509_export($certificate, $certificate_pem);
        openssl_pkey_export($key, $key_pem);
        return [$certificate_pem, $key_pem];
    }
}

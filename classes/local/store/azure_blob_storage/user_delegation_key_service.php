<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

namespace tool_objectfs\local\store\azure_blob_storage;

use core\clock;
use core\di;
use core\exception\coding_exception;
use DateTimeImmutable;

/**
 * User delegation key service.
 *
 * @package    tool_objectfs
 * @copyright  2026 Murdoch University
 * @author     Frédéric Massart <fred@branchup.tech>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class user_delegation_key_service {

    /** @var string $azureaccount Azure account name */
    protected $azureaccount;
    /** @var managed_identity_auth $managedidentityauth Managed identity authentication */
    protected $managedidentityauth;
    /** @var string $apiversion API version */
    protected $apiversion;
    /** @var object|null|false $key The user delegation key */
    protected $key;
    /** @var string $isodateformat ISO date format */
    protected $isodateformat = 'Y-m-d\TH:i:s\Z';

    public function __construct(string $azureaccount, managed_identity_auth $managedidentityauth, string $apiversion) {
        $this->azureaccount = $azureaccount;
        $this->managedidentityauth = $managedidentityauth;
        $this->apiversion = $apiversion;
    }

    /**
     * Get the signing key.
     *
     * @return object Containing same keys as API endpoint, but lowercased. signedexpiry is a DateTimeImmutable.
     */
    public function get_signing_key() {
        if ($this->key === null) {
            $this->key = $this->get_saved_key() ?? false;
        }

        $hasexpired = false;
        if ($this->key) {
            $cutoffdate = di::get(clock::class)->now()->add(new \DateInterval('PT5M'));
            $expiry = DateTimeImmutable::createFromFormat($this->isodateformat, $this->key->signedexpiry);
            $hasexpired = $expiry < $cutoffdate;
        }

        if (!$this->key || $hasexpired) {
            $this->key = $this->fetch_user_delegation_key();
            $this->save_key($this->key);
        }

        return $this->key;
    }

    /**
     * Fetch the user delegation key.
     *
     * @return object The user delegation key.
     */
    protected function fetch_user_delegation_key() {
        $accesstoken = $this->managedidentityauth->get_access_token();
        $url = 'https://' . rawurlencode($this->azureaccount) . '.blob.core.windows.net/';
        $qs = ['comp' => 'userdelegationkey', 'restype' => 'service'];

        $utcnow = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $startdt = $utcnow->sub(new \DateInterval('PT5M')); // Slight skew allowance.
        $expirydt = $startdt->add(new \DateInterval('P1D')); // About 1 day.
        $start = $startdt->format($this->isodateformat);
        $expiry = $expirydt->format($this->isodateformat);

        $body = implode("\n", [
            '<?xml version="1.0" encoding="utf-8"?>',
            '<KeyInfo>',
            '  <Start>' . $start . '</Start>',
            '  <Expiry>' . $expiry . '</Expiry>',
            '</KeyInfo>',
        ]);

        $curl = new \curl();
        $curl->resetHeader();
        $curl->setHeader('Authorization: Bearer ' . $accesstoken);
        $curl->setHeader('Content-Type: application/xml');
        $curl->setHeader('x-ms-date: ' . $utcnow->format('D, d M Y H:i:s \\G\\M\\T'));
        $curl->setHeader('x-ms-version: ' . $this->apiversion);

        $requesturl = $url . '?' . http_build_query($qs, '', '&');
        $response = $curl->post($requesturl, $body);

        $info = $curl->get_info();
        $httpcode = $info['http_code'] ?? 0;
        if ($curl->get_errno() !== CURLE_OK || $httpcode !== 200) {
            throw new coding_exception('Azure Get User Delegation Key request failed.', json_encode([
                'http_code' => $httpcode,
                'curl_errno' => $curl->get_errno(),
                'curl_error' => $curl->error,
                'response' => $response,
            ]));
        }

        $xml = @simplexml_load_string($response);
        if ($xml === false || empty($xml->Value)) {
            throw new coding_exception('Azure Get User Delegation Key response was not valid XML.', json_encode([
                'response' => $response,
            ]));
        }

        return (object) [
            'signedoid' => (string) ($xml->SignedOid ?? ''),
            'signedtid' => (string) ($xml->SignedTid ?? ''),
            'signedstart' => (string) ($xml->SignedStart ?? ''),
            'signedexpiry' => (string) ($xml->SignedExpiry ?? ''),
            'signedservice' => (string) ($xml->SignedService ?? ''),
            'signedversion' => (string) ($xml->SignedVersion ?? ''),
            'value' => (string) $xml->Value,
        ];
    }

    /**
     * Get saved key.
     *
     * @return \stdClass|null
     */
    protected function get_saved_key(): ?\stdClass {
        // TODO Remove.
        return null;

        $savedkey = get_config('tool_objectfs', 'azure_blob_storage_user_delegation_key');
        if (!$savedkey) {
            return null;
        }
        return json_decode($savedkey) ?: null;
    }

    /**
     * Invalidate cache.
     */
    public function invalidate_cache() {
        unset_config('azure_blob_storage_user_delegation_key', 'tool_objectfs');
        $this->key = null;
    }

    /**
     * Save the key.
     *
     * @param object $key
     */
    protected function save_key(object $key) {
        // TODO Remove.
        return;

        set_config('azure_blob_storage_user_delegation_key', json_encode($key));
    }

}
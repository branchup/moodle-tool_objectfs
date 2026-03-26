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

/**
 * Managed identity token authentication.
 *
 * @package    tool_objectfs
 * @copyright  2026 Murdoch University
 * @author     Frédéric Massart <fred@branchup.tech>
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class managed_identity_auth {

    /** @var string|null The managed identity client ID. */
    protected $clientid;

    /** @var string The resource. */
    protected $resource;

    /** @var object|null The token payload (access_token, expires_on, ...). */
    protected $token;

    /**
     * Constructor.
     *
     * @param string $resource Azure AD resource URI for the token.
     * @param string|null $clientid Optional user-assigned managed identity client ID.
     */
    public function __construct(string $resource, ?string $clientid = null) {
        $this->resource = $resource;
        $this->clientid = $clientid;
    }

    /**
     * Get the access token.
     *
     * @return string
     */
    public function get_access_token(): string {
        $cutofftime = di::get(clock::class)->time() + 60;
        if (!$this->token || $this->token->expires_on < $cutofftime) {
            $this->token = $this->request_token();
        }
        return $this->token->access_token;
    }

    /**
     * Request the token from the Azure instance metadata service.
     *
     * @see https://docs.microsoft.com/en-us/azure/active-directory/managed-identities-azure-resources/how-to-use-vm-token#get-a-token-using-http
     * @return object Response object including access_token and expires_on.
     */
    protected function request_token(): object {
        $query = [
            'api-version' => '2018-02-01',
            'resource' => $this->resource,
        ];
        if ($this->clientid) {
            $query['client_id'] = $this->clientid;
        }

        // Proxy must be disabled so the request reaches link-local IMDS, not the site HTTP proxy.
        $curl = new \curl(['proxy' => false]);
        $curl->resetHeader();
        $curl->setHeader('Metadata: true');
        $curl->setopt(['CURLOPT_TIMEOUT' => 120]); // Prior evidence of hanging.
        $url = 'http://169.254.169.254/metadata/identity/oauth2/token';
        $response = $curl->get($url, $query);

        $info = $curl->get_info();
        $httpcode = $info['http_code'] ?? 0;
        if ($curl->get_errno() !== CURLE_OK || $httpcode !== 200) {
            throw new coding_exception('Azure managed identity token request failed.', json_encode([
                'http_code' => $httpcode,
                'curl_errno' => $curl->get_errno(),
                'curl_error' => $curl->error,
                'response' => $response,
            ]));
        }

        $data = json_decode($response, true);
        if (!is_array($data) || empty($data['access_token'])) {
            throw new coding_exception('Azure managed identity token response was not valid JSON.', json_encode([
                'http_code' => $httpcode,
                'response' => $response,
            ]));
        }

        return (object) $data;
    }

}

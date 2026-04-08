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

use admin_settingpage;
use coding_exception;
use core\clock;
use core\di;
use core\url;
use DateInterval;
use DateTimeZone;
use Exception;
use GuzzleHttp\Psr7\Utils;
use tool_objectfs\local\manager;
use tool_objectfs\local\store\object_client_base;
use tool_objectfs\local\store\signed_url;
use local_azureblobstorage\api;
use local_azureblobstorage\stream_wrapper;
use stdClass;
use Throwable;

/**
 * Azure blob storage client
 *
 * @package    tool_objectfs
 * @author     Matthew Hilton <matthewhilton@catalyst-au.net>
 * @copyright  2024 Catalyst IT
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class client extends object_client_base {
    /** @var api $api Azure API */
    protected api $api;
    /** @var user_delegation_key_service $userdelegationservice User delegation key service */
    protected user_delegation_key_service $userdelegationservice;
    /** @var string $apiversion API version */
    protected $apiversion = '2020-12-06';

    /**
     * Creates object client
     * @param stdClass $config / TODO is this maybe null ?
     */
    public function __construct($config) {
        if (empty($config) || !$this->get_availability()) {
            parent::__construct($config);
            return;
        }

        $this->api = new api($config->azure_accountname, $config->azure_container, $config->azure_sastoken);
        $this->config = $config;
        $this->maxupload = api::MAX_BLOCK_SIZE;
        $this->expirationtime = $config->expirationtime;
        $this->presignedminfilesize = $config->presignedminfilesize;
        $this->enablepresignedurls = $config->enablepresignedurls;

        $signedurlsmanageditentityclientid = $config->azure_signedurls_manageditentity_clientid ?? null;
        $this->userdelegationservice = new user_delegation_key_service(
            $config->azure_accountname,
            new managed_identity_auth('https://storage.azure.com/', $signedurlsmanageditentityclientid ?: null),
            $this->apiversion
        );
    }

    protected function generate_blob_sas_query_parameters($blobpath, $headers) {
        $clock = di::get(clock::class);
        $now = $clock->now()->setTimezone(new DateTimeZone('UTC'));
        $expirests = $this->get_expiration_time($now->getTimestamp(), manager::get_header($headers, 'Expires'));

        $dtformat = 'Y-m-d\TH:i:s\Z';
        $sv = $this->apiversion;
        $sp = 'r';
        $st = $now->sub(new DateInterval('PT5M'))->format($dtformat);
        $se = $now->setTimestamp($expirests)->format($dtformat);
        $spr = 'https';
        $sr = 'b';

        $account = $this->config->azure_accountname;
        $container = $this->config->azure_container;
        $canonicalizedResource = "/blob/$account/$container/$blobpath";

        $rscc = manager::get_header($headers, 'Cache-Control');
        $rscd = manager::get_header($headers, 'Content-Disposition');
        $rsce = manager::get_header($headers, 'Content-Encoding');
        $rscl = manager::get_header($headers, 'Content-Language');
        $rsct = manager::get_header($headers, 'Content-Type');

        $signingkey = $this->userdelegationservice->get_signing_key();
        $skoid = $signingkey->signedoid;
        $sktid = $signingkey->signedtid;
        $skt = $signingkey->signedstart;
        $ske = $signingkey->signedexpiry;
        $skv = $signingkey->signedversion;
        $sks = $signingkey->signedservice;

        $parts = [
            'signedPermissions' => $sp,
            'signedStart' => $st,
            'signedExpiry' => $se,
            'canonicalizedResource' => $canonicalizedResource,
            'signedKeyObjectId' => $skoid,
            'signedKeyTenantId' => $sktid,
            'signedKeyStart' => $skt,
            'signedKeyExpiry' => $ske,
            'signedKeyService' => $sks,
            'signedKeyVersion' => $skv,
            'signedAuthorizedUserObjectId' => '',
            'signedUnauthorizedUserObjectId' => '',
            'signedCorrelationId' => '',
            'signedIP' => '',
            'signedProtocol' => $spr,
            'signedVersion' => $sv,
            'signedResource' => $sr,
            'signedSnapshotTime' => '',
            'signedEncryptionScope' => '',
            'rscc' => $rscc,
            'rscd' => $rscd,
            'rsce' => $rsce,
            'rscl' => $rscl,
            'rsct' => $rsct,
        ];
        $stringtosign = implode("\n", $parts);
        $signature = base64_encode(hash_hmac('sha256', $stringtosign, base64_decode($signingkey->value), true));

        // TODO Remove.
        mtrace(json_encode(['parts' => $parts, 'stringtosign' => $stringtosign, 'signature' => $signature]));
        mtrace(json_encode(['signingkey' => $signingkey->value]));

        $qs = http_build_query([
            'sp' => $sp,
            'st' => $st,
            'se' => $se,
            'sv' => $sv,
            'skoid' => $skoid,
            'sktid' => $sktid,
            'skt' => $skt,
            'ske' => $ske,
            'sks' => $sks,
            'skv' => $skv,
            'spr' => $spr,
            'sr' => $sr,
            'rscc' => $rscc,
            'rscd' => $rscd,
            'rsce' => $rsce,
            'rscl' => $rscl,
            'rsct' => $rsct,
            'sig' => $signature,
        ], '', '&');

        // TODO Remove.
        mtrace(json_encode(['qs' => $qs, 'expires' => $expirests]));

        return ['qs' => $qs, 'expires' => $expirests];
    }

    /**
     * Generates pre-signed URL (SAS blob URL) to Azure file from its hash.
     *
     * @param string $contenthash File content hash.
     * @param array $headers Request headers.
     * @return signed_url
     */
    public function generate_presigned_url($contenthash, $headers = []) {
        $key = $this->get_filepath_from_hash($contenthash);
        $account = $this->config->azure_accountname;
        $container = $this->config->azure_container;

        $segments = explode('/', $key);
        $encodedsegments = array_map('rawurlencode', $segments);
        $encodedpath = implode('/', $encodedsegments);

        $baseurl = 'https://' . rawurlencode($account) . '.blob.core.windows.net/' .
            rawurlencode($container) . '/' . $encodedpath;

        // TODO Remove.
        mtrace(json_encode(['baseurl' => $baseurl, 'container' => $container, 'encodedpath' => $encodedpath]));

        ['qs' => $qs, 'expires' => $expires] = $this->generate_blob_sas_query_parameters($key, $headers);
        $url = $baseurl . '?' . $qs;

        return new signed_url(new url($url), $expires);
    }

    /**
     * Determines if this filesystem is available for use.
     * @return bool
     */
    public function get_availability(): bool {
        // Requires local_azureblobstorage to be installed.
        // Namespace changed in 4.4+.
        if (class_exists('\core\plugin_manager')) {
            $info = \core\plugin_manager::instance()->get_plugin_info('local_azureblobstorage');
            // For 4.2 and 4.3.
        } else if (class_exists('\core_plugin_manager')) {
            $info = \core_plugin_manager::instance()->get_plugin_info('local_azureblobstorage');
        } else {
            throw new coding_exception("Could not load plugin manager class");
        }

        // Info is empty if plugin is not installed or no API is setup (missing config?).
        return !empty($info);
    }

    /**
     * Sets the StreamWrapper to allow accessing the remote content via a blob:// path.
     */
    public function register_stream_wrapper() {
        if ($this->get_availability()) {
            stream_wrapper::register($this->api);
        } else {
            parent::register_stream_wrapper();
        }
    }

    /**
     * Returns the full path for a given file by contenthash
     * @param string $contenthash
     * @return string filepath
     */
    public function get_fullpath_from_hash($contenthash): string {
        $filepath = $this->get_filepath_from_hash($contenthash);
        return "azure://$filepath";
    }

    /**
     * Returns the filepath from the contenthash, mimicking the
     * structure of the filedir storage system.
     * @param string $contenthash
     * @return string filepath
     */
    protected function get_filepath_from_hash($contenthash): string {
        $l1 = $contenthash[0] . $contenthash[1];
        $l2 = $contenthash[2] . $contenthash[3];
        return "$l1/$l2/$contenthash";
    }

    /**
     * Returns the blob key (the key used to reference the blob) from a given filepath.
     * @param string $filepath
     * @return string
     */
    protected function get_blob_key_from_path(string $filepath): string {
        return str_replace("azure://", '', $filepath);
    }

    /**
     * Returns expiration timestamp for pre-signed URL.
     *
     * @param int $now Now timestamp
     * @param mixed $expires 'Expires' header
     * @return int
     */
    public function get_expiration_time($now, $expires) {
        if (is_string($expires)) {
            // Convert to a valid timestamp.
            $expires = strtotime($expires);
        }
        // Invalid or already expired:
        // If it's set to 0 or strtotime() returned false,
        // set it to default + 1 min as a healthy margin.
        if (empty($expires)) {
            $expires = $now + $this->expirationtime + MINSECS;
        }
        // Expiry too short, push it out to the next 2 minutes (will round down later):
        // If it's already expired or expires less than 2 minutes, set it to 2
        // minutes. This works together with rounding down later on to ensure a
        // non zero expiry time, and a minimum expiry of 1 minute.
        if ($expires < $now + (2 * MINSECS)) {
            $expires = $now + (2 * MINSECS);
        }
        // Checks upper bound:
        // The expiration date of a signature version 4 presigned URL must be
        // less than one week. So if it's greater than a week set it to 1 week.
        // Use MINSECS as a healthy margin of error.
        if ($expires - $now > WEEKSECS - MINSECS) {
            $expires = $now + WEEKSECS - MINSECS;
        }
        // Rounds (down) to nearest minute:
        // With our new expiry time, ensure we round down to the nearest minute
        // (#457) to ensure expiry of potentially the same file will use the
        // same URL, and will result in less duplicate requests.
        $expires -= ($expires % MINSECS);

        return $expires;
    }

    /**
     * Deletes a given file
     * @param string $fullpath
     */
    public function delete_file($fullpath) {
        // Stream wrapper supports unlinking, so just unlink.
        unlink($fullpath);
    }

    /**
     * Renames a given file
     * @param string $currentpath
     * @param string $destinationpath
     */
    public function rename_file($currentpath, $destinationpath) {
        // Azure does not support renaming, instead the file is copied
        // and the old one is deleted.
        copy($currentpath, $destinationpath);

        // Ensure file exists as a fail-safe.
        if (!is_readable($destinationpath)) {
            throw new Exception("Rename (copy and delete) failed because copy operation failed, skipping deletion.");
        }

        $this->delete_file($currentpath);
    }

    /**
     * Does the storage support pre-signed URLs.
     *
     * @return bool
     */
    public function support_presigned_urls() {
        return $this->get_availability() && !empty($this->config) && $this->is_configured($this->config);
    }

    /**
     * Verifies an object is uploaded correctly.
     * In Azure, this is done by checking the md5 hash of the contents.
     * @param string $contenthash
     * @param string $localpath
     * @return bool
     */
    public function verify_object($contenthash, $localpath) {
        // If the object is uploaded to Azure the content will always be correct,
        // because Azure will reject the original upload request if the md5 given during
        // upload does not match.
        // So here we just check the blob exists, and don't actually care about comparing the md5.
        try {
            // Just query the properties to confirm the file does indeed exist.
            $key = $this->get_filepath_from_hash($contenthash);
            $this->api->get_blob_properties_async($key)->wait();
            return true;
        } catch (Throwable $e) {
            return false;
        }
    }

    /**
     * Returns a stream context used to handle file IO
     * @return resource stream resource
     */
    public function get_seekable_stream_context() {
        $context = stream_context_create([
            'azure' => [
                'seekable' => true,
            ],
        ]);
        return $context;
    }

    /**
     * Test permissions by uploading and doing various actions.
     * @param bool $testdelete if should test deletion.
     * @return stdClass containing 'success' and 'messages' values.
     */
    public function test_permissions($testdelete): stdClass {
        $key = 'permissions_check_test';
        $file = Utils::streamFor('test permission file');
        $filemd5 = hex2bin(md5('test permission file'));

        // Try create a file.
        try {
            $this->api->put_blob_async($key, $file, $filemd5)->wait();
        } catch (Throwable $e) {
            return (object) [
                'success' => false,
                'messages' => [get_string('settings:writefailure', 'tool_objectfs') . $e->getMessage() => 'notifyproblem'],
            ];
        }

        // Try read the file that was created.
        try {
            $this->api->get_blob_async($key, $file, $filemd5)->wait();
        } catch (Throwable $e) {
            return (object) [
                'success' => false,
                'messages' => [get_string('settings:permissionreadfailure', 'tool_objectfs') . $e->getMessage() => 'notifyproblem'],
            ];
        }

        // If testing delete, try delete the test file.
        if ($testdelete) {
            try {
                $this->api->delete_blob_async($key)->wait();
            } catch (Throwable $e) {
                return (object) [
                    'success' => false,
                    'messages' => [get_string('settings:deleteerror', 'tool_objectfs') . $e->getMessage() => 'notifyproblem'],
                ];
            }
        }

        return (object) [
            'success' => true,
            'messages' => [get_string('settings:permissioncheckpassed', 'tool_objectfs') => 'notifysuccess'],
        ];
    }

    /**
     * Check if the client configured properly.
     *
     * @param \stdClass $config Client config.
     * @return bool
     */
    public function is_configured($config) {
        if (empty($config->azure_container)) {
            return false;
        }

        if (empty($config->azure_accountname)) {
            return false;
        }

        if (empty($config->azure_sastoken)) {
            return false;
        }

        return true;
    }

    /**
     * Tests connection
     * @return stdClass with 'success' and 'details' values.
     */
    public function test_connection(): stdClass {
        // Try to create a file.
        try {
            $promise = $this->api->put_blob_async('connection_check_test', Utils::streamFor('test contents'), hex2bin(md5('test contents')));
            $promise->wait();
        } catch (Throwable $e) {
            return (object) [
                'success' => false,
                'details' => $e->getMessage(),
            ];
        }

        return (object) [
            'success' => true,
            'details' => '',
        ];
    }

    /**
     * Returns token expiry time
     * @return int
     */
    public function get_token_expiry_time(): int {
        if (empty($this->config->azure_sastoken)) {
            return -1;
        }

        // Return expiry time, or default to 0 if could not parse.
        $time = $this->api->get_token_expiry_time();

        if (is_null($time)) {
            return 0;
        }

        return $time;
    }

    /**
     * Azure settings form with the following elements:
     *
     * Storage account name.
     * Container name.
     * Shared Access Signature.
     *
     * @param admin_settingpage $settings
     * @param object $config
     * @return admin_settingpage
     */
    public function define_client_section($settings, $config) {
        $updatedcallback = function() {
            $this->userdelegationservice->invalidate_cache();
        };

        $settings->add(new \admin_setting_heading(
            'tool_objectfs/azure',
            new \lang_string('settings:azure:header', 'tool_objectfs'),
            ''
        ));

        $setting = new \admin_setting_configtext(
            'tool_objectfs/azure_accountname',
            new \lang_string('settings:azure:accountname', 'tool_objectfs'),
            new \lang_string('settings:azure:accountname_help', 'tool_objectfs'),
            ''
        );
        $setting->set_updatedcallback($updatedcallback);
        $settings->add($setting);

        $setting = new \admin_setting_configtext(
            'tool_objectfs/azure_container',
            new \lang_string('settings:azure:container', 'tool_objectfs'),
            new \lang_string('settings:azure:container_help', 'tool_objectfs'),
            ''
        );
        $setting->set_updatedcallback($updatedcallback);
        $settings->add($setting);

        $setting = new \admin_setting_configpasswordunmask(
            'tool_objectfs/azure_sastoken',
            new \lang_string('settings:azure:sastoken', 'tool_objectfs'),
            new \lang_string('settings:azure:sastoken_help', 'tool_objectfs'),
            ''
        );
        $setting->set_updatedcallback($updatedcallback);
        $settings->add($setting);

        $setting = new \admin_setting_configtext(
            'tool_objectfs/azure_signedurls_manageditentity_clientid',
            new \lang_string('settings:azure:signedurls_manageditentity_clientid', 'tool_objectfs'),
            new \lang_string('settings:azure:signedurls_manageditentity_clientid_help', 'tool_objectfs'),
            '',
        );
        $setting->set_updatedcallback($updatedcallback);
        $settings->add($setting);

        return $settings;
    }

}

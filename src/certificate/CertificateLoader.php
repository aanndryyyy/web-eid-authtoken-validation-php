<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\certificate;

use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateDecodingException;
use phpseclib4\Exception\BaseException;
use web_eid\web_eid_authtoken_validation_php\util\X509Util;
use BadFunctionCallException;

final class CertificateLoader
{

    public function __construct()
    {
        throw new BadFunctionCallException("Utility class");
    }

    /**
     * Loads certificate files from paths into array of OpenSSLCertificate
     * @param string ...$resourceNames array of certificate paths
     * 
     * @return array
     * @throws CertificateDecodingException
     */
    public static function loadCertificatesFromResources(string ...$resourceNames): array
    {
        $caCertificates = [];
        foreach ($resourceNames as $resourceName) {
            try {
                $cert = X509Util::load(file_get_contents($resourceName));
            } catch (BaseException) {
                throw new CertificateDecodingException($resourceName);
            }
            array_push($caCertificates, $cert);
        }
        return $caCertificates;
    }
}

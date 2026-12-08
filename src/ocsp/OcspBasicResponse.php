<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\ocsp;

use DateTime;
use phpseclib4\File\ASN1;
use web_eid\web_eid_authtoken_validation_php\ocsp\exceptions\OcspCertificateException;
use web_eid\web_eid_authtoken_validation_php\ocsp\maps\OcspBasicResponseMap;
use web_eid\web_eid_authtoken_validation_php\util\AsnUtil;
use web_eid\web_eid_authtoken_validation_php\util\X509Util;

class OcspBasicResponse
{
    private array $ocspBasicResponse = [];

    public function __construct(array $ocspBasicResponse)
    {
        $this->ocspBasicResponse = $ocspBasicResponse;
    }

    public function getResponses(): array
    {
        return $this->ocspBasicResponse["tbsResponseData"]["responses"];
    }

    /**
     * @copyright 2022 Petr Muzikant pmuzikant@email.cz
     */
    public function getCertificates(): array
    {
        $certificatesArr = [];
        if (isset($this->ocspBasicResponse["certs"])) {
            foreach ($this->ocspBasicResponse["certs"] as $cert) {
                $certificatesArr[] = X509Util::load($cert);
            }
        }

        return $certificatesArr;
    }

    public function getSignature(): string
    {
        $signature = $this->ocspBasicResponse["signature"];
        return pack("c*", ...array_slice(unpack("c*", $signature), 1));
    }

    public function getProducedAt(): DateTime
    {
        return new DateTime(
            $this->ocspBasicResponse["tbsResponseData"]["producedAt"]
        );
    }

    public function getThisUpdate(): DateTime
    {
        return new DateTime($this->getResponses()[0]["thisUpdate"]);
    }

    public function getNextUpdate(): ?DateTime
    {
        if (isset($this->getResponses()[0]["nextUpdate"])) {
            return new DateTime($this->getResponses()[0]["nextUpdate"]);
        }
        return null;
    }

    /**
     * @copyright 2022 Petr Muzikant pmuzikant@email.cz
     */
    public function getSignatureAlgorithm(): string
    {
        $algorithm = strtolower(
            $this->ocspBasicResponse["signatureAlgorithm"]["algorithm"]
        );

        if (false !== ($pos = strpos($algorithm, "sha3-"))) {
            return substr($algorithm, $pos, 8);
        }
        if (false !== ($pos = strpos($algorithm, "sha"))) {
            return substr($algorithm, $pos, 6);
        }

        throw new OcspCertificateException(
            "Signature algorithm " . $algorithm . " not implemented"
        );
    }

    public function getNonceExtension(): ?string
    {
        return AsnUtil::decodeNonceExtension($this->ocspBasicResponse["tbsResponseData"]["responseExtensions"]);
    }

    public function getCertID(): array
    {
        $certStatusResponse = $this->getResponses()[0];
        // Translate algorithm name to OID for correct equality check
        $certStatusResponse["certID"]["hashAlgorithm"][
            "algorithm"
        ] = ASN1::getOIDFromName(
            $certStatusResponse["certID"]["hashAlgorithm"]["algorithm"]
        );
        return $certStatusResponse["certID"];
    }

    public function getEncodedResponseData(): string
    {
        return ASN1::encodeDER(
            $this->ocspBasicResponse["tbsResponseData"],
            OcspBasicResponseMap::MAP["children"]["tbsResponseData"]
        );
    }
}

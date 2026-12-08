<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\ocsp;

use phpseclib4\Exception\BaseException;
use phpseclib4\File\ASN1;
use UnexpectedValueException;
use web_eid\web_eid_authtoken_validation_php\util\AsnUtil;
use web_eid\web_eid_authtoken_validation_php\ocsp\exceptions\OcspResponseDecodeException;
use web_eid\web_eid_authtoken_validation_php\ocsp\exceptions\OcspVerifyFailedException;
use web_eid\web_eid_authtoken_validation_php\ocsp\maps\OcspBasicResponseMap;
use web_eid\web_eid_authtoken_validation_php\ocsp\maps\OcspResponseMap;

class OcspResponse
{
    private array $ocspResponse = [];
    private string $revokeReason = "";

    public function __construct(string $encodedBER)
    {
        $decoded = self::getDecoded($encodedBER);

        try {
            $this->ocspResponse = AsnUtil::toPlainValue(ASN1::map($decoded, OcspResponseMap::MAP), OcspResponseMap::MAP);
        } catch (BaseException) {
            throw new OcspResponseDecodeException();
        }

        if (isset($this->ocspResponse["responseBytes"]["response"])) {
            $this->ocspResponse["responseBytes"]["response"] = self::decodeBasicResponse(
                $this->ocspResponse["responseBytes"]["response"]
            );
        }
    }

    /**
     * The responder certificates are kept DER-encoded, see OcspBasicResponse::getCertificates().
     */
    private static function decodeBasicResponse(string $encoded): array
    {
        $decoded = self::getDecoded($encoded);
        try {
            $basicResponse = ASN1::map($decoded, OcspBasicResponseMap::MAP);
            $result = [];
            foreach ($basicResponse->keys() as $key) {
                if ($key === "certs") {
                    $result[$key] = [];
                    foreach ($basicResponse[$key] as $certificate) {
                        $result[$key][] = $certificate->getEncoded();
                    }
                } else {
                    $result[$key] = AsnUtil::toPlainValue($basicResponse[$key], OcspBasicResponseMap::MAP["children"][$key]);
                }
            }
            return $result;
        } catch (BaseException) {
            throw new OcspResponseDecodeException();
        }
    }

    public function getResponse(): array
    {
        return $this->ocspResponse;
    }

    public function getBasicResponse(): OcspBasicResponse
    {
        if (
            Ocsp::ID_PKIX_OCSP_BASIC_STRING !=
            $this->ocspResponse["responseBytes"]["responseType"]
        ) {
            throw new UnexpectedValueException(
                'responseType is not "id-pkix-ocsp-basic" but is ' .
                    $this->ocspResponse["responseBytes"]["responseType"]
            );
        }

        if (!$this->ocspResponse["responseBytes"]["response"]) {
            throw new UnexpectedValueException(
                "Could not decode OcspResponse->responseBytes->response"
            );
        }

        return new OcspBasicResponse(
            $this->ocspResponse["responseBytes"]["response"]
        );
    }

    public function getStatus(): string
    {
        return $this->ocspResponse["responseStatus"];
    }

    public function getRevokeReason(): string
    {
        return $this->revokeReason;
    }

    public function isRevoked()
    {
        $basicResponse = $this->getBasicResponse();
        $this->validateResponse($basicResponse);

        if (isset($basicResponse->getResponses()[0]["certStatus"]["good"])) {
            return false;
        }
        if (isset($basicResponse->getResponses()[0]["certStatus"]["revoked"])) {
            $revokedStatus = $basicResponse->getResponses()[0]["certStatus"][
                "revoked"
            ];
            // Check revoke reason
            if (isset($revokedStatus["revokedReason"])) {
                $this->revokeReason = $revokedStatus["revokedReason"];
            }
            return true;
        }
        return null;
    }

    public function validateSignature(): void
    {
        $basicResponse = $this->getBasicResponse();
        $this->validateResponse($basicResponse);

        $responderCert = $basicResponse->getCertificates()[0];
        // get public key from responder certificate in order to verify signature on response
        $publicKey = $responderCert
            ->getPublicKey()
            ->withHash($basicResponse->getSignatureAlgorithm());
        // verify response data
        $encodedTbsResponseData = $basicResponse->getEncodedResponseData();
        $signature = $basicResponse->getSignature();

        if (!$publicKey->verify($encodedTbsResponseData, $signature)) {
            throw new OcspVerifyFailedException(
                "OCSP response signature is not valid"
            );
        }
    }

    public function validateCertificateId(array $requestCertificateId): void
    {
        $basicResponse = $this->getBasicResponse();
        if ($requestCertificateId != $basicResponse->getCertID()) {
            throw new OcspVerifyFailedException(
                "OCSP responded with certificate ID that differs from the requested ID"
            );
        }
    }

    private function validateResponse(OcspBasicResponse $basicResponse): void
    {
        // Must be one response
        if (count($basicResponse->getResponses()) != 1) {
            throw new OcspVerifyFailedException(
                "OCSP response must contain one response, received " .
                    count($basicResponse->getResponses()) .
                    " responses instead"
            );
        }

        // At least on cert must exist in responder
        if (count($basicResponse->getCertificates()) < 1) {
            throw new OcspVerifyFailedException(
                "OCSP response must contain the responder certificate, but none was provided"
            );
        }
    }

    private static function getDecoded(string $encodedBER) {
        try {
            return ASN1::decodeBER($encodedBER);
        } catch (BaseException) {
            throw new OcspResponseDecodeException();
        }
    }
}

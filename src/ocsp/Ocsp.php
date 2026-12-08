<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\ocsp;

use phpseclib4\Exception\BaseException;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Maps\Certificate;
use phpseclib4\File\ASN1\Maps\Name;
use phpseclib4\File\X509;
use web_eid\web_eid_authtoken_validation_php\ocsp\exceptions\OcspCertificateException;
use web_eid\web_eid_authtoken_validation_php\util\AsnUtil;
use web_eid\web_eid_authtoken_validation_php\util\HashAlgorithm;

class Ocsp
{
    /**
     * The media type (Content-Type header) to be used when sending the request to the OCSP Responder URL.
     *
     * @var string
     */
    const OCSP_REQUEST_MEDIATYPE = "application/ocsp-request";

    /**
     * The media type (Content-Type header) that should be included in responses from the OCSP Responder URL.
     *
     * @var string
     */
    const OCSP_RESPONSE_MEDIATYPE = "application/ocsp-response";

    /**
     * Response type for a basic OCSP responder
     *
     * @var string
     */
    public const ID_PKIX_OCSP_BASIC_STRING = "id-pkix-ocsp-basic";

    /**
     * Generates certificate ID with subject and issuer certificates
     *
     * @param X509 certificate - subject certificate
     * @param X509 issuerCertificate - issuer certificate
     * @return array
     * @throws OcspCertificateException when the subject or issuer certificates don't have required data
     */
    public function generateCertificateId(
        X509 $certificate,
        X509 $issuerCertificate,
        HashAlgorithm $hashAlgorithm = HashAlgorithm::SHA1
    ): array {
        AsnUtil::loadOIDs();

        $certificateId = [
            "hashAlgorithm" => [],
            "issuerNameHash" => "",
            "issuerKeyHash" => "",
            "serialNumber" => [],
        ];

        try {
            $serialNumber = $certificate["tbsCertificate"]["serialNumber"];
        } catch (BaseException) {
            $serialNumber = null;
        }
        if (!isset($serialNumber)) {
            // Serial number of subject certificate does not exist
            throw new OcspCertificateException(
                "Serial number of subject certificate does not exist"
            );
        }

        $certificateId["serialNumber"] = AsnUtil::toPlainValue($serialNumber);

        // issuer name
        try {
            $issuer = $issuerCertificate["tbsCertificate"]["subject"];
        } catch (BaseException) {
            $issuer = null;
        }
        if (!isset($issuer)) {
            // Serial number of issuer certificate does not exist
            throw new OcspCertificateException(
                "Serial number of issuer certificate does not exist"
            );
        }

        $issuerEncoded = ASN1::encodeDER($issuer, Name::MAP);
        $certificateId["issuerNameHash"] = hash($hashAlgorithm->value, $issuerEncoded, true);

        // issuer public key, hashed as encoded in the certificate rather than as re-serialised by phpseclib
        try {
            $publicKey = ASN1::map(ASN1::decodeBER($issuerCertificate->getEncoded()), Certificate::MAP)[
                "tbsCertificate"
            ]["subjectPublicKeyInfo"]->getEncoded();
        } catch (BaseException) {
            $publicKey = null;
        }
        if (!isset($publicKey)) {
            // SubjectPublicKey of issuer certificate does not exist
            throw new OcspCertificateException(
                "SubjectPublicKey of issuer certificate does not exist"
            );
        }

        $certificateId["issuerKeyHash"] = hash(
            $hashAlgorithm->value,
            AsnUtil::extractKeyData($publicKey),
            true
        );

        $certificateId["hashAlgorithm"]["algorithm"] = ASN1::getOIDFromName("id-" . $hashAlgorithm->value);

        return $certificateId;
    }
}

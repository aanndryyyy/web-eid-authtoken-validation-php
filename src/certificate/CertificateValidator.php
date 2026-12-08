<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\certificate;

use phpseclib4\File\X509;
use web_eid\web_eid_authtoken_validation_php\util\TrustedCertificates;
use BadFunctionCallException;
use DateTime;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateExpiredException;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateNotYetValidException;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateNotTrustedException;
use web_eid\web_eid_authtoken_validation_php\util\DefaultClock;
use web_eid\web_eid_authtoken_validation_php\util\X509Util;

final class CertificateValidator
{

    public function __construct()
    {
        throw new BadFunctionCallException("Utility class");
    }

    /**
     * @copyright 2022 Petr Muzikant pmuzikant@email.cz
     */
    public static function certificateIsValidOnDate(X509 $subjectCertificate, DateTime $date, string $subject): void
    {
        if ($date < X509Util::getNotBefore($subjectCertificate)) {
            throw new CertificateNotYetValidException($subject);
        }

        if ($date > X509Util::getNotAfter($subjectCertificate)) {
            throw new CertificateExpiredException($subject);
        }
    }

    /**
     * @copyright 2022 Petr Muzikant pmuzikant@email.cz
     */
    public static function validateIsValidAndSignedByTrustedCA(
        X509 $certificate,
        TrustedCertificates $trustedCertificates,
    ): X509
    {
        $now = DefaultClock::getInstance()->now();
        self::certificateIsValidOnDate($certificate, $now, "User");

        $trustedCACert = self::findTrustedIssuer($certificate, $trustedCertificates);
        if (is_null($trustedCACert)) {
            throw new CertificateNotTrustedException($certificate);
        }

        // Verify that the trusted CA cert is presently valid before returning the result.
        self::certificateIsValidOnDate($trustedCACert, $now, "Trusted CA");
        return $trustedCACert;
    }

    /**
     * phpseclib keeps its CA store and validation date in static state, so they are swapped in only for this
     * check and restored afterwards. Validity dates are checked by the caller against the configured clock.
     */
    private static function findTrustedIssuer(X509 $certificate, TrustedCertificates $trustedCertificates): ?X509
    {
        $previousCAs = X509::getCAs();
        $previousTargetValidationDate = X509::getTargetValidationDate();

        X509::clearCAStore();
        try {
            $trusted = [];
            foreach ($trustedCertificates->getCertificates() as $trustedCertificate) {
                X509::addCA($trustedCertificate);
                $trusted[] = $trustedCertificate;
            }
            $caStore = X509::getCAs();
            X509::setTargetValidationDate(null);

            if (!$certificate->validateSignature()) {
                return null;
            }

            $chain = $certificate->getValidationChain();
            $issuer = $chain[count($chain) - 2];
            $index = array_search($issuer, $caStore, true);
            return $index === false ? $issuer : $trusted[$index];
        } finally {
            X509::clearCAStore();
            foreach ($previousCAs as $ca) {
                X509::addCA($ca);
            }
            X509::setTargetValidationDate($previousTargetValidationDate);
        }
    }

    public static function buildTrustFromCertificates(array $certificates): TrustedCertificates
    {
        return new TrustedCertificates($certificates);
    }
}

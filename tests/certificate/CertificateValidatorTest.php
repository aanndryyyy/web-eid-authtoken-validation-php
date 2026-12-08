<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

namespace web_eid\web_eid_authtoken_validation_php\certificate;

use DateTime;
use phpseclib4\File\X509;
use web_eid\web_eid_authtoken_validation_php\testutil\Certificates;
use web_eid\web_eid_authtoken_validation_php\testutil\Dates;
use web_eid\web_eid_authtoken_validation_php\util\TrustedCertificates;
use PHPUnit\Framework\TestCase;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateExpiredException;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateNotTrustedException;
use web_eid\web_eid_authtoken_validation_php\exceptions\CertificateNotYetValidException;

class CertificateValidatorTest extends TestCase
{

    protected function tearDown(): void
    {
        Dates::resetMockedCertificateValidatorDate();
    }

    public function testWhenCertificateDateValid(): void
    {
        $cert = Certificates::getJaakKristjanEsteid2018Cert();
        $this->assertNull(CertificateValidator::certificateIsValidOnDate($cert, new DateTime("20.01.2022 16:00:00"), "User"));
    }

    public function testWhenCertificateNotValidYet(): void
    {
        $this->expectException(CertificateNotYetValidException::class);
        $this->expectExceptionMessage("User certificate is not yet valid");

        $cert = Certificates::getJaakKristjanEsteid2018Cert();
        $this->assertNull(CertificateValidator::certificateIsValidOnDate($cert, new DateTime("20.01.2000 16:00:00"), "User"));
    }

    public function testWhenCertificateExpired(): void
    {
        $this->expectException(CertificateExpiredException::class);
        $this->expectExceptionMessage("User certificate has expired");

        $cert = Certificates::getJaakKristjanEsteid2018Cert();
        $this->assertNull(CertificateValidator::certificateIsValidOnDate($cert, new DateTime("20.01.2050 16:00:00"), "User"));
    }

    public function testWhenCertSignedByDirectIssuerThenReturnsIssuerCert(): void
    {
        Dates::setMockedCertificateValidatorDate(new DateTime("2022-01-20 16:00:00"));

        $issuerCA = Certificates::getTestEsteid2018CA();

        $result = CertificateValidator::validateIsValidAndSignedByTrustedCA(
            $this->freshJaakKristjanCert(),
            new TrustedCertificates([$issuerCA])
        );

        $this->assertEquals(
            $issuerCA->getEncoded(),
            $result->getEncoded()
        );
    }

    public function testWhenCertWithThreeLevelChainThenReturnsIssuerNotRootCert(): void
    {
        Dates::setMockedCertificateValidatorDate(new DateTime("2022-01-20 16:00:00"));

        $issuerCA = Certificates::getTestEsteid2018CA();
        $rootCA = Certificates::getTestEsteid2018CAGov();

        $result = CertificateValidator::validateIsValidAndSignedByTrustedCA(
            $this->freshJaakKristjanCert(),
            new TrustedCertificates([$issuerCA, $rootCA])
        );

        // The intermediate issuing CA must be returned, not the root CA
        $this->assertEquals(
            $issuerCA->getEncoded(),
            $result->getEncoded()
        );
        $this->assertNotEquals(
            $rootCA->getEncoded(),
            $result->getEncoded()
        );
    }

    public function testWhenCertNotTrustedThenThrows(): void
    {
        Dates::setMockedCertificateValidatorDate(new DateTime("2022-01-20 16:00:00"));

        $this->expectException(CertificateNotTrustedException::class);

        CertificateValidator::validateIsValidAndSignedByTrustedCA(
            $this->freshJaakKristjanCert(),
            new TrustedCertificates([Certificates::getTestEsteid2015CA()])
        );
    }

    private function freshJaakKristjanCert(): X509
    {
        // Load a fresh instance so that issuer state from previous tests does not carry over
        $template = Certificates::getJaakKristjanEsteid2018Cert();
        return X509::load($template->getEncoded());
    }
}

<?php
// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace web_eid\web_eid_authtoken_validation_php\util;

use BadFunctionCallException;
use DateTimeInterface;
use phpseclib4\File\ASN1;
use phpseclib4\File\ASN1\Constructed;
use phpseclib4\File\ASN1\Element;
use phpseclib4\File\ASN1\Types\BaseString;
use phpseclib4\File\ASN1\Types\Choice;
use phpseclib4\File\X509;

final class X509Util
{
    public function __construct()
    {
        throw new BadFunctionCallException("Utility class");
    }

    /**
     * Loads a certificate and checks that all of it can be decoded, so that malformed content fails here and
     * not on first access. The full decode runs on a separate instance because X509::toArray() can change
     * the encoding of the instance it is called on, which then fails signature validation.
     *
     * @throws \phpseclib4\Exception\BaseException when the certificate cannot be decoded
     */
    public static function load(string $certificate): X509
    {
        X509::load($certificate)->toArray();
        return X509::load($certificate);
    }

    /**
     * phpseclib decodes some nested extension values (e.g. user notices in certificate policies) lazily with
     * cache invalidation on, which makes the certificate re-encode differently and fail signature validation.
     * Converting with invalidation off keeps the certificate's original encoding.
     */
    public static function getExtension(X509 $certificate, string $name): mixed
    {
        $extension = $certificate->getExtension($name);
        if (!isset($extension)) {
            return null;
        }

        $invalidationWasEnabled = ASN1::invalidateCache();
        ASN1::disableCacheInvalidation();
        try {
            return AsnUtil::toPlainValue($extension["extnValue"]);
        } finally {
            if ($invalidationWasEnabled) {
                ASN1::enableCacheInvalidation();
            }
        }
    }

    public static function getSubjectDN(X509 $certificate): string
    {
        return self::formatDN($certificate["tbsCertificate"]["subject"]);
    }

    public static function getIssuerDN(X509 $certificate): string
    {
        return self::formatDN($certificate["tbsCertificate"]["issuer"]);
    }

    /**
     * @return string[]
     */
    public static function getSubjectDNProps(X509 $certificate, string $propName): array
    {
        return array_map(fn ($value) => self::attributeValueToString($value), $certificate->getSubjectDNProps($propName));
    }

    public static function getNotBefore(X509 $certificate): DateTimeInterface
    {
        return self::getTime($certificate["tbsCertificate"]["validity"]["notBefore"]);
    }

    public static function getNotAfter(X509 $certificate): DateTimeInterface
    {
        return self::getTime($certificate["tbsCertificate"]["validity"]["notAfter"]);
    }

    private static function getTime(Choice|array $time): DateTimeInterface
    {
        return $time["generalTime"] ?? $time["utcTime"];
    }

    /**
     * Formats a distinguished name like phpseclib 3 did with X509::DN_STRING, e.g.
     * "C=EE, O=SK ID Solutions AS/organizationIdentifier=NTREE-10747013, CN=TEST of ESTEID2018".
     */
    private static function formatDN(Choice|array $dn): string
    {
        $output = "";
        foreach ($dn["rdnSequence"] as $rdn) {
            $type = (string) $rdn[0]["type"];
            $delimiter = ", ";
            switch ($type) {
                case "id-at-countryName":
                    $description = "C";
                    break;
                case "id-at-stateOrProvinceName":
                    $description = "ST";
                    break;
                case "id-at-organizationName":
                    $description = "O";
                    break;
                case "id-at-organizationalUnitName":
                    $description = "OU";
                    break;
                case "id-at-commonName":
                    $description = "CN";
                    break;
                case "id-at-localityName":
                    $description = "L";
                    break;
                case "id-at-surname":
                    $description = "SN";
                    break;
                case "id-at-uniqueIdentifier":
                    $delimiter = "/";
                    $description = "x500UniqueIdentifier";
                    break;
                case "id-at-postalAddress":
                    $delimiter = "/";
                    $description = "postalAddress";
                    break;
                default:
                    $delimiter = "/";
                    $description = preg_replace('#.+-([^-]+)$#', '$1', $type);
            }

            if ($output !== "") {
                $output .= $delimiter;
            }

            $value = $rdn[0]["value"];
            if ($value instanceof Element || $value instanceof Constructed) {
                $value = strtoupper(preg_replace_callback(
                    '#[^\x20-\x7E]#',
                    fn ($x) => '\x' . bin2hex($x[0]),
                    $value instanceof Element ? $value->value : $value->getEncoded()
                ));
            } else {
                $value = self::attributeValueToString($value);
            }
            $output .= $description . "=" . $value;
        }
        return $output;
    }

    private static function attributeValueToString(mixed $value): string
    {
        if ($value instanceof Choice) {
            $value = $value->value;
        }
        if ($value instanceof BaseString) {
            return $value->isConvertable() ? $value->toUTF8String()->value : $value->value;
        }
        if ($value instanceof Element) {
            return $value->value;
        }
        if ($value instanceof Constructed) {
            return $value->getEncoded();
        }
        return ASN1::convertToPrimitive($value) ?? "";
    }
}

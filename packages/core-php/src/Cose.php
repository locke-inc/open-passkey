<?php

declare(strict_types=1);

namespace OpenPasskey;

class Cose
{
    public const ALG_ES256 = -7;
    public const ALG_ES384 = -35;
    public const ALG_RS256 = -257;
    // Private-use, not assigned by IANA.
    public const ALG_EXPERIMENTAL_SLHDSA_SHA2_128S = -65537;
    public const ALG_MLDSA65 = -49;
    public const ALG_MLDSA87 = -50;
    public const ALG_EXPERIMENTAL_MLDSA87_ES384 = -65538;
    public const ALG_COMPOSITE_MLDSA65_ES256 = -52;

    public const KTY_EC2 = 2;
    public const KTY_MLDSA = 7;
    public const KTY_COMPOSITE = 9;

    public static function validateRegistrationKey(string $data, bool $experimentalSlhDsa = false): void
    {
        self::validatePublicKey($data, null, $experimentalSlhDsa);
        $key = CborDecoder::decode($data);
        $expected = match ($key[3]) {
            -65538 => hex2bin('a30107033a0001000120590a81') . $key[-1],
            -65537 => hex2bin('a30107033a00010000205820') . $key[-1],
            -35 => hex2bin('a501020338222002215830') . $key[-2] . hex2bin('225830') . $key[-3],
            -257 => hex2bin('a401030339010020') . self::canonicalBytes($key[-1]) . hex2bin('21') . self::canonicalBytes($key[-2]),
            -50 => hex2bin('a3010703383120590a20') . $key[-1],
            -49 => hex2bin('a30107033830205907a0') . $key[-1],
            default => hex2bin('a5010203262001215820') . $key[-2] . hex2bin('225820') . $key[-3],
        };
        if ($data !== $expected) {
            throw new WebAuthnException('unsupported_cose_algorithm');
        }
    }

    /** Legacy selection must be backed by audited stored credential provenance. */
    public static function validatePublicKey(string $data, ?string $legacyCredentialFormat = null, bool $experimentalSlhDsa = false): void
    {
        $key = CborDecoder::decode($data);
        $kty = $key[1] ?? null;
        $alg = $key[3] ?? null;
        $pub = $key[-1] ?? null;
        $valid = false;
        if ($legacyCredentialFormat !== null) {
            $profile = match ($legacyCredentialFormat) {
                'open-passkey-mldsa65-v0' => [8, -49, 1952],
                'open-passkey-composite-v0' => [9, -52, 2017],
                default => null,
            };
            $valid = $profile !== null && [$kty, $alg] === array_slice($profile, 0, 2)
                && is_string($pub) && strlen($pub) === $profile[2] && !array_key_exists(-2, $key);
        } elseif ([$kty, $alg] === [7, -65538]) {
            $valid = is_string($pub) && strlen($pub) === 2689 && $pub[2592] === "\x04" && !array_key_exists(-2, $key);
            if ($valid) $valid = openssl_pkey_get_public(ES384::rawToPem(substr($pub,2593,48),substr($pub,2641,48))) !== false;
        } elseif ($experimentalSlhDsa && [$kty, $alg] === [7, -65537]) {
            $valid = is_string($pub) && strlen($pub) === 32 && !array_key_exists(-2, $key);
        } elseif ([$kty, $alg, $pub] === [2, -35, 2]) {
            $valid = is_string($key[-2] ?? null) && strlen($key[-2]) === 48 && is_string($key[-3] ?? null) && strlen($key[-3]) === 48 && !array_key_exists(-4, $key);
            if ($valid) $valid = openssl_pkey_get_public(ES384::rawToPem($key[-2], $key[-3])) !== false;
        } elseif ([$kty, $alg] === [3, -257]) {
            $valid = self::validRsa($key);
        } elseif ([$kty, $alg] === [7, -50]) {
            $valid = is_string($pub) && strlen($pub) === self::MLDSA87_PUB_KEY_SIZE && !array_key_exists(-2, $key);
        } elseif ([$kty, $alg] === [7, -49]) {
            $valid = is_string($pub) && strlen($pub) === 1952 && !array_key_exists(-2, $key);
        } elseif ([$kty, $alg, $pub] === [2, -7, 1]) {
            $valid = is_string($key[-2] ?? null) && strlen($key[-2]) === 32
                && is_string($key[-3] ?? null) && strlen($key[-3]) === 32 && !array_key_exists(-4, $key);
        }
        if (!$valid) {
            throw new WebAuthnException('unsupported_cose_algorithm');
        }
    }

    private static function canonicalBytes(string $bytes): string {
        $n = strlen($bytes);
        return ($n < 24 ? chr(0x40 + $n) : ($n <= 255 ? "\x58" . chr($n) : "\x59" . pack('n', $n))) . $bytes;
    }
    private static function validRsa(array $key): bool {
        $n = $key[-1] ?? null; $e = $key[-2] ?? null;
        if (!is_string($n) || !is_string($e) || strlen($n) < 256 || strlen($n) > 1024 || $n[0] === "\x00" || strlen($e) < 1 || strlen($e) > 4 || $e[0] === "\x00") return false;
        $bits = (strlen($n)-1)*8 + strlen(decbin(ord($n[0])));
        $exponent = 0; foreach (str_split($e) as $byte) $exponent = ($exponent << 8) | ord($byte);
        foreach ($key as $label => $_) if (is_int($label) && $label <= -3) return false;
        return $bits >= 2048 && $bits <= 8192 && (ord($n[strlen($n)-1]) & 1) === 1 && $exponent >= 3 && $exponent <= 2147483647 && ($exponent & 1) === 1;
    }
    public const MLDSA_PUB_KEY_SIZE = 1952;
    public const MLDSA87_PUB_KEY_SIZE = 2592;
    public const ECDSA_UNCOMPRESSED_SIZE = 65;
}

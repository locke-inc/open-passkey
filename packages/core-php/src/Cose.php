<?php

declare(strict_types=1);

namespace OpenPasskey;

class Cose
{
    public const ALG_ES256 = -7;
    public const ALG_MLDSA65 = -49;
    public const ALG_MLDSA87 = -50;
    public const ALG_COMPOSITE_MLDSA65_ES256 = -52;

    public const KTY_EC2 = 2;
    public const KTY_MLDSA = 7;
    public const KTY_COMPOSITE = 9;

    public static function validateRegistrationKey(string $data): void
    {
        self::validatePublicKey($data);
        $key = CborDecoder::decode($data);
        $expected = match ($key[3]) {
            -50 => hex2bin('a3010703383120590a20') . $key[-1],
            -49 => hex2bin('a30107033830205907a0') . $key[-1],
            default => hex2bin('a5010203262001215820') . $key[-2] . hex2bin('225820') . $key[-3],
        };
        if ($data !== $expected) {
            throw new WebAuthnException('unsupported_cose_algorithm');
        }
    }

    /** Legacy selection must be backed by audited stored credential provenance. */
    public static function validatePublicKey(string $data, ?string $legacyCredentialFormat = null): void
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

    public const MLDSA_PUB_KEY_SIZE = 1952;
    public const MLDSA87_PUB_KEY_SIZE = 2592;
    public const ECDSA_UNCOMPRESSED_SIZE = 65;
}

<?php
declare(strict_types=1);

namespace OpenPasskey\Tests;

use OpenPasskey\AuthData;
use OpenPasskey\Base64Url;
use OpenPasskey\WebAuthn;
use OpenPasskey\WebAuthnException;
use PHPUnit\Framework\TestCase;

final class AuthDataExtensionsTest extends TestCase
{
    private function fixture(): array
    {
        $file = json_decode(file_get_contents(__DIR__ . '/../../../spec/vectors/registration.json'), true);
        $vector = $file['vectors'][0];
        $key = Base64Url::decode($vector['expected']['publicKeyCose']);
        $prefix = hash('sha256', 'example.com', true) . "\xc1\0\0\0\0" . str_repeat("\0", 16) . "\0\1\1";
        return [$vector, $key, $prefix];
    }

    public function testRegistrationSeparatesCanonicalKeyFromExtensions(): void
    {
        [$vector, $key, $prefix] = $this->fixture();
        // A signed hmac-secret extension is a distinct CBOR map following COSE.
        $auth = $prefix . $key . "\xa1\x6bhmac-secret\xf5";
        $parsed = AuthData::parse($auth, true);
        self::assertSame($key, $parsed->credentialKey);
        $att = "\xa3\x63fmt\x64none\x68authData\x58" . chr(strlen($auth)) . $auth . "\x67attStmt\xa0";
        $input = $vector['input'];
        $result = WebAuthn::verifyRegistration(
            rpId: $input['rpId'], expectedChallenge: $input['expectedChallenge'], expectedOrigin: $input['expectedOrigin'],
            clientDataJSON: $input['credential']['response']['clientDataJSON'], attestationObject: Base64Url::encode($att),
        );
        self::assertSame(Base64Url::encode($key), $result->publicKeyCose);
    }

    public function testRejectsMissingNonMapOrTrailingExtensions(): void
    {
        [, $key, $prefix] = $this->fixture();
        foreach (['', "\x01", "\xa0\0"] as $extension) {
            try {
                AuthData::parse($prefix . $key . $extension, true);
                self::fail('Accepted invalid signed extension data');
            } catch (WebAuthnException $error) {
                self::assertSame('authenticator_data_trailing_bytes', $error->getErrorCode());
            }
        }
        $prefix[32] = "\x41";
        $this->expectException(WebAuthnException::class);
        AuthData::parse($prefix . $key . "\xa0", true);
    }
}

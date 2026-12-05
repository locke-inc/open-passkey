<?php

declare(strict_types=1);

namespace OpenPasskey\Server\Tests;

use OpenPasskey\Server\MemoryChallengeStore;
use OpenPasskey\Server\MemoryCredentialStore;
use OpenPasskey\Server\PasskeyError;
use OpenPasskey\Server\StoredCredential;
use PHPUnit\Framework\TestCase;

class StoreTest extends TestCase
{
    public function testRegistrationOffersStandardPqAlgorithmsBeforeClassicalFallback(): void
    {
        $config = new \OpenPasskey\Server\PasskeyConfig('example.com', 'Example', 'https://example.com');
        $handler = new \OpenPasskey\Server\PasskeyHandler($config);
        $options = $handler->beginRegistration('new-user', 'bob');
        $this->assertSame([-65538, -50, -35, -257, -7], array_column($options['pubKeyCredParams'], 'alg'));
        $this->assertSame(['public-key', 'public-key', 'public-key', 'public-key', 'public-key'], array_column($options['pubKeyCredParams'], 'type'));
    }

    public function testExperimentalSlhPolicyIsServerOwnedForBothCeremonies(): void
    {
        $vectors = __DIR__ . '/../../../spec/vectors/';
        $registration = json_decode(file_get_contents($vectors . 'slhdsa128s_registration.json'), true)['vectors'][0]['input'];
        $authentication = json_decode(file_get_contents($vectors . 'slhdsa128s_authentication.json'), true)['vectors'][0]['input'];
        foreach ([false, true] as $enabled) {
            $config = new \OpenPasskey\Server\PasskeyConfig('example.com', 'Example', 'https://example.com', experimentalSlhDsa: $enabled);
            $handler = new \OpenPasskey\Server\PasskeyHandler($config);
            $options = $handler->beginRegistration('owner', 'reader');
            $this->assertSame($enabled ? [-65538, -50,-65537,-35,-257,-7] : [-65538, -50,-35,-257,-7], array_column($options['pubKeyCredParams'], 'alg'));
            $credential = $registration['credential'];
            $credential['experimentalSlhDsa'] = true;
            $credential['response']['experimentalSlhDsa'] = true;
            $config->challengeStore->store('owner', json_encode(['challenge'=>$registration['expectedChallenge'], 'prfSalt'=>'AA']), 300);
            try {
                $result = $handler->finishRegistration('owner', $credential);
                $this->assertTrue($enabled, 'Client input enabled experimental registration');
                $this->assertTrue($result['registered']);
            } catch (PasskeyError $e) {
                $this->assertFalse($enabled, $e->getMessage());
            }
            $config->credentialStore->store(new StoredCredential(
                \OpenPasskey\Base64Url::decode($authentication['credential']['id']),
                \OpenPasskey\Base64Url::decode($authentication['storedPublicKeyCose']), 0, 'owner'));
            $config->challengeStore->store('owner', $authentication['expectedChallenge'], 300);
            $credential = $authentication['credential']; $credential['experimentalSlhDsa'] = true;
            try {
                $result = $handler->finishAuthentication('owner', $credential);
                $this->assertTrue($enabled, 'Client input enabled experimental authentication');
                $this->assertTrue($result['authenticated']);
            } catch (PasskeyError $e) {
                $this->assertFalse($enabled, $e->getMessage());
            }
        }
    }

    public function testChallengeStoreAndConsume(): void
    {
        $store = new MemoryChallengeStore();
        $store->store('user1', 'challenge123', 300.0);

        $this->assertSame('challenge123', $store->consume('user1'));
    }

    public function testChallengeConsumeDeletesEntry(): void
    {
        $store = new MemoryChallengeStore();
        $store->store('user1', 'challenge123', 300.0);
        $store->consume('user1');

        $this->expectException(PasskeyError::class);
        $store->consume('user1');
    }

    public function testChallengeConsumeNotFound(): void
    {
        $store = new MemoryChallengeStore();

        $this->expectException(PasskeyError::class);
        $store->consume('nonexistent');
    }

    public function testChallengeConsumeExpired(): void
    {
        $store = new MemoryChallengeStore();
        $store->store('user1', 'challenge123', 0.0);

        usleep(10_000);

        $this->expectException(PasskeyError::class);
        $store->consume('user1');
    }

    public function testCredentialStoreAndGet(): void
    {
        $store = new MemoryCredentialStore();
        $cred = new StoredCredential('cred1', 'key1', 0, 'alice');

        $store->store($cred);
        $retrieved = $store->get('cred1');

        $this->assertSame('cred1', $retrieved->credentialId);
        $this->assertSame('alice', $retrieved->userId);
    }

    public function testCredentialGetNotFound(): void
    {
        $store = new MemoryCredentialStore();

        $this->expectException(PasskeyError::class);
        $store->get('nonexistent');
    }

    public function testCredentialGetByUser(): void
    {
        $store = new MemoryCredentialStore();
        $store->store(new StoredCredential('cred1', 'key1', 0, 'alice'));
        $store->store(new StoredCredential('cred2', 'key2', 0, 'bob'));
        $store->store(new StoredCredential('cred3', 'key3', 0, 'alice'));

        $aliceCreds = $store->getByUser('alice');
        $this->assertCount(2, $aliceCreds);

        $bobCreds = $store->getByUser('bob');
        $this->assertCount(1, $bobCreds);

        $this->assertEmpty($store->getByUser('nobody'));
    }

    public function testCredentialUpdate(): void
    {
        $store = new MemoryCredentialStore();
        $cred = new StoredCredential('cred1', 'key1', 0, 'alice');
        $store->store($cred);

        $cred->signCount = 5;
        $store->update($cred);

        $retrieved = $store->get('cred1');
        $this->assertSame(5, $retrieved->signCount);
    }

    public function testCredentialUpdateNotFound(): void
    {
        $store = new MemoryCredentialStore();

        $this->expectException(PasskeyError::class);
        $store->update(new StoredCredential('nope', 'key', 0, 'alice'));
    }

    public function testCredentialDelete(): void
    {
        $store = new MemoryCredentialStore();
        $store->store(new StoredCredential('cred1', 'key1', 0, 'alice'));

        $store->delete('cred1');

        $this->expectException(PasskeyError::class);
        $store->get('cred1');
    }

    public function testCredentialDeleteNotFound(): void
    {
        $store = new MemoryCredentialStore();

        $this->expectException(PasskeyError::class);
        $store->delete('nonexistent');
    }
}

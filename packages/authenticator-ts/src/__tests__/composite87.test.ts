import { describe,it,expect } from 'vitest';
import { createCredential,getAssertion,exportCompositePrivateKey,importCompositePrivateKey } from '../index.js';
import { verifyAuthentication,verifyRegistration } from '../../../core-ts/src/index.js';
const ceremony={userPresent:true,userVerified:true,backupEligible:true,backupState:true};
const challenge=new Uint8Array(32).fill(3),rpId='example.com',origin='https://example.com';
const b64=(v:Uint8Array)=>Buffer.from(v).toString('base64url');
const create=()=>createCredential({rpId,origin,rpName:'Test',userId:new Uint8Array([1]),userName:'test',challenge,algorithms:[-65538,-50,-35,-257,-7],ceremony});
describe('ML-DSA-87-ES384 composite',()=>{
 it('enrolls, exports, imports and verifies both component signatures with no flag',async()=>{
  const reg=await create(); expect(reg.credential.algorithm).toBe(-65538);expect(reg.credential.compositeKeyVersion).toBe(1);
  const registered=verifyRegistration({rpId,expectedOrigin:origin,expectedChallenge:b64(challenge),...reg.response});
  const payload=await exportCompositePrivateKey(reg.credential);expect(payload.length).toBe(96);
  const keys=await importCompositePrivateKey(payload,reg.publicKeyCose);
  const auth=await getAssertion({rpId,origin,challenge,credential:{...reg.credential,...keys},ceremony});
  const input={rpId,expectedOrigin:origin,expectedChallenge:b64(challenge),storedPublicKeyCose:registered.publicKeyCose,storedSignCount:0,...auth.response};
  expect(verifyAuthentication(input).signCount).toBe(0);
  for(const offset of [0,4628]) {const sig=Buffer.from(auth.response.signature,'base64url');sig[offset]^=1;expect(()=>verifyAuthentication({...input,signature:b64(sig)})).toThrow();}
 });
 it('rejects altered seed, mismatched ECDSA key, wrong version and noncanonical private envelope',async()=>{
  const reg=await create(),other=await create();
  const payload=await exportCompositePrivateKey(reg.credential);payload[0]^=1;
  await expect(importCompositePrivateKey(payload,reg.publicKeyCose)).rejects.toThrow();
  for(const credential of [{...reg.credential,compositeKeyVersion:undefined},{...reg.credential,privateKeyPkcs8:other.credential.privateKeyPkcs8}]) await expect(getAssertion({rpId,origin,challenge,credential,ceremony})).rejects.toThrow();
  const malformed=await exportCompositePrivateKey(reg.credential);malformed[32]^=1;await expect(importCompositePrivateKey(malformed,reg.publicKeyCose)).rejects.toThrow();
 });
 it('preserves historical nonzero counters',async()=>{
  const reg=await create();const auth=await getAssertion({rpId,origin,challenge,credential:{...reg.credential,signCount:8},ceremony});
  expect(auth.updatedCredential.signCount).toBe(9);expect(Buffer.from(auth.response.authenticatorData,'base64url').readUInt32BE(33)).toBe(9);
 });
 it('honors RP fallback offers for unsupported hybrid providers',async()=>{
  const reg=await createCredential({rpId,origin,rpName:'Test',userId:new Uint8Array([1]),userName:'test',challenge,algorithms:[-99999,-50,-7],ceremony});expect(reg.credential.algorithm).toBe(-50);
 });
});

using System.Security.Cryptography;
using PeterO.Cbor;

namespace OpenPasskey.Core;

public static class WebAuthn
{
    public static RegistrationResult VerifyRegistration(RegistrationInput input)
    {
        byte[] clientDataJSONRaw = ClientData.Verify(
            input.ClientDataJSON,
            "webauthn.create",
            input.ExpectedChallenge,
            input.ExpectedOrigin,
            input.AdditionalOrigins
        );

        // Decode CBOR attestation object
        byte[] attObjBytes = Base64Url.Decode(input.AttestationObject);
        CBORObject attObj = CBORObject.DecodeFromBytes(attObjBytes);

        string fmt = attObj["fmt"].AsString();
        byte[] authData = attObj["authData"].GetByteString();

        int? attStmtAlg = null;
        byte[]? attStmtSig = null;
        byte[]? attStmtX5c = null;

        switch (fmt)
        {
            case "none":
                break;
            case "packed":
            {
                CBORObject stmtObj = attObj["attStmt"];
                if (stmtObj == null || stmtObj.Type != CBORType.Map || stmtObj.Count == 0)
                {
                    throw new WebAuthnException("invalid_attestation_statement", "missing alg or sig");
                }
                CBORObject? algObj = stmtObj[CBORObject.FromObject("alg")];
                CBORObject? sigObj = stmtObj[CBORObject.FromObject("sig")];
                if (algObj == null || sigObj == null)
                {
                    throw new WebAuthnException("invalid_attestation_statement", "missing alg or sig");
                }
                attStmtAlg = algObj.AsInt32();
                attStmtSig = sigObj.GetByteString();
                CBORObject? x5cObj = stmtObj[CBORObject.FromObject("x5c")];
                if (x5cObj != null && x5cObj.Type == CBORType.Array && x5cObj.Count > 0)
                {
                    attStmtX5c = x5cObj[0].GetByteString();
                }
                break;
            }
            default:
                throw new WebAuthnException("unsupported_attestation_format", $"unsupported attestation format: {fmt}");
        }

        var parsed = AuthData.Parse(authData, true);

        AuthData.VerifyRpIdHash(parsed.RpIdHash, input.RpId);

        // UP flag
        if ((parsed.Flags & 0x01) == 0)
            throw new WebAuthnException("user_presence_required");

        // UV flag
        if (input.RequireUserVerification && (parsed.Flags & 0x04) == 0)
            throw new WebAuthnException("user_verification_required");

        // BS must be 0 if BE is 0
        if ((parsed.Flags & 0x08) == 0 && (parsed.Flags & 0x10) != 0)
            throw new WebAuthnException("invalid_backup_state");

        ValidateRegistrationKey(parsed.CredentialKey!, input.ExperimentalSlhDsa);

        // Verify packed attestation
        if (fmt == "packed" && attStmtSig != null)
        {
            byte[] clientDataHash = SHA256.HashData(clientDataJSONRaw);
            if (attStmtX5c != null)
            {
                // Full attestation
                PackedAttestation.VerifyFullAttestation(attStmtAlg!.Value, attStmtSig, attStmtX5c, authData, clientDataHash);
            }
            else
            {
                // Self-attestation
                if (attStmtAlg != CBORObject.DecodeFromBytes(parsed.CredentialKey!)[CBORObject.FromObject(3)].AsInt32()) throw new WebAuthnException("unsupported_cose_algorithm");
                PackedAttestation.VerifySelfAttestation(parsed.CredentialKey!, authData, clientDataJSONRaw, attStmtSig);
            }
        }

        return new RegistrationResult
        {
            CredentialId = parsed.CredentialId!,
            PublicKeyCose = parsed.CredentialKey!,
            SignCount = parsed.SignCount,
            RpIdHash = parsed.RpIdHash,
            Flags = parsed.Flags,
            BackupEligible = (parsed.Flags & 0x08) != 0,
            BackupState = (parsed.Flags & 0x10) != 0,
            AttestationFormat = fmt
        };
    }

    public static AuthenticationResult VerifyAuthentication(AuthenticationInput input)
    {
        byte[] clientDataJSONRaw = ClientData.Verify(
            input.ClientDataJSON,
            "webauthn.get",
            input.ExpectedChallenge,
            input.ExpectedOrigin,
            input.AdditionalOrigins
        );

        byte[] authDataRaw = Base64Url.Decode(input.AuthenticatorData);
        var parsed = AuthData.Parse(authDataRaw, false);

        AuthData.VerifyRpIdHash(parsed.RpIdHash, input.RpId);

        // UP flag
        if ((parsed.Flags & 0x01) == 0)
            throw new WebAuthnException("user_presence_required");

        // UV flag
        if (input.RequireUserVerification && (parsed.Flags & 0x04) == 0)
            throw new WebAuthnException("user_verification_required");

        // BS must be 0 if BE is 0
        if ((parsed.Flags & 0x08) == 0 && (parsed.Flags & 0x10) != 0)
            throw new WebAuthnException("invalid_backup_state");

        byte[] clientDataHash = SHA256.HashData(clientDataJSONRaw);
        byte[] sigBytes = Base64Url.Decode(input.Signature);

        // Build verify data: authData || SHA256(clientDataJSON)
        byte[] verifyData = new byte[authDataRaw.Length + clientDataHash.Length];
        Array.Copy(authDataRaw, 0, verifyData, 0, authDataRaw.Length);
        Array.Copy(clientDataHash, 0, verifyData, authDataRaw.Length, clientDataHash.Length);

        // Identify algorithm from stored COSE key
        CBORObject coseKey = CBORObject.DecodeFromBytes(input.StoredPublicKeyCose);
        ValidatePublicKey(coseKey, input.LegacyCredentialFormat, input.ExperimentalSlhDsa);
        int alg = coseKey[CBORObject.FromObject(3)].AsInt32();

        switch (alg)
        {
            case CoseConstants.AlgES256:
                ES256.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            case CoseConstants.AlgRS256:
                RS256.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            case CoseConstants.AlgES384:
                ES384.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            case -65538: Composite87.Verify(input.StoredPublicKeyCose, verifyData, sigBytes); break;
            case CoseConstants.AlgExperimentalSlhDsaSha2128s:
                SLHDSA.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            case CoseConstants.AlgMLDSA65:
                MLDSA65.Verify(input.StoredPublicKeyCose, verifyData, sigBytes, input.LegacyCredentialFormat == "open-passkey-mldsa65-v0");
                break;
            case CoseConstants.AlgMLDSA87:
                MLDSA87.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            case CoseConstants.AlgCompositeMLDSA65ES256:
                Composite.Verify(input.StoredPublicKeyCose, verifyData, sigBytes);
                break;
            default:
                throw new WebAuthnException("unsupported_cose_algorithm");
        }

        // Sign count rollback detection
        if (input.StoredSignCount > 0 && parsed.SignCount <= input.StoredSignCount)
            throw new WebAuthnException("sign_count_rollback");

        return new AuthenticationResult
        {
            SignCount = parsed.SignCount,
            Flags = parsed.Flags,
            BackupEligible = (parsed.Flags & 0x08) != 0,
            BackupState = (parsed.Flags & 0x10) != 0
        };
    }
    private static void ValidateRegistrationKey(byte[] data, bool experimentalSlhDsa)
    {
        var key = CBORObject.DecodeFromBytes(data);
        ValidatePublicKey(key, null, experimentalSlhDsa);
        byte[] expected;
        if (key[CBORObject.FromObject(3)].AsInt32() == -257)
            expected = Convert.FromHexString("A401030339010020").Concat(CanonicalBytes(key[CBORObject.FromObject(-1)].GetByteString())).Concat(new byte[]{0x21}).Concat(CanonicalBytes(key[CBORObject.FromObject(-2)].GetByteString())).ToArray();
        else if (key[CBORObject.FromObject(3)].AsInt32() == -65538)
            expected = Convert.FromHexString("A30107033A0001000120590A81").Concat(key[CBORObject.FromObject(-1)].GetByteString()).ToArray();
        else if (key[CBORObject.FromObject(3)].AsInt32() == -65537)
            expected = Convert.FromHexString("A30107033A00010000205820").Concat(key[CBORObject.FromObject(-1)].GetByteString()).ToArray();
        else if (key[CBORObject.FromObject(3)].AsInt32() == -35)
            expected = Convert.FromHexString("A501020338222002215830").Concat(key[CBORObject.FromObject(-2)].GetByteString()).Concat(Convert.FromHexString("225830")).Concat(key[CBORObject.FromObject(-3)].GetByteString()).ToArray();
        else if (key[CBORObject.FromObject(3)].AsInt32() == -50)
            expected = Convert.FromHexString("A3010703383120590A20").Concat(key[CBORObject.FromObject(-1)].GetByteString()).ToArray();
        else if (key[CBORObject.FromObject(3)].AsInt32() == -49)
            expected = Convert.FromHexString("A30107033830205907A0").Concat(key[CBORObject.FromObject(-1)].GetByteString()).ToArray();
        else
            expected = Convert.FromHexString("A5010203262001215820").Concat(key[CBORObject.FromObject(-2)].GetByteString())
                .Concat(Convert.FromHexString("225820")).Concat(key[CBORObject.FromObject(-3)].GetByteString()).ToArray();
        if (!data.SequenceEqual(expected)) throw new WebAuthnException("unsupported_cose_algorithm");
    }

    private static byte[] CanonicalBytes(byte[] value) {
        byte[] prefix=value.Length<24 ? new byte[]{(byte)(0x40+value.Length)} : (value.Length<=255 ? new byte[]{0x58,(byte)value.Length} : new byte[]{0x59,(byte)(value.Length>>8),(byte)value.Length});
        return prefix.Concat(value).ToArray();
    }
    internal static void ValidatePublicKey(CBORObject key, string? legacyFormat, bool experimentalSlhDsa = false)
    {
        int? kty = key[CBORObject.FromObject(1)]?.AsInt32();
        int? alg = key[CBORObject.FromObject(3)]?.AsInt32();
        CBORObject? pub = key[CBORObject.FromObject(-1)];
        bool valid = false;
        if (legacyFormat != null)
        {
            int expectedKty = legacyFormat == "open-passkey-mldsa65-v0" ? 8 : 9;
            valid = (legacyFormat == "open-passkey-mldsa65-v0" || legacyFormat == "open-passkey-composite-v0")
                && kty == expectedKty && alg == (expectedKty == 8 ? -49 : -52)
                && pub?.Type == CBORType.ByteString && pub.GetByteString().Length == (expectedKty == 8 ? 1952 : 2017)
                && !key.ContainsKey(CBORObject.FromObject(-2));
        }
        else if (kty==3 && alg==-257) { valid=RS256.ValidKey(key); }
        else if (kty==7 && alg==-65538) {
            valid=pub?.Type==CBORType.ByteString && pub.GetByteString().Length==2689 && !key.ContainsKey(CBORObject.FromObject(-2));
            if(valid) { try { using var ec=Composite87.PublicKey(pub!.GetByteString()); } catch { valid=false; } }
        }
        else if (experimentalSlhDsa && kty == 7 && alg == -65537)
        {
            valid = pub?.Type == CBORType.ByteString && pub.GetByteString().Length == 32 && !key.ContainsKey(CBORObject.FromObject(-2));
        }
        else if (kty == 2 && alg == -35 && pub?.Type == CBORType.Integer && pub.AsInt32() == 2)
        {
            var x = key[CBORObject.FromObject(-2)]; var y = key[CBORObject.FromObject(-3)];
            valid = x?.Type == CBORType.ByteString && x.GetByteString().Length == 48 && y?.Type == CBORType.ByteString && y.GetByteString().Length == 48 && !key.ContainsKey(CBORObject.FromObject(-4));
            if (valid) {
                try { using var ec = ECDsa.Create(new ECParameters { Curve=ECCurve.NamedCurves.nistP384, Q=new ECPoint { X=x!.GetByteString(), Y=y!.GetByteString() } }); }
                catch (CryptographicException) { valid = false; }
            }
        }
        else if (kty == 7 && alg == -50)
        {
            valid = pub?.Type == CBORType.ByteString && pub.GetByteString().Length == CoseConstants.MLDSA87PubKeySize
                && !key.ContainsKey(CBORObject.FromObject(-2));
        }
        else if (kty == 7 && alg == -49)
        {
            valid = pub?.Type == CBORType.ByteString && pub.GetByteString().Length == 1952
                && !key.ContainsKey(CBORObject.FromObject(-2));
        }
        else if (kty == 2 && alg == -7 && pub?.Type == CBORType.Integer && pub.AsInt32() == 1)
        {
            var x = key[CBORObject.FromObject(-2)];
            var y = key[CBORObject.FromObject(-3)];
            valid = x?.Type == CBORType.ByteString && x.GetByteString().Length == 32
                && y?.Type == CBORType.ByteString && y.GetByteString().Length == 32
                && !key.ContainsKey(CBORObject.FromObject(-4));
        }
        if (!valid) throw new WebAuthnException("unsupported_cose_algorithm");
    }

}

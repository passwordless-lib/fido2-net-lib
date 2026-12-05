using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using Fido2NetLib.Cbor;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;

namespace Fido2NetLib;

internal sealed class AndroidKey : AttestationVerifier
{
    public static byte[]? AttestationExtensionBytes(X509ExtensionCollection exts)
    {
        foreach (var ext in exts)
        {
            if (ext.Oid?.Value is "1.3.6.1.4.1.11129.2.1.17") // AttestationRecordOid
            {
                return ext.RawData;
            }
        }

        return null;
    }

    public static byte[] GetAttestationChallenge(byte[] attExtBytes)
    {
        // https://developer.android.com/training/articles/security-key-attestation#certificate_schema
        // attestationChallenge at index 4

        var keyDescription = Asn1Element.Decode(attExtBytes);
        return keyDescription[4].GetOctetString();
    }

    public static bool FindAllApplicationsField(byte[] attExtBytes)
    {
        // https://developer.android.com/training/articles/security-key-attestation#certificate_schema
        // check both software and tee enforced AuthorizationList objects for presence of "allApplications" tag, number 600

        var keyDescription = Asn1Element.Decode(attExtBytes);

        var softwareEnforced = keyDescription[6].Sequence;
        foreach (Asn1Element s in softwareEnforced)
        {
            if (s.TagValue is 600)
                return true;
        }

        var teeEnforced = keyDescription[7].Sequence;
        foreach (Asn1Element s in teeEnforced)
        {
            if (s.TagValue is 600)
                return true;
        }

        return false;
    }

    // Values and tag numbers from the Android KeyMint key attestation schema.
    // https://developer.android.com/training/articles/security-key-attestation#certificate_schema
    private const int KM_TAG_PURPOSE = 1;
    private const int KM_TAG_ORIGIN = 702;
    private const int KM_ORIGIN_GENERATED = 0;
    private const int KM_PURPOSE_SIGN = 2;

    public static bool IsOriginGenerated(byte[] attExtBytes)
    {
        // The origin (tag 702) MUST be present in an authorization list and equal KM_ORIGIN_GENERATED.
        // An absent origin is not evidence the key was generated in secure hardware (it could have been
        // imported), so a missing tag must fail closed rather than default to "generated".
        var keyDescription = Asn1Element.Decode(attExtBytes);

        bool found = false;

        foreach (var authorizationList in new[] { keyDescription[6].Sequence, keyDescription[7].Sequence })
        {
            foreach (Asn1Element entry in authorizationList)
            {
                if (entry.TagValue is KM_TAG_ORIGIN)
                {
                    found = true;

                    if (entry[0].GetInt32() != KM_ORIGIN_GENERATED)
                        return false;
                }
            }
        }

        return found;
    }

    public static bool IsPurposeSign(byte[] attExtBytes)
    {
        // The purpose (tag 1) is a SET OF INTEGER. It MUST be present in an authorization list and contain
        // KM_PURPOSE_SIGN. An absent purpose must fail closed rather than default to "sign", and the whole
        // set is inspected rather than only its first element.
        var keyDescription = Asn1Element.Decode(attExtBytes);

        bool found = false;

        foreach (var authorizationList in new[] { keyDescription[6].Sequence, keyDescription[7].Sequence })
        {
            foreach (Asn1Element entry in authorizationList)
            {
                if (entry.TagValue is KM_TAG_PURPOSE)
                {
                    found = true;

                    bool containsSign = false;
                    foreach (Asn1Element purpose in entry[0].Sequence)
                    {
                        if (purpose.GetInt32() == KM_PURPOSE_SIGN)
                        {
                            containsSign = true;
                            break;
                        }
                    }

                    if (!containsSign)
                        return false;
                }
            }
        }

        return found;
    }

#if NET10_0_OR_GREATER
    private const string MLDsa44Oid = "2.16.840.1.101.3.4.3.17";
    private const string MLDsa65Oid = "2.16.840.1.101.3.4.3.18";
    private const string MLDsa87Oid = "2.16.840.1.101.3.4.3.19";
#endif

    /// <summary>
    /// Verifies the attestation signature with the key in the attestation certificate, which for android-key is the
    /// credential key itself: ECDSA, RSA, or (on .NET 10 and later) ML-DSA.
    /// </summary>
    /// <exception cref="Fido2VerificationException">The certificate holds a key of another type, or one that cannot be
    /// decoded, or <paramref name="alg"/> does not fit the key.</exception>
    private static bool VerifyAttestationSignature(X509Certificate2 cert, COSE.Algorithm alg, byte[] data, byte[] sig)
    {
        try
        {
            using (var ecdsa = cert.GetECDsaPublicKey())
            {
                if (ecdsa is not null)
                {
                    // The signature is the DER Ecdsa-Sig-Value of WebAuthn §6.5.6; a malformed one simply fails to verify.
                    return ecdsa.VerifyData(data, sig, CryptoUtils.HashAlgFromCOSEAlg(alg), DSASignatureFormat.Rfc3279DerSequence);
                }
            }

            using (var rsa = cert.GetRSAPublicKey())
            {
                if (rsa is not null)
                {
                    var padding = alg switch
                    {
                        COSE.Algorithm.PS256 or COSE.Algorithm.PS384 or COSE.Algorithm.PS512 => RSASignaturePadding.Pss,
                        COSE.Algorithm.RS1 or COSE.Algorithm.RS256 or COSE.Algorithm.RS384 or COSE.Algorithm.RS512 => RSASignaturePadding.Pkcs1,
                        _ => throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationAlgorithm),
                    };

                    return rsa.VerifyData(data, sig, CryptoUtils.HashAlgFromCOSEAlg(alg), padding);
                }
            }

#if NET10_0_OR_GREATER
            // X509Certificate2.GetMLDsaPublicKey is still marked experimental. RFC 9881 makes the subjectPublicKey the raw
            // ML-DSA public key, so import that, as CredentialPublicKey does for the COSE form.
            var keyAlgorithm = cert.PublicKey.Oid.Value switch
            {
                MLDsa44Oid => MLDsaAlgorithm.MLDsa44,
                MLDsa65Oid => MLDsaAlgorithm.MLDsa65,
                MLDsa87Oid => MLDsaAlgorithm.MLDsa87,
                _ => null,
            };

            if (keyAlgorithm is not null)
            {
                if (!MLDsa.IsSupported)
                    throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, $"Attestation algorithm {alg} requires a platform that supports System.Security.Cryptography.MLDsa.");

                var expected = alg switch
                {
                    COSE.Algorithm.MLDSA44 => MLDsaAlgorithm.MLDsa44,
                    COSE.Algorithm.MLDSA65 => MLDsaAlgorithm.MLDsa65,
                    COSE.Algorithm.MLDSA87 => MLDsaAlgorithm.MLDsa87,
                    _ => throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationAlgorithm),
                };

                if (keyAlgorithm != expected)
                    throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationAlgorithm);

                using var mldsa = MLDsa.ImportMLDsaPublicKey(keyAlgorithm, cert.PublicKey.EncodedKeyValue.RawData);

                // ML-DSA signs the message directly, with no digest step.
                return mldsa.VerifyData(data, sig);
            }
#endif
        }
        catch (CryptographicException ex)
        {
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationPublicKey, ex);
        }

        throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationPublicKey);
    }

    public override ValueTask<VerifyAttestationResult> VerifyAsync(VerifyAttestationRequest request)
    {
        // 1. Verify that attStmt is valid CBOR conforming to the syntax defined above and perform CBOR decoding on it to extract the contained fields
        // (handled in base class)
        if (request.AttStmt.Count is 0)
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.MissingAndroidKeyAttestationStatement);

        if (!request.TryGetSig(out byte[]? sig))
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationSignature);

        // 2. Verify that sig is a valid signature over the concatenation of authenticatorData and clientDataHash
        // using the attestation public key in attestnCert with the algorithm specified in alg
        if (!(request.X5c is CborArray { Length: > 0 } x5cArray))
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.MalformedX5c_AndroidKeyAttestation);

        if (!request.TryGetAlg(out var alg))
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationAlgorithm);

        var trustPath = new X509Certificate2[x5cArray.Length];

        for (int i = 0; i < x5cArray.Length; i++)
        {
            if (x5cArray[i] is CborByteString { Length: > 0 } x5cObject)
            {
                try
                {
                    trustPath[i] = X509CertificateHelper.CreateFromRawData(x5cObject.Value);
                }
                catch (Exception ex) when (i is 0)
                {
                    throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, $"Failed to extract public key from android key: {ex.Message}", ex);
                }
            }
            else
            {
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.MalformedX5c_AndroidKeyAttestation);
            }
        }

        X509Certificate2 androidKeyCert = trustPath[0];

        // The attestation public key comes out of a certificate the authenticator supplied, so an undecodable
        // key is the attestation's fault, not a cryptographic failure of the verifier.
        if (!VerifyAttestationSignature(androidKeyCert, alg, request.Data, sig))
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, Fido2ErrorMessages.InvalidAndroidKeyAttestationSignature);

        // 3. Verify that the public key in the first certificate in x5c matches the credentialPublicKey in the attestedCredentialData in authenticatorData.
        if (!request.AuthData.AttestedCredentialData!.CredentialPublicKey.Verify(request.Data, sig))
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Incorrect credentialPublicKey in android key attestation");

        // 4. Verify that the attestationChallenge field in the attestation certificate extension data is identical to clientDataHash
        var attExtBytes = AttestationExtensionBytes(androidKeyCert.Extensions);
        if (attExtBytes is null)
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Android key attestation certificate contains no AttestationRecord extension");

        try
        {
            var attestationChallenge = GetAttestationChallenge(attExtBytes);
            if (!request.ClientDataHash.SequenceEqual(attestationChallenge))
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Mismatch between attestationChallenge and hashedClientDataJson verifying android key attestation certificate extension");
        }
        catch (Exception ex) when (ex is not Fido2VerificationException) // a mismatch above is its own rejection, not a malformed record
        {
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Malformed android key AttestationRecord extension verifying android key attestation certificate extension", ex);
        }

        // 5. Verify the following using the appropriate authorization list from the attestation certificate
        // extension data. A malformed authorization list must fail as a Fido2VerificationException rather than
        // escape as a raw ASN.1/index exception.
        try
        {
            // 5a. The AuthorizationList.allApplications field is not present, since PublicKeyCredential MUST be bound to the RP ID
            if (FindAllApplicationsField(attExtBytes))
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Found all applications field in android key attestation certificate extension");

            // 5bi. The value in the AuthorizationList.origin field is equal to KM_ORIGIN_GENERATED ( which == 0).
            if (!IsOriginGenerated(attExtBytes))
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Found origin field not set to KM_ORIGIN_GENERATED in android key attestation certificate extension");

            // 5bii. The value in the AuthorizationList.purpose field is equal to KM_PURPOSE_SIGN (which == 2).
            if (!IsPurposeSign(attExtBytes))
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Found purpose field not set to KM_PURPOSE_SIGN in android key attestation certificate extension");
        }
        catch (Fido2VerificationException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidAttestation, "Malformed authorization list in android key attestation certificate extension", ex);
        }

        return new(new VerifyAttestationResult(AttestationType.Basic, trustPath));
    }
}

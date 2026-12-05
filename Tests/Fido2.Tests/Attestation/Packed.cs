using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using fido2_net_lib;
using fido2_net_lib.Test;

using Fido2NetLib;
using Fido2NetLib.Cbor;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;

namespace Test.Attestation;

public class Packed : Fido2Tests.Attestation
{
    public Packed()
    {
        _attestationObject = new CborMap { { "fmt", "packed" } };
    }

    [Fact]
    public async Task TestSelf()
    {
        foreach (var (type, alg, crv) in Fido2Tests._validCOSEParameters)
        {
            // No support for P256K on OSX
            if (OperatingSystem.IsMacOS() && crv is COSE.EllipticCurve.P256K)
                continue;

            var signature = SignData(type, alg, crv);

            _attestationObject.Set("attStmt", new CborMap {
                { "alg", alg },
                { "sig", signature }
            });

            var credential = await MakeAttestationResponseAsync();

            Assert.Equal(_aaguid, credential.AaGuid);
            Assert.Equal(_signCount, credential.SignCount);
            Assert.Equal("packed", credential.AttestationFormat);
            Assert.Equal("self", credential.AttestationType);
            Assert.Equal(_credentialID, credential.Id);
            Assert.Equal(_credentialPublicKey.GetBytes(), credential.PublicKey);
            Assert.Equal("Test User", credential.User.DisplayName);
            Assert.Equal("testuser"u8.ToArray(), credential.User.Id);
            Assert.Equal("testuser", credential.User.Name);
            _attestationObject = new CborMap { { "fmt", "packed" } };
            Assert.Equal(new[] { AuthenticatorTransport.Internal }, credential.Transports);
        }
    }

    [Fact]
    public async Task TestSelfAlgMismatch()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];

        byte[] signature = SignData(type, alg, curve);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", COSE.Algorithm.ES384 },
            { "sig", signature }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("Algorithm mismatch between credential public key and authenticator data in self attestation statement", ex.Message);
    }

    [Fact]
    public async Task TestSelfBadSig()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", new byte[] { 0x30, 0x45, 0x02, 0x20, 0x11, 0x9b, 0x6f, 0xa8, 0x1c, 0xe1, 0x75, 0x9e, 0xbe, 0xf1, 0x52, 0xa6, 0x99, 0x40, 0x5e, 0xd6, 0x6a, 0xcc, 0x01, 0x33, 0x65, 0x18, 0x05, 0x00, 0x96, 0x28, 0x29, 0xbe, 0x85, 0x57, 0xb7, 0x1d, 0x02, 0x21, 0x00, 0x94, 0x50, 0x1d, 0xf1, 0x90, 0x03, 0xa4, 0x4d, 0xa4, 0xdf, 0x9f, 0xbb, 0xb5, 0xe4, 0xce, 0x91, 0x6b, 0xc3, 0x90, 0xe8, 0x38, 0x99, 0x66, 0x4f, 0xa5, 0xc4, 0x0c, 0xf3, 0xed, 0xe3, 0xda, 0x83 } }
        });
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Failed to validate signature", ex.Message);
    }

    private static async Task<TestMetadataService> CreateMetadataServiceWithEntryForAsync(Guid entryInMetadataDirectory, Guid aaguid)
    {
        var metadataService = new TestMetadataService([new FileSystemMetadataRepository("./metadata")]);
        await metadataService.InitializeAsync();
        metadataService.ChangeEntryGuid(entryInMetadataDirectory, aaguid);
        return metadataService;
    }

    [Fact]
    public async Task TestSelfRefusedForModelWhoseMetadataDoesNotDeclareSurrogateAttestation()
    {
        // "256K1 U2F Authenticator basic_full": attestationTypes is ["basic_full"] only
        var metadataService = await CreateMetadataServiceWithEntryForAsync(new Guid("00000000-0000-0000-0000-000000000001"), _aaguid);
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", SignData(type, alg, crv) }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeAttestationResponseAsync(metadataService));

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal(Fido2ErrorMessages.SelfAttestationNotDeclaredInMetadata, ex.Message);
    }

    [Fact]
    public async Task TestSelfAcceptedForModelWhoseMetadataDeclaresSurrogateAttestation()
    {
        // "256K1 U2F Authenticator basic_surrogate": attestationTypes is ["basic_surrogate"]
        var metadataService = await CreateMetadataServiceWithEntryForAsync(new Guid("00000000-0000-0000-0000-000000000003"), _aaguid);
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", SignData(type, alg, crv) }
        });

        var credential = await MakeAttestationResponseAsync(metadataService);

        Assert.Equal("self", credential.AttestationType);
        Assert.Equal(_aaguid, credential.AaGuid);
    }

    [Fact]
    public async Task TestSelfAcceptedForModelWhoseMetadataDeclaresBothFullAndSurrogateAttestation()
    {
        // "Secp256R1 Packed Authenticator": attestationTypes is ["basic_full", "basic_surrogate"]
        var metadataService = await CreateMetadataServiceWithEntryForAsync(new Guid("00000000-0000-0000-0000-000000000004"), _aaguid);
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", SignData(type, alg, crv) }
        });

        var credential = await MakeAttestationResponseAsync(metadataService);

        Assert.Equal("self", credential.AttestationType);
    }

    [Fact]
    public async Task TestMissingAlg()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap { { "sig", signature } });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("Invalid packed attestation algorithm", ex.Message);
    }

    [Fact]
    public async Task TestEcdaaKeyIdPresent()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "ecdaaKeyId", signature }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.UnimplementedAlgorithm, ex.Code);
        Assert.Equal(Fido2ErrorMessages.UnimplementedAlgorithm_Ecdaa_Packed, ex.Message);
    }

    [Fact]
    public async Task TestEmptyAttStmt()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap { });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("Attestation format packed must have attestation statement", ex.Message);
    }

    [Fact]
    public async Task TestAlgNaN()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", "invalid alg" },
            { "sig", signature }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("Invalid packed attestation algorithm", ex.Message);
    }

    [Fact]
    public async Task TestSigNull()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", CborNull.Instance }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("Invalid packed attestation signature", ex.Message);
    }

    [Fact]
    public async Task TestSigNotByteString()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", "walrus" }
        });
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Invalid packed attestation signature", ex.Message);
    }

    [Fact]
    public async Task TestSigByteStringZeroLen()
    {
        var (type, alg, crv) = Fido2Tests._validCOSEParameters[0];
        var signature = SignData(type, alg, crv);
        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", Array.Empty<byte>() }
        });
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Invalid packed attestation signature", ex.Message);
    }

    [Fact]
    public async Task TestFull()
    {
        foreach (var (type, alg, curve) in Fido2Tests._validCOSEParameters)
        {
            if (type is COSE.KeyType.OKP)
            {
                return;
            }

            // No support for P256K on OSX
            if (OperatingSystem.IsMacOS() && curve == COSE.EllipticCurve.P256K)
                return;

            X509Certificate2 attestnCert;
            DateTimeOffset notBefore = DateTimeOffset.UtcNow;
            DateTimeOffset notAfter = notBefore.AddDays(2);
            var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

            RegisteredPublicKeyCredential credential = null;

            switch (type)
            {
                case COSE.KeyType.EC2:
                    using (var ecdsaRoot = ECDsa.Create())
                    {
                        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
                        rootRequest.CertificateExtensions.Add(caExt);

                        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
                        switch (curve)
                        {
                            case COSE.EllipticCurve.P384:
                                eCCurve = ECCurve.NamedCurves.nistP384;
                                break;
                            case COSE.EllipticCurve.P521:
                                eCCurve = ECCurve.NamedCurves.nistP521;
                                break;
                            case COSE.EllipticCurve.P256K:
                                if (OperatingSystem.IsMacOS())
                                {
                                    // see https://github.com/dotnet/runtime/issues/47770
                                    throw new PlatformNotSupportedException($"No support currently for secP256k1 on MacOS");
                                }
                                eCCurve = ECCurve.CreateFromFriendlyName("secP256k1");
                                break;
                        }

                        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
                        using var ecdsaAtt = ECDsa.Create(eCCurve);
                        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
                        attRequest.CertificateExtensions.Add(notCAExt);
                        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

                        byte[] serial = RandomNumberGenerator.GetBytes(12);

                        using (X509Certificate2 publicOnly = attRequest.Create(
                            root,
                            notBefore,
                            notAfter,
                            serial))
                        {
                            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
                        }

                        var x5c = new CborArray {
                            attestnCert.RawData,
                            root.RawData
                        };

                        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

                        _attestationObject.Set("attStmt", new CborMap {
                            { "alg", alg },
                            { "sig", signature },
                            { "x5c", x5c }
                        });

                        credential = await MakeAttestationResponseAsync();
                    }
                    break;
                case COSE.KeyType.RSA:
                    using (RSA rsaRoot = RSA.Create())
                    {
                        var padding = RSASignaturePadding.Pss;

                        switch (alg) // https://www.iana.org/assignments/cose/cose.xhtml#algorithms
                        {
                            case COSE.Algorithm.RS1:
                            case COSE.Algorithm.RS256:
                            case COSE.Algorithm.RS384:
                            case COSE.Algorithm.RS512:
                                padding = RSASignaturePadding.Pkcs1;
                                break;
                        }
                        var rootRequest = new CertificateRequest(rootDN, rsaRoot, HashAlgorithmName.SHA256, padding);
                        rootRequest.CertificateExtensions.Add(caExt);

                        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
                        using var rsaAtt = RSA.Create();
                        var attRequest = new CertificateRequest(attDN, rsaAtt, HashAlgorithmName.SHA256, padding);

                        attRequest.CertificateExtensions.Add(notCAExt);
                        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

                        byte[] serial = RandomNumberGenerator.GetBytes(12);

                        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
                        {
                            attestnCert = publicOnly.CopyWithPrivateKey(rsaAtt);
                        }

                        var x5c = new CborArray { attestnCert.RawData, root.RawData };

                        byte[] signature = SignData(type, alg, COSE.EllipticCurve.Reserved, rsa: rsaAtt);

                        _attestationObject.Set("attStmt", new CborMap {
                            { "alg", alg },
                            { "sig", signature },
                            { "x5c", x5c }
                        });

                        credential = await MakeAttestationResponseAsync();
                    }
                    break;
                case COSE.KeyType.OKP:
                    {
                        var avr = new VerifyAssertionResult
                        {
                            CredentialId = [0xf1, 0xd0],
                        };
                    }
                    break;
            }
            Assert.Equal(_aaguid, credential.AaGuid);
            Assert.Equal(_signCount, credential.SignCount);
            Assert.Equal("packed", credential.AttestationFormat);
            Assert.Equal("attca", credential.AttestationType);
            Assert.Equal(_credentialID, credential.Id);
            Assert.Equal(_credentialPublicKey.GetBytes(), credential.PublicKey);
            Assert.Equal("Test User", credential.User.DisplayName);
            Assert.Equal("testuser"u8.ToArray(), credential.User.Id);
            Assert.Equal("testuser", credential.User.Name);
            _attestationObject = new CborMap { { "fmt", "packed" } };
        }
    }

#if NET10_0_OR_GREATER

    public static TheoryData<COSE.Algorithm, MLDsaAlgorithm> MLDsaAlgorithms => new()
    {
        { COSE.Algorithm.MLDSA44, MLDsaAlgorithm.MLDsa44 },
        { COSE.Algorithm.MLDSA65, MLDsaAlgorithm.MLDsa65 },
        { COSE.Algorithm.MLDSA87, MLDsaAlgorithm.MLDsa87 },
    };

    private void SetMLDsaCredentialPublicKey(COSE.Algorithm alg, MLDsa key)
    {
        _credentialPublicKey = new CredentialPublicKey(new CborMap
        {
            { COSE.KeyCommonParameter.KeyType, COSE.KeyType.AKP },
            { COSE.KeyCommonParameter.Alg, alg },
            { (int)COSE.KeyTypeParameter.Pub, key.ExportMLDsaPublicKey() }
        });
    }

    [Theory]
    [MemberData(nameof(MLDsaAlgorithms))]
    public async Task TestSelfMLDsa(COSE.Algorithm alg, MLDsaAlgorithm parameterSet)
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        using var key = MLDsa.GenerateKey(parameterSet);
        SetMLDsaCredentialPublicKey(alg, key);

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", key.SignData(_attToBeSigned) }
        });

        var credential = await MakeAttestationResponseAsync(null, pubKeyCredParams: [new PubKeyCredParam(alg)]);

        Assert.Equal("packed", credential.AttestationFormat);
        Assert.Equal("self", credential.AttestationType);
        Assert.Equal(_credentialPublicKey.GetBytes(), credential.PublicKey);
    }

    // Creating a certificate for an ML-DSA key still goes through APIs .NET 10 marks as experimental.
#pragma warning disable SYSLIB5006
    [Theory]
    [MemberData(nameof(MLDsaAlgorithms))]
    public async Task TestFullMLDsa(COSE.Algorithm alg, MLDsaAlgorithm parameterSet)
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);

        using var key = MLDsa.GenerateKey(parameterSet);
        var attRequest = new CertificateRequest(attDN, X509SignatureGenerator.CreateForMLDsa(key).PublicKey, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        using X509Certificate2 attestnCert = attRequest.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(ecdsaRoot), notBefore, notAfter, RandomNumberGenerator.GetBytes(12));

        SetMLDsaCredentialPublicKey(alg, key);

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", key.SignData(_attToBeSigned) },
            { "x5c", new CborArray { attestnCert.RawData, root.RawData } }
        });

        var credential = await MakeAttestationResponseAsync(null, pubKeyCredParams: [new PubKeyCredParam(alg)]);

        Assert.Equal("packed", credential.AttestationFormat);
        Assert.Equal("attca", credential.AttestationType);
        Assert.Equal(_credentialPublicKey.GetBytes(), credential.PublicKey);
    }

    [Fact]
    public async Task TestFullMLDsaAlgMismatch()
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);

        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var attRequest = new CertificateRequest(attDN, X509SignatureGenerator.CreateForMLDsa(key).PublicKey, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        using X509Certificate2 attestnCert = attRequest.Create(root.SubjectName, X509SignatureGenerator.CreateForECDsa(ecdsaRoot), notBefore, notAfter, RandomNumberGenerator.GetBytes(12));

        SetMLDsaCredentialPublicKey(COSE.Algorithm.MLDSA65, key);

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", COSE.Algorithm.MLDSA87 },
            { "sig", key.SignData(_attToBeSigned) },
            { "x5c", new CborArray { attestnCert.RawData, root.RawData } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeAttestationResponseAsync(null, pubKeyCredParams: [new PubKeyCredParam(COSE.Algorithm.MLDSA65), new PubKeyCredParam(COSE.Algorithm.MLDSA87)]));
        Assert.Equal(Fido2ErrorCode.InvalidCredentialPublicKey, ex.Code);
    }
#pragma warning restore SYSLIB5006

#endif

    [Fact]
    public async Task TestFullMissingX5c()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var X5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", CborNull.Instance }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Same(Fido2ErrorMessages.MalformedX5c_PackedAttestation, ex.Message);
    }

    [Fact]
    public async Task TestFullX5cNotArray()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);

        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var X5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", "boomerang" }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Same(Fido2ErrorMessages.MalformedX5c_PackedAttestation, ex.Message);
    }

    [Fact]
    public async Task TestFullX5cCountNotOne()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray { attestnCert.RawData, root.RawData };

        var signature = SignData(type, alg, COSE.EllipticCurve.P256, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature},
            { "x5c", new CborArray { Array.Empty<byte>(), Array.Empty<byte>() } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Malformed x5c cert found in packed attestation statement", ex.Message);
    }

    [Fact]
    public async Task TestFullX5cValueNotByteString()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, COSE.EllipticCurve.P256, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", new CborArray { "x" } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Malformed x5c cert found in packed attestation statement", ex.Message);
    }

    [Fact]
    public async Task TestFullX5cValueZeroLengthByteString()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", new CborArray { Array.Empty<byte>() } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Malformed x5c cert found in packed attestation statement", ex.Message);
    }

    [Fact]
    public async Task TestFullX5cCertExpired()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-7);
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(
            root,
            notBefore,
            notAfter,
            serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var X5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", X5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Packed signing certificate expired or not yet valid", ex.Message);
    }

    [Fact]
    public async Task TestFullX5cCertNotYetValid()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(1);
        DateTimeOffset notAfter = notBefore.AddDays(7);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);

        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Packed signing certificate expired or not yet valid", ex.Message);
    }

    [Fact]
    public async Task TestFullInvalidAlg()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray { attestnCert.RawData, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", 42 },
            { "sig", signature },
            { "x5c", x5c }
        });

        // An algorithm the library does not know is a malformed credential public key from the wire, so it is
        // rejected as a Fido2VerificationException rather than escaping as an InvalidOperationException.
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal(Fido2ErrorCode.InvalidCredentialPublicKey, ex.Code);
        Assert.Equal("Algorithm 42 cannot be used with an EC2 key on curve P256", ex.Message);
    }

    [Fact]
    public async Task TestFullInvalidSig()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);

        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", new byte[] { 0x30, 0x45, 0x02, 0x20, 0x11, 0x9b, 0x6f, 0xa8, 0x1c, 0xe1, 0x75, 0x9e, 0xbe, 0xf1, 0x52, 0xa6, 0x99, 0x40, 0x5e, 0xd6, 0x6a, 0xcc, 0x01, 0x33, 0x65, 0x18, 0x05, 0x00, 0x96, 0x28, 0x29, 0xbe, 0x85, 0x57, 0xb7, 0x1d, 0x02, 0x21, 0x00, 0x94, 0x50, 0x1d, 0xf1, 0x90, 0x03, 0xa4, 0x4d, 0xa4, 0xdf, 0x9f, 0xbb, 0xb5, 0xe4, 0xce, 0x91, 0x6b, 0xc3, 0x90, 0xe8, 0x38, 0x99, 0x66, 0x4f, 0xa5, 0xc4, 0x0c, 0xf3, 0xed, 0xe3, 0xda, 0x83 } },
            { "x5c", x5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Invalid full packed signature", ex.Message);
    }

    [Fact]
    public async Task TestFullAttCertNotV3()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(
            root,
            notBefore,
            notAfter,
            serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var rawAttestnCert = attestnCert.RawData;
        rawAttestnCert[12] = 0x41;

        var x5c = new CborArray { rawAttestnCert, root.RawData };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature},
            { "x5c", x5c }
        });

        if (OperatingSystem.IsMacOS())
        {
            // Apple's crypto library refuses to even parse these corrupted cert bytes (raw message would be
            // "Unknown format in import."), before ever reaching the "not V3" check below; X509CertificateHelper
            // now wraps that parse failure the same way it wraps every other malformed-certificate case.
            var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
            Assert.Equal("Malformed X.509 certificate", ex.Message);
        }

        else
        {
            var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
            Assert.Equal("Packed x5c attestation certificate not V3", ex.Message);
        }
    }

    [Fact]
    public async Task TestFullAttCertSubject()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Not Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(
            root,
            notBefore,
            notAfter,
            serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal(Fido2ErrorMessages.InvalidAttestationCertSubject, ex.Message);
    }

    [Fact]
    public async Task TestAttCertSubjectCommaAsync()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("""CN=Testing, OU=Authenticator Attestation, O="FIDO2-NET-LIB, Inc.", C=US""");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);

        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        var signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c },
        });

        var credential = await MakeAttestationResponseAsync();
        Assert.NotEmpty(credential.Id);
    }

    [Fact]
    public async Task TestFullAttCertAaguidNotMatchAuthdata()
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];
        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);

        var notAsnEncodedAaguid = _asnEncodedAaguid;
        notAsnEncodedAaguid[3] = 0x42;
        var notIdFidoGenCeAaguidExt = new X509Extension(oidIdFidoGenCeAaGuid, _asnEncodedAaguid, false);
        attRequest.CertificateExtensions.Add(notIdFidoGenCeAaguidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("aaguid present in packed attestation cert exts but does not match aaguid from authData", ex.Message);
    }

    [Fact]
    public async Task TestFullAttCertCAFlagSet()
    {
        (COSE.KeyType type, COSE.Algorithm alg, COSE.EllipticCurve curve) = Fido2Tests._validCOSEParameters[0];

        X509Certificate2 attestnCert;
        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        ECCurve eCCurve = ECCurve.NamedCurves.nistP256;
        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);

        using var ecdsaAtt = ECDsa.Create(eCCurve);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(caExt);

        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        using (X509Certificate2 publicOnly = attRequest.Create(
            root,
            notBefore,
            notAfter,
            serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);
        Assert.Equal("Attestation certificate has CA cert flag present", ex.Message);
    }

    /// <summary>
    /// Builds a full (x5c) packed attestation whose attestation certificate optionally carries
    /// <paramref name="extraExtension"/>, and runs the registration ceremony under
    /// <paramref name="attestation"/>.
    /// </summary>
    private async Task<RegisteredPublicKeyCredential> MakeFullPackedAttestationResponseAsync(
        X509Extension extraExtension,
        AttestationConveyancePreference attestation)
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];

        DateTimeOffset notBefore = DateTimeOffset.UtcNow;
        DateTimeOffset notAfter = notBefore.AddDays(2);
        var attDN = new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US");

        using var ecdsaRoot = ECDsa.Create();
        var rootRequest = new CertificateRequest(rootDN, ecdsaRoot, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(caExt);

        using X509Certificate2 root = rootRequest.CreateSelfSigned(notBefore, notAfter);
        using var ecdsaAtt = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attRequest = new CertificateRequest(attDN, ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        attRequest.CertificateExtensions.Add(idFidoGenCeAaGuidExt);

        if (extraExtension is not null)
            attRequest.CertificateExtensions.Add(extraExtension);

        byte[] serial = RandomNumberGenerator.GetBytes(12);

        X509Certificate2 attestnCert;
        using (X509Certificate2 publicOnly = attRequest.Create(root, notBefore, notAfter, serial))
        {
            attestnCert = publicOnly.CopyWithPrivateKey(ecdsaAtt);
        }

        var x5c = new CborArray {
            attestnCert.RawData,
            root.RawData
        };

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Set("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", x5c }
        });

        return await MakeAttestationResponseAsync(null, attestation: attestation);
    }

    [Fact]
    public async Task TestFullEnterpriseSerialNumberIsSurfaced()
    {
        // WebAuthn L3 §8.2.2: id-fido-gen-ce-sernum MAY be present in packed attestations for enterprise use,
        // carrying a unique octet string value per device against a particular AAGUID.
        byte[] deviceSerialNumber = "F1D0-0001"u8.ToArray();

        var credential = await MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeSernum, AsnHelper.GetBlob(deviceSerialNumber), false),
            AttestationConveyancePreference.Enterprise);

        Assert.Equal(deviceSerialNumber, credential.EnterpriseAttestationSerialNumber);
    }

    [Fact]
    public async Task TestFullWithoutSerialNumberReportsNone()
    {
        var credential = await MakeFullPackedAttestationResponseAsync(null, AttestationConveyancePreference.Enterprise);

        Assert.Null(credential.EnterpriseAttestationSerialNumber);
    }

    [Theory]
    [InlineData(AttestationConveyancePreference.None)]
    [InlineData(AttestationConveyancePreference.Indirect)]
    [InlineData(AttestationConveyancePreference.Direct)]
    public async Task TestFullSerialNumberRejectedOutsideEnterpriseAttestation(AttestationConveyancePreference attestation)
    {
        // "This extension MUST NOT be present in non-enterprise attestations."
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeSernum, AsnHelper.GetBlob("F1D0-0001"u8.ToArray()), false),
            attestation));

        Assert.Equal(Fido2ErrorCode.UnexpectedEnterpriseAttestation, ex.Code);
        Assert.Same(Fido2ErrorMessages.UnexpectedEnterpriseAttestation, ex.Message);
    }

    [Fact]
    public async Task TestFullCriticalSerialNumberIsRejected()
    {
        // "This extension MUST NOT be marked as critical"
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeSernum, AsnHelper.GetBlob("F1D0-0001"u8.ToArray()), true),
            AttestationConveyancePreference.Enterprise));

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Same(Fido2ErrorMessages.CriticalEnterpriseAttestationSerialNumber, ex.Message);
    }

    [Fact]
    public async Task TestFullEmptySerialNumberIsRejected()
    {
        // "this extension MUST indicate a unique octet string value per device"
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeSernum, AsnHelper.GetBlob([]), false),
            AttestationConveyancePreference.Enterprise));

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Same(Fido2ErrorMessages.EmptyEnterpriseAttestationSerialNumber, ex.Message);
    }

    [Fact]
    public async Task TestFullFirmwareVersionIsSurfaced()
    {
        // WebAuthn L3 §8.2.1: "The firmware of a particular authenticator model MAY be differentiated using
        // the Extension OID 1.3.6.1.4.1.45724.1.1.5 (id-fido-gen-ce-fw-version). When present, this attribute
        // contains an INTEGER with a non-negative value which is incremented for new firmware release
        // versions."
        var credential = await MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeFwVersion, AsnHelper.GetIntegerBlob(7), false),
            AttestationConveyancePreference.Direct);

        Assert.Equal(7ul, credential.FirmwareVersion);
    }

    [Fact]
    public async Task TestFullWithoutFirmwareVersionReportsNone()
    {
        var credential = await MakeFullPackedAttestationResponseAsync(null, AttestationConveyancePreference.Direct);

        Assert.Null(credential.FirmwareVersion);
    }

    [Theory]
    [InlineData(AttestationConveyancePreference.None)]
    [InlineData(AttestationConveyancePreference.Indirect)]
    [InlineData(AttestationConveyancePreference.Direct)]
    [InlineData(AttestationConveyancePreference.Enterprise)]
    public async Task TestFullFirmwareVersionIsNotRestrictedToEnterpriseAttestation(AttestationConveyancePreference attestation)
    {
        // Unlike id-fido-gen-ce-sernum, this identifies a firmware build rather than a device, so it carries
        // no tracking risk and no conveyance preference forbids it.
        var credential = await MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeFwVersion, AsnHelper.GetIntegerBlob(42), false),
            attestation);

        Assert.Equal(42ul, credential.FirmwareVersion);
    }

    [Fact]
    public async Task TestFullCriticalFirmwareVersionIsRejected()
    {
        // "The extension MUST NOT be marked as critical."
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeFwVersion, AsnHelper.GetIntegerBlob(7), true),
            AttestationConveyancePreference.Direct));

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Same(Fido2ErrorMessages.CriticalFirmwareVersion, ex.Message);
    }

    [Fact]
    public async Task TestFullNegativeFirmwareVersionIsRejected()
    {
        // "an INTEGER with a non-negative value"
        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(() => MakeFullPackedAttestationResponseAsync(
            new X509Extension(oidIdFidoGenCeFwVersion, AsnHelper.GetIntegerBlob(-1), false),
            AttestationConveyancePreference.Direct));

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Same(Fido2ErrorMessages.InvalidFirmwareVersion, ex.Message);
    }

    /// <summary>
    /// Builds a full packed attestation whose ES256 attestation certificate is self-signed with the given subject and
    /// extensions, so a test can vary just the certificate.
    /// </summary>
    private void AddFullAttStmtWithSelfSignedCert(X500DistinguishedName subject, params X509Extension[] extensions)
    {
        var (type, alg, curve) = Fido2Tests._validCOSEParameters[0];

        using var ecdsaAtt = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attRequest = new CertificateRequest(subject, ecdsaAtt, HashAlgorithmName.SHA256);
        foreach (var extension in extensions)
            attRequest.CertificateExtensions.Add(extension);

        using var attestnCert = attRequest.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(2));

        byte[] signature = SignData(type, alg, curve, ecdsa: ecdsaAtt);

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", alg },
            { "sig", signature },
            { "x5c", new CborArray { attestnCert.RawData } }
        });
    }

    [Fact]
    public async Task TestFullAttCertSubjectEmpty()
    {
        AddFullAttStmtWithSelfSignedCert(new X500DistinguishedName(""), notCAExt);

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal(Fido2ErrorMessages.InvalidAttestationCertSubject, ex.Message);
    }

    [Fact]
    public async Task TestFullAttCertAaguidNot16Bytes()
    {
        // OCTET STRING of 3 bytes where the AAGUID's 16 are required
        var shortAaguidExt = new X509Extension(oidIdFidoGenCeAaGuid, [0x04, 0x03, 0xf1, 0xd0, 0xf1], false);
        AddFullAttStmtWithSelfSignedCert(new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US"), notCAExt, shortAaguidExt);

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("id-fido-gen-ce-aaguid extension must be a 16-byte OCTET STRING, got 3 bytes", ex.Message);
    }

    [Fact]
    public async Task TestFullAttCertAaguidNotOctetString()
    {
        // a UTF8String where an OCTET STRING is required
        var textAaguidExt = new X509Extension(oidIdFidoGenCeAaGuid, [0x0c, 0x02, 0x41, 0x42], false);
        AddFullAttStmtWithSelfSignedCert(new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US"), notCAExt, textAaguidExt);

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidAttestation, ex.Code);
        Assert.Equal("id-fido-gen-ce-aaguid extension is not an OCTET STRING", ex.Message);
    }

    [Fact]
    public async Task TestFullAlgDoesNotMatchAttCertKeyType()
    {
        // an EC attestation certificate with an RSA algorithm identifier
        var (type, _, curve) = Fido2Tests._validCOSEParameters[0];

        using var ecdsaAtt = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var attRequest = new CertificateRequest(new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US"), ecdsaAtt, HashAlgorithmName.SHA256);
        attRequest.CertificateExtensions.Add(notCAExt);
        using var attestnCert = attRequest.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(2));

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", COSE.Algorithm.RS256 },
            { "sig", SignData(type, COSE.Algorithm.ES256, curve, ecdsa: ecdsaAtt) },
            { "x5c", new CborArray { attestnCert.RawData } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidCredentialPublicKey, ex.Code);
        Assert.Equal("Algorithm RS256 cannot be used with an EC2 key on curve P256", ex.Message);
    }

    [Fact]
    public async Task TestFullAlgDoesNotMatchRsaAttCertKeyType()
    {
        // an RSA attestation certificate with an ECDSA algorithm identifier
        _credentialPublicKey = Fido2Tests.MakeCredentialPublicKey(Fido2Tests._validCOSEParameters[0]);

        using var rsaAtt = RSA.Create(2048);
        var attRequest = new CertificateRequest(new X500DistinguishedName("CN=Testing, OU=Authenticator Attestation, O=FIDO2-NET-LIB, C=US"), rsaAtt, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        attRequest.CertificateExtensions.Add(notCAExt);
        using var attestnCert = attRequest.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(2));

        _attestationObject.Add("attStmt", new CborMap {
            { "alg", COSE.Algorithm.ES256 },
            { "sig", new byte[64] },
            { "x5c", new CborArray { attestnCert.RawData } }
        });

        var ex = await Assert.ThrowsAsync<Fido2VerificationException>(MakeAttestationResponseAsync);

        Assert.Equal(Fido2ErrorCode.InvalidCredentialPublicKey, ex.Code);
        Assert.Equal("Algorithm ES256 cannot be used with an RSA key", ex.Message);
    }
}

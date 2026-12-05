using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Fido2NetLib.Cbor;
using Fido2NetLib.Exceptions;

#if !FIDO2_DISABLE_NSEC
using NSec.Cryptography;
#endif

namespace Fido2NetLib.Objects;

public sealed class CredentialPublicKey
{
    internal readonly COSE.KeyType _type;
    internal readonly COSE.Algorithm _alg;
    internal readonly CborMap _cpk;
    internal readonly ECDsa? _ecdsa;
    internal readonly RSA? _rsa;
#if !FIDO2_DISABLE_NSEC
    internal readonly NSec.Cryptography.PublicKey? _eddsa;
#endif
#if NET10_0_OR_GREATER
    internal readonly MLDsa? _mldsa;
#endif

    public CredentialPublicKey(byte[] cpk)
        : this((CborMap)CborObject.Decode(cpk)) { }

    public CredentialPublicKey(CborMap cpk)
    {
        _cpk = cpk;
        _type = (COSE.KeyType)(int)cpk[COSE.KeyCommonParameter.KeyType];
        _alg = (COSE.Algorithm)(int)cpk[COSE.KeyCommonParameter.Alg];
        switch (_type)
        {
            case COSE.KeyType.EC2:
                {
                    _ecdsa = CreateECDsa();
                    return;
                }
            case COSE.KeyType.RSA:
                {
                    _rsa = CreateRSA();
                    return;
                }
            case COSE.KeyType.OKP:
                {
#if FIDO2_DISABLE_NSEC
                    throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, EdDsaUnavailable);
#else
                    _eddsa = CreateEdDSA();
                    return;
#endif
                }
            case COSE.KeyType.AKP:
                {
#if NET10_0_OR_GREATER
                    _mldsa = CreateMLDsa();
                    return;
#else
                    throw new Fido2VerificationException(
                        Fido2ErrorCode.UnimplementedAlgorithm,
                        $"Credential public key algorithm {_alg} requires .NET 10 or later, which provides System.Security.Cryptography.MLDsa.");
#endif
                }
        }

        // Reached with a credential public key from the wire, so this is a rejection rather than a bug.
        throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Missing or unknown kty {_type}");
    }

    public CredentialPublicKey(ECDsa ecdsaPublicKey, COSE.Algorithm alg)
    {
        _type = COSE.KeyType.EC2;
        _alg = alg;

        var keyParams = ecdsaPublicKey.ExportParameters(false);

        _cpk = new CborMap
        {
            { COSE.KeyCommonParameter.KeyType, _type },
            { COSE.KeyCommonParameter.Alg, _alg },
            { COSE.KeyTypeParameter.Crv, keyParams.Curve.ToCoseCurve() },
            { COSE.KeyTypeParameter.X, keyParams.Q.X! },
            { COSE.KeyTypeParameter.Y, keyParams.Q.Y! }
        };
        _ecdsa = CreateECDsa();
    }

    public CredentialPublicKey(X509Certificate2 cert, COSE.Algorithm alg)
    {
        var keyAlg = cert.GetKeyAlgorithm();
        _type = COSE.GetKeyTypeFromOid(oid: keyAlg);
        _alg = alg;
        _cpk = new CborMap
        {
            { COSE.KeyCommonParameter.KeyType, _type },
            { COSE.KeyCommonParameter.Alg, _alg }
        };
        switch (_type)
        {
            case COSE.KeyType.RSA:
                {
                    var keyParams = cert.GetRSAPublicKey()!.ExportParameters(false);
                    _cpk.Add(COSE.KeyTypeParameter.N, keyParams.Modulus!);
                    _cpk.Add(COSE.KeyTypeParameter.E, keyParams.Exponent!);
                    _rsa = CreateRSA();
                    break;
                }
            case COSE.KeyType.EC2:
                {
                    var ecDsaPubKey = cert.GetECDsaPublicKey()!;
                    var keyParams = ecDsaPubKey.ExportParameters(false);

                    _cpk.Add(COSE.KeyTypeParameter.Crv, keyParams.Curve.ToCoseCurve());
                    _cpk.Add(COSE.KeyTypeParameter.X, keyParams.Q.X!);
                    _cpk.Add(COSE.KeyTypeParameter.Y, keyParams.Q.Y!);
                    _ecdsa = CreateECDsa();
                    break;
                }
            case COSE.KeyType.OKP:
                {
#if FIDO2_DISABLE_NSEC
                    throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, EdDsaUnavailable);
#else
                    _cpk.Add(COSE.KeyTypeParameter.Crv, COSE.EllipticCurve.Ed25519);
                    _cpk.Add(COSE.KeyTypeParameter.X, cert.PublicKey.EncodedKeyValue.RawData);
                    _eddsa = CreateEdDSA();
                    break;
#endif
                }
            case COSE.KeyType.AKP:
                {
#if NET10_0_OR_GREATER
                    // RFC 9881 makes the subjectPublicKey of an ML-DSA certificate the raw public key, which is also
                    // what RFC 9964 carries at label -1. The key's own OID must name the parameter set alg selects.
                    var expectedOid = _alg switch
                    {
                        COSE.Algorithm.MLDSA44 => "2.16.840.1.101.3.4.3.17",
                        COSE.Algorithm.MLDSA65 => "2.16.840.1.101.3.4.3.18",
                        COSE.Algorithm.MLDSA87 => "2.16.840.1.101.3.4.3.19",
                        _ => throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, $"Credential public key algorithm {_alg} is not supported for AKP keys"),
                    };

                    if (keyAlg != expectedOid)
                        throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Algorithm {_alg} cannot be used with the public key algorithm {keyAlg}");

                    _cpk.Add(COSE.KeyTypeParameter.Pub, cert.PublicKey.EncodedKeyValue.RawData);
                    _mldsa = CreateMLDsa();
                    break;
#else
                    throw new Fido2VerificationException(
                        Fido2ErrorCode.UnimplementedAlgorithm,
                        $"Credential public key algorithm {_alg} requires .NET 10 or later, which provides System.Security.Cryptography.MLDsa.");
#endif
                }
            default:
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Missing or unknown kty {_type}");
        }
    }

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        switch (_type)
        {
            case COSE.KeyType.EC2:
                // The signature is the DER Ecdsa-Sig-Value of WebAuthn §6.5.6; a malformed one simply fails to verify.
                return _ecdsa!.VerifyData(data, signature, CryptoUtils.HashAlgFromCOSEAlg(_alg), DSASignatureFormat.Rfc3279DerSequence);

            case COSE.KeyType.RSA:
                return _rsa!.VerifyData(data, signature, CryptoUtils.HashAlgFromCOSEAlg(_alg), Padding);

            case COSE.KeyType.OKP:
#if FIDO2_DISABLE_NSEC
                throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, EdDsaUnavailable);
#else
                return SignatureAlgorithm.Ed25519.Verify(_eddsa!, data, signature);
#endif

            case COSE.KeyType.AKP:
#if NET10_0_OR_GREATER
                // ML-DSA signs the message directly; there is no separate digest step to select, and the
                // signature is the fixed-size FIPS 204 encoding rather than a DER structure to unwrap.
                return _mldsa!.VerifyData(data, signature);
#else
                throw new Fido2VerificationException(
                    Fido2ErrorCode.UnimplementedAlgorithm,
                    $"Credential public key algorithm {_alg} requires .NET 10 or later, which provides System.Security.Cryptography.MLDsa.");
#endif
        }

        throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Missing or unknown kty {_type}");
    }

    internal RSA CreateRSA()
    {
        if (_type != COSE.KeyType.RSA)
        {
            throw new InvalidOperationException($"Must be a RSA key. Was {_type}");
        }

        return RSA.Create(new RSAParameters
        {
            Modulus = (byte[])_cpk[COSE.KeyTypeParameter.N],
            Exponent = (byte[])_cpk[COSE.KeyTypeParameter.E]
        });
    }

    public ECDsa CreateECDsa()
    {
        if (_type != COSE.KeyType.EC2)
        {
            throw new InvalidOperationException($"Must be a EC2 key. Was {_type}");
        }

        // WebAuthn L3 §5.8.5 requires every EC2 credential public key to use the uncompressed point form, so
        // both coordinates must be present as byte strings. A compressed key encodes y as a boolean sign bit.
        if (_cpk[COSE.KeyTypeParameter.X] is not CborByteString x || _cpk[COSE.KeyTypeParameter.Y] is not CborByteString y)
        {
            throw new Fido2VerificationException(
                Fido2ErrorCode.InvalidCredentialPublicKey,
                $"EC2 credential public key with algorithm {_alg} must use the uncompressed point form");
        }

        var point = new ECPoint
        {
            X = x.Value,
            Y = y.Value,
        };

        ECCurve curve;
        int coordinateSize;

        // https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves
        // A fully-specified algorithm (ESP256/ESP384/ESP512) fixes its own curve, so crv carries no information
        // for it and is not consulted.
        switch (_alg)
        {
            case COSE.Algorithm.ESP256:
                curve = ECCurve.NamedCurves.nistP256;
                coordinateSize = 32;
                break;
            case COSE.Algorithm.ESP384:
                curve = ECCurve.NamedCurves.nistP384;
                coordinateSize = 48;
                break;
            case COSE.Algorithm.ESP512:
                curve = ECCurve.NamedCurves.nistP521;
                coordinateSize = 66;
                break;
            default:
                (curve, coordinateSize) = CurveFromAlgAndCrv();
                break;
        }

        // Coordinates of the wrong length are attacker-reachable (a credential public key in authenticator data,
        // or an attestation statement's alg paired with its certificate's key) and must be rejected here with a
        // precise, consistent error. Left unchecked, ECDsa.Create's own validation of a malformed ECPoint differs
        // by platform crypto backend -- OpenSSL tolerates lengths CNG (Windows) rejects -- so which exception
        // surfaces, and from where, would otherwise depend on the host OS.
        if (point.X!.Length != coordinateSize)
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"EC2 credential public key x-coordinate must be {coordinateSize} bytes, got {point.X.Length}");

        if (point.Y!.Length != coordinateSize)
            throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"EC2 credential public key y-coordinate must be {coordinateSize} bytes, got {point.Y.Length}");

        // ECDsa.Create validates that the point actually lies on the curve, which WebAuthn L3 §5.8.5 calls out
        // as being at particular risk of falling between a crypto library and its caller.
        return ECDsa.Create(new ECParameters
        {
            Q = point,
            Curve = curve
        });
    }

    private (ECCurve Curve, int CoordinateSize) CurveFromAlgAndCrv()
    {
        var crv = (COSE.EllipticCurve)(int)_cpk[COSE.KeyTypeParameter.Crv]!;

        switch ((_alg, crv))
        {
            case (COSE.Algorithm.ES256K, COSE.EllipticCurve.P256K):
                if (OperatingSystem.IsMacOS()) // see https://github.com/dotnet/runtime/issues/47770
                {
                    throw new PlatformNotSupportedException("The secP256k1 curve is not supported on macOS");
                }

                return (ECCurve.CreateFromFriendlyName("secP256k1"), 32);
            case (COSE.Algorithm.ES256, COSE.EllipticCurve.P256):
                return (ECCurve.NamedCurves.nistP256, 32);
            case (COSE.Algorithm.ES384, COSE.EllipticCurve.P384):
                return (ECCurve.NamedCurves.nistP384, 48);
            case (COSE.Algorithm.ES512, COSE.EllipticCurve.P521):
                return (ECCurve.NamedCurves.nistP521, 66);
            default:
                // ES256/ES384/ES512 each pin their curve (WebAuthn L3 §5.8.5), so a mismatched pair is a
                // malformed key rather than an unsupported one. Also reached with attacker-chosen values when
                // an attestation statement's alg is paired with its certificate's key.
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Algorithm {_alg} cannot be used with an EC2 key on curve {crv}");
        }
    }

    internal RSASignaturePadding Padding
    {
        get
        {
            if (_type != COSE.KeyType.RSA)
            {
                throw new InvalidOperationException($"Must be a RSA key. Was {_type}");
            }

            switch (_alg) // https://www.iana.org/assignments/cose/cose.xhtml#algorithms
            {
                case COSE.Algorithm.PS256:
                case COSE.Algorithm.PS384:
                case COSE.Algorithm.PS512:
                    return RSASignaturePadding.Pss;

                case COSE.Algorithm.RS1:
                case COSE.Algorithm.RS256:
                case COSE.Algorithm.RS384:
                case COSE.Algorithm.RS512:
                    return RSASignaturePadding.Pkcs1;
                default:
                    throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Algorithm {_alg} cannot be used with an RSA key");
            }
        }
    }

#if FIDO2_DISABLE_NSEC
    /// <summary>
    /// Message used wherever an EdDSA operation is refused because the library was built with
    /// <c>DisableNSec=true</c>.
    /// </summary>
    private const string EdDsaUnavailable =
        "EdDSA is not available: this build of Fido2 was compiled with DisableNSec=true, which omits the "
        + "NSec.Cryptography dependency that provides Ed25519.";
#else
    internal NSec.Cryptography.PublicKey CreateEdDSA()
    {
        if (_type != COSE.KeyType.OKP)
        {
            throw new InvalidOperationException($"Must be a OKP key. Was {_type}");
        }

        // https://www.iana.org/assignments/cose/cose.xhtml#algorithms
        switch (_alg)
        {
            case COSE.Algorithm.EdDSA:
                // WebAuthn L3 §5.8.5: "Keys with algorithm -8 (EdDSA) MUST specify 6 (Ed25519) as the crv
                // parameter." An Ed448 key is expected to declare the fully-specified algorithm -53 instead.
                var crv = (COSE.EllipticCurve)(int)_cpk[COSE.KeyTypeParameter.Crv];

                if (crv is not COSE.EllipticCurve.Ed25519)
                {
                    throw new Fido2VerificationException(
                        Fido2ErrorCode.InvalidCredentialPublicKey,
                        $"Credential public key algorithm EdDSA must specify curve Ed25519, was {crv}");
                }

                goto case COSE.Algorithm.Ed25519;

            case COSE.Algorithm.Ed25519:
                return NSec.Cryptography.PublicKey.Import(SignatureAlgorithm.Ed25519, (byte[])_cpk[COSE.KeyTypeParameter.X], KeyBlobFormat.RawPublicKey);

            case COSE.Algorithm.Ed448:
                throw new Fido2VerificationException(Fido2ErrorCode.UnimplementedAlgorithm, "Ed448 is not yet supported. NSec.Cryptography library version does not include Ed448 support.");

            default:
                throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Algorithm {_alg} cannot be used with an OKP key");
        }
    }
#endif

#if NET10_0_OR_GREATER
    /// <summary>
    /// Imports an <see cref="COSE.KeyType.AKP"/> credential public key as an ML-DSA key.
    /// </summary>
    /// <remarks>
    /// RFC 9964 carries the public key as a single byte string at label -1, in the FIPS 204 encoding, which is
    /// exactly what <see cref="MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm, byte[])"/> takes. The algorithm fixes
    /// the parameter set, so nothing else in the key selects it.
    /// </remarks>
    internal MLDsa CreateMLDsa()
    {
        if (_type != COSE.KeyType.AKP)
        {
            throw new InvalidOperationException($"Must be an AKP key. Was {_type}");
        }

        var parameterSet = _alg switch
        {
            COSE.Algorithm.MLDSA44 => MLDsaAlgorithm.MLDsa44,
            COSE.Algorithm.MLDSA65 => MLDsaAlgorithm.MLDsa65,
            COSE.Algorithm.MLDSA87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new Fido2VerificationException(
                Fido2ErrorCode.UnimplementedAlgorithm,
                $"Credential public key algorithm {_alg} is not supported for AKP keys")
        };

        if (!MLDsa.IsSupported)
        {
            throw new Fido2VerificationException(
                Fido2ErrorCode.UnimplementedAlgorithm,
                $"Credential public key algorithm {_alg} is not available: this platform does not implement ML-DSA.");
        }

        // The indexer throws when the label is absent, so go through TryGetValue: a key that arrives from
        // the wire without pub is malformed input to be rejected, not a missing-key bug to surface.
        if (!_cpk.TryGetValue(new CborInteger((int)COSE.KeyTypeParameter.Pub), out var pubValue)
            || pubValue is not CborByteString pub)
        {
            throw new Fido2VerificationException(
                Fido2ErrorCode.InvalidCredentialPublicKey,
                "AKP credential public key is missing the pub parameter, or it is not a byte string");
        }

        try
        {
            return MLDsa.ImportMLDsaPublicKey(parameterSet, (byte[])pub);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            // A key of the wrong length for the parameter set the algorithm names raises ArgumentException,
            // which must not reach the caller as-is.
            throw new Fido2VerificationException(
                Fido2ErrorCode.InvalidCredentialPublicKey,
                $"AKP credential public key is not a valid {_alg} public key", ex);
        }
    }

#endif
    public static CredentialPublicKey Decode(ReadOnlyMemory<byte> cpk, out int bytesRead)
    {
        var map = (CborMap)CborObject.Decode(cpk, out bytesRead);

        return new CredentialPublicKey(map);
    }

    public byte[] GetBytes() => _cpk.Encode();

    public bool IsSameAlg(COSE.Algorithm alg) => _alg.Equals(alg);

    public CborMap GetCborObject() => _cpk;
}

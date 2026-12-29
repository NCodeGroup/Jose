// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Cose;

/// <summary>
/// Contains the header parameter labels of CBOR Object Signing and Encryption (COSE, RFC 9052 §3.1) that this library
/// knows. The labels are the known ones, never all of them: a header carries any integer or text label.
/// </summary>
/// <seealso href="/guides/cose-and-cwt/"/>
[PublicAPI]
public static class CoseHeaderLabels
{
    /// <summary>
    /// The <c>alg</c> parameter, the algorithm of the layer.
    /// </summary>
    public const long Algorithm = 1;

    /// <summary>
    /// The <c>crit</c> parameter, the labels a recipient of the message must understand.
    /// </summary>
    public const long Critical = 2;

    /// <summary>
    /// The <c>content type</c> parameter.
    /// </summary>
    public const long ContentType = 3;

    /// <summary>
    /// The <c>kid</c> parameter, a key identifier.
    /// </summary>
    public const long KeyId = 4;

    /// <summary>
    /// The <c>IV</c> parameter, an initialization vector.
    /// </summary>
    public const long InitializationVector = 5;

    /// <summary>
    /// The <c>Partial IV</c> parameter, the varying part of an initialization vector.
    /// </summary>
    public const long PartialInitializationVector = 6;

    /// <summary>
    /// The <c>Countersignature version 2</c> parameter, one full countersignature or an array of them (RFC 9338 §2).
    /// The library writes it.
    /// </summary>
    public const long Countersignature = 11;

    /// <summary>
    /// The <c>Countersignature0 version 2</c> parameter, an abbreviated countersignature (RFC 9338 §3.2). The library
    /// writes it.
    /// </summary>
    public const long Countersignature0 = 12;

    /// <summary>
    /// The <c>CWT Claims</c> parameter (RFC 9597).
    /// </summary>
    public const long CwtClaims = 15;

    /// <summary>
    /// The <c>typ</c> parameter, the type of the content (RFC 9596).
    /// </summary>
    public const long Type = 16;

    /// <summary>
    /// The <c>x5bag</c> parameter, an unordered bag of X.509 certificates (RFC 9360).
    /// </summary>
    public const long X509Bag = 32;

    /// <summary>
    /// The <c>x5chain</c> parameter, an ordered chain of X.509 certificates (RFC 9360).
    /// </summary>
    public const long X509Chain = 33;

    /// <summary>
    /// The <c>x5t</c> parameter, a hash algorithm identifier and the hash of an X.509 certificate (RFC 9360).
    /// </summary>
    public const long X509Thumbprint = 34;

    /// <summary>
    /// The <c>x5u</c> parameter, a URI that refers to an X.509 certificate (RFC 9360).
    /// </summary>
    public const long X509Url = 35;

    /// <summary>
    /// The <c>ephemeral key</c> parameter of a recipient, the sender's ephemeral public key as a COSE_Key (RFC 9053
    /// §6.3.1). The library writes it.
    /// </summary>
    public const long EphemeralKey = -1;

    /// <summary>
    /// The <c>static key</c> parameter of an ECDH-SS recipient, the sender's static public key as a COSE_Key (RFC 9053
    /// §6.3.1). The library writes it.
    /// </summary>
    public const long StaticKey = -2;

    /// <summary>
    /// The <c>static key id</c> parameter of an ECDH-SS recipient, the key identifier of the sender's static key (RFC
    /// 9053 §6.3.1). The library writes it.
    /// </summary>
    public const long StaticKeyId = -3;

    /// <summary>
    /// The <c>salt</c> parameter of a recipient, the salt of its key derivation (RFC 9053 §5.1).
    /// </summary>
    public const long Salt = -20;

    /// <summary>
    /// The <c>PartyU identity</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyUIdentity = -21;

    /// <summary>
    /// The <c>PartyU nonce</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyUNonce = -22;

    /// <summary>
    /// The <c>PartyU other</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyUOther = -23;

    /// <summary>
    /// The <c>PartyV identity</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyVIdentity = -24;

    /// <summary>
    /// The <c>PartyV nonce</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyVNonce = -25;

    /// <summary>
    /// The <c>PartyV other</c> parameter of a recipient (RFC 9053 §5.2).
    /// </summary>
    public const long PartyVOther = -26;
}

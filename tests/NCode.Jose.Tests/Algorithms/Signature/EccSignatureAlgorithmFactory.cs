// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Jose.Algorithms;
using NCode.Jose.Algorithms.Signature;
using NCode.Secrets.KeyTypes;

namespace NCode.Jose.Tests.Algorithms.Signature;

/// <summary>
/// Creates an <see cref="EccSignatureAlgorithm"/> bound to a curve, sized as the curve of its hash's strength is: P-256
/// for SHA-256, P-384 for SHA-384 and P-521 for SHA-512. A curve the elliptic-curve catalog holds is named as the
/// catalog names it, which is the name a key on it carries.
/// </summary>
internal static class EccSignatureAlgorithmFactory
{
    public static EccSignatureAlgorithm Create(
        string algorithmName,
        ECCurve curve,
        HashAlgorithmName hashAlgorithmName
    )
    {
        var curveSizeBits = hashAlgorithmName.GetHashSizeBits() switch
        {
            512 => 521,
            var hashSizeBits => hashSizeBits,
        };

        var specification = BaseTests.EccCurveCatalog.TryGetByCurve(curve, out var known)
            ? known
            : new EccCurveSpecification
            {
                CurveName = curve.Oid.FriendlyName ?? curve.Oid.Value ?? algorithmName,
                CurveSizeBits = curveSizeBits,
                Curve = curve,
                Domain = EccCurveDomain.FromCurve(curve),
            };

        return new EccSignatureAlgorithm(
            new EccSignatureAlgorithmSpecification
            {
                Name = algorithmName,
                Curve = specification,
                HashAlgorithmName = hashAlgorithmName,
            }
        );
    }
}

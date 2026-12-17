// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Cwt.Tests;

/// <summary>
/// The CWT examples of RFC 8392 Appendix A, as the RFC publishes them and as the cose-wg Examples repository's
/// <c>CWT</c> folder gives them.
/// </summary>
public static class CwtVectors
{
    /// <summary>
    /// The cose-wg Examples <c>CWT/A_3.json</c> message: RFC 8392 Appendix A.3's signed CWT without the <c>kid</c> of
    /// its unprotected bucket.
    /// </summary>
    public const string SignedCwt =
        "D28443A10126A05850A70175636F61703A2F2F61732E6578616D706C652E636F6D02656572696B77037818636F61703A2F2F6C696768742E6578616D706C652E636F6D041A5612AEB0051A5610D9F0061A5610D9F007420B7158405427C1FF28D23FBAD1F29C4C7C6A555E601D6FA29F9179BC3D7438BACACA5ACD08C8D4D4F96131680C429A01F85951ECEE743A52B9B63632C57209120E1C9E30";

    /// <summary>
    /// The cose-wg Examples <c>CWT/A_4.json</c> message: RFC 8392 Appendix A.4's MACed CWT without its CWT tag and
    /// without the <c>kid</c> of its unprotected bucket.
    /// </summary>
    public const string MacedCwt =
        "D18443A10104A05850A70175636F61703A2F2F61732E6578616D706C652E636F6D02656572696B77037818636F61703A2F2F6C696768742E6578616D706C652E636F6D041A5612AEB0051A5610D9F0061A5610D9F007420B7148093101EF6D789200";

    /// <summary>
    /// RFC 8392 Appendix A.3: the signed CWT, signed with ES256 by the P-256 key <c>AsymmetricECDSA256</c>.
    /// </summary>
    public const string Rfc8392A3SignedCwt =
        "D28443A10126A104524173796D6D657472696345434453413235365850A70175636F61703A2F2F61732E6578616D706C652E636F6D02656572696B77037818636F61703A2F2F6C696768742E6578616D706C652E636F6D041A5612AEB0051A5610D9F0061A5610D9F007420B7158405427C1FF28D23FBAD1F29C4C7C6A555E601D6FA29F9179BC3D7438BACACA5ACD08C8D4D4F96131680C429A01F85951ECEE743A52B9B63632C57209120E1C9E30";

    /// <summary>
    /// RFC 8392 Appendix A.4: the MACed CWT under the CWT tag 61, authenticated with HMAC 256/64 by the 256-bit key
    /// <c>Symmetric256</c>.
    /// </summary>
    public const string Rfc8392A4MacedCwt =
        "D83DD18443A10104A1044C53796D6D65747269633235365850A70175636F61703A2F2F61732E6578616D706C652E636F6D02656572696B77037818636F61703A2F2F6C696768742E6578616D706C652E636F6D041A5612AEB0051A5610D9F0061A5610D9F007420B7148093101EF6D789200";

    /// <summary>
    /// RFC 8392 Appendix A.7: the MACed CWT whose claims set holds only the floating-point <c>iat</c> 1443944944.5,
    /// authenticated with HMAC 256/64 by the 256-bit key <c>Symmetric256</c>.
    /// </summary>
    public const string Rfc8392A7MacedCwt =
        "D18443A10104A1044C53796D6D65747269633235364BA106FB41D584367C20000048B8816F34C0542892";

    /// <summary>
    /// Gets an instant within the lifetime of the claims set of RFC 8392 Appendix A.1, which its signed and MACed
    /// examples carry.
    /// </summary>
    public static DateTimeOffset RfcTime { get; } = new(2015, 10, 5, 0, 0, 0, TimeSpan.Zero);
}

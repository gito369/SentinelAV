
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Sentinel.Core.Engine;

/// <summary>
/// Ed25519 signatures for the signature-update manifest (RFC 8032, pure Ed25519).
/// The trust anchor is a raw 32-byte public key compiled into the application;
/// the matching private key is never shipped and signs manifests offline.
/// </summary>
public static class Ed25519Verifier
{
    public const int PublicKeySize = 32;
    public const int SignatureSize = 64;

    public static bool IsValidPublicKeyHex(string? hex)
    {
        var bytes = TryParseHex(hex);
        return bytes != null && bytes.Length == PublicKeySize;
    }

    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey == null || publicKey.Length != PublicKeySize) return false;
        if (message == null || signature == null || signature.Length != SignatureSize) return false;
        try
        {
            var verifier = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyHex(string publicKeyHex, string message, string signatureBase64)
    {
        var key = TryParseHex(publicKeyHex);
        if (key == null) return false;
        byte[] sig;
        try { sig = Convert.FromBase64String((signatureBase64 ?? "").Trim()); }
        catch { return false; }
        return Verify(key, Encoding.UTF8.GetBytes(message ?? ""), sig);
    }

    /// <summary>Normalises hex (trim, strip spaces/colons, lowercase) and returns the bytes, or null.</summary>
    public static byte[]? TryParseHex(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex)) return null;
        var sb = new StringBuilder(hex!.Length);
        foreach (var c in hex)
        {
            if (c is ' ' or ':' or '-' or '\t' or '\r' or '\n') continue;
            sb.Append(c);
        }
        if (sb.Length == 0 || sb.Length % 2 != 0) return null;
        try { return Convert.FromHexString(sb.ToString()); }
        catch { return null; }
    }
}

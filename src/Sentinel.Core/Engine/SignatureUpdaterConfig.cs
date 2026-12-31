namespace Sentinel.Core.Engine;

/// <summary>
/// Trust anchor for signature updates: the raw Ed25519 public key (hex) that manifest
/// signatures are verified against. The matching private key is held offline by the
/// publisher and is never part of the repository or the release package.
/// Rotating this value requires shipping a new application build.
/// </summary>
public static class SignatureUpdaterConfig
{
    public const string TrustedPublicKeyHex = "918017fdb7cc5342c97671a55b70ec36d537d43a4dbd977b74d8fa040c4909ac";
}

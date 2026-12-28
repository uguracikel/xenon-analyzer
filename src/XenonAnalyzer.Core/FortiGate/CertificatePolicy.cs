using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace XenonAnalyzer.Core.FortiGate;

/// <summary>FortiGate HTTPS sertifikasının nasıl doğrulanacağı. Hiçbir modda sertifika otomatik güvenilir kabul edilmez.</summary>
public enum CertificateMode
{
    /// <summary>Henüz karar verilmedi: hiçbir bağlantıya izin verilmez (yalnızca sertifika bilgisi okunur).</summary>
    NotConfigured = 0,

    /// <summary>Windows/işletim sistemi güven deposu ile tam doğrulama (zincir + ad).</summary>
    System = 1,

    /// <summary>Kullanıcının panelde gördüğü ve onayladığı sertifikanın SHA-256 parmak izi birebir eşleşmeli.</summary>
    Pinned = 2,

    /// <summary>Kullanıcının yüklediği CA (veya sertifika) ile zincir doğrulaması.</summary>
    CustomCa = 3,
}

public sealed record CertificateInfo(
    string Subject,
    string Issuer,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string Sha256,
    bool SelfSigned);

public sealed record CertificateDecision(bool Accepted, string? Reason);

/// <summary>
/// FortiGate sertifikası doğrulama kuralları (saf mantık, birim testli).
/// </summary>
public static class CertificatePolicy
{
    public static string Sha256Fingerprint(X509Certificate2 cert)
        => Convert.ToHexString(SHA256.HashData(cert.RawData));

    /// <summary>"AB:CD:..." veya boşluklu/küçük harfli yazımları normalleştirir.</summary>
    public static string NormalizeFingerprint(string fp)
        => new string(fp.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();

    public static CertificateInfo Describe(X509Certificate2 cert) => new(
        cert.Subject,
        cert.Issuer,
        cert.NotBefore.ToUniversalTime(),
        cert.NotAfter.ToUniversalTime(),
        Sha256Fingerprint(cert),
        cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData));

    /// <param name="sslErrors">İşletim sisteminin bildirdiği hatalar (System modunda belirleyicidir).</param>
    /// <param name="pinnedSha256">Pinned modunda onaylanan parmak izi.</param>
    /// <param name="caPem">CustomCa modunda kullanıcının yüklediği PEM.</param>
    /// <param name="allowNameMismatch">IP ile bağlanıldığında sertifika adının eşleşmemesine izin ver (CustomCa).</param>
    public static CertificateDecision Evaluate(
        X509Certificate2 cert,
        SslPolicyErrors sslErrors,
        CertificateMode mode,
        string? pinnedSha256,
        string? caPem,
        bool allowNameMismatch,
        DateTimeOffset now)
    {
        if (now < cert.NotBefore.ToUniversalTime() || now > cert.NotAfter.ToUniversalTime())
            return new(false, $"Sertifika geçerlilik süresi dışında ({cert.NotBefore:yyyy-MM-dd} – {cert.NotAfter:yyyy-MM-dd}).");

        switch (mode)
        {
            case CertificateMode.NotConfigured:
                return new(false, "Sertifika henüz onaylanmadı. Cihazlar sayfasında sertifikayı inceleyip onaylayın.");

            case CertificateMode.System:
                return sslErrors == SslPolicyErrors.None
                    ? new(true, null)
                    : new(false, $"Sertifika sistem güven deposuna göre geçersiz ({sslErrors}). FortiGate kendinden imzalı sertifika kullanıyorsa 'parmak izi' veya 'CA yükle' modunu seçin.");

            case CertificateMode.Pinned:
                if (string.IsNullOrWhiteSpace(pinnedSha256)) return new(false, "Onaylı parmak izi kayıtlı değil.");
                var actual = Sha256Fingerprint(cert);
                return string.Equals(actual, NormalizeFingerprint(pinnedSha256), StringComparison.Ordinal)
                    ? new(true, null)
                    : new(false, $"Sertifika parmak izi onaylananla eşleşmiyor (beklenen {Short(pinnedSha256)}, gelen {Short(actual)}). Sertifika değiştiyse yeniden inceleyip onaylayın.");

            case CertificateMode.CustomCa:
                if (string.IsNullOrWhiteSpace(caPem)) return new(false, "CA sertifikası yüklenmemiş.");
                if (!allowNameMismatch && sslErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                    return new(false, "Sertifika adı bağlanılan adresle eşleşmiyor (IP ile bağlanıyorsanız 'ad uyuşmazlığına izin ver' seçeneğini açın).");
                X509Certificate2Collection anchors;
                try
                {
                    anchors = new X509Certificate2Collection();
                    anchors.ImportFromPem(caPem);
                    if (anchors.Count == 0) return new(false, "Yüklenen PEM içinde sertifika bulunamadı.");
                }
                catch (CryptographicException ex)
                {
                    return new(false, "CA sertifikası okunamadı: " + ex.Message);
                }

                // Yüklenen sertifika doğrudan sunucu sertifikasının kendisiyse kabul et
                if (anchors.Cast<X509Certificate2>().Any(a => a.RawData.AsSpan().SequenceEqual(cert.RawData)))
                    return new(true, null);

                using (var chain = new X509Chain())
                {
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.AddRange(anchors);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.VerificationTime = now.UtcDateTime;
                    var ok = chain.Build(cert);
                    return ok
                        ? new(true, null)
                        : new(false, "Sertifika yüklenen CA tarafından imzalanmamış: " +
                                     string.Join(", ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct()));
                }

            default:
                return new(false, "Bilinmeyen sertifika modu.");
        }
    }

    private static string Short(string fp)
    {
        var n = NormalizeFingerprint(fp);
        return n.Length > 16 ? n[..16] + "…" : n;
    }
}

using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Garry.Control4.Jailbreak.Utility
{
    /// <summary>
    /// Certificate and key operations the jailbreak used to shell out to openssl.exe for. Composer
    /// 2026.11 no longer bundles openssl.exe, so these run in managed code (.NET 4.7.2) instead.
    /// The CA and JWT keys persist as PKCS#12 (.pfx) because 4.7.2 can't export a private key as PEM;
    /// public certs stay PEM, which the controller patch and Composer expect.
    /// </summary>
    internal static class CryptoProvider
    {
        private const int KeyBits = 2048;
        private static readonly RSASignaturePadding Padding = RSASignaturePadding.Pkcs1;
        private static readonly HashAlgorithmName Hash = HashAlgorithmName.SHA256;

        // CNG key: the legacy RSACryptoServiceProvider default CSP can't produce SHA-256
        // signatures, which every certificate here is signed with.
        private static RSA NewKey() => new RSACng(KeyBits);

        // UTF8String keeps the CN's '@'/'_' from falling back to BMPString (whose NUL bytes make the OS 4.3
        // director read an empty CN). Reversed matches openssl's X.500 RDN order (C..CN); .NET's default
        // (CN..C) is rejected by Composer's license-subject validator.
        private static X500DistinguishedName Dn(string subject) =>
            new X500DistinguishedName(subject,
                X500DistinguishedNameFlags.UseUTF8Encoding | X500DistinguishedNameFlags.Reversed);

        /// <summary>Self-signed CA (CA:TRUE, keyCertSign) carrying its private key.</summary>
        public static X509Certificate2 CreateCa(string subject, int days)
        {
            var key = NewKey();
            var req = new CertificateRequest(Dn(subject), key, Hash, Padding);

            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign,
                false));
            var ski = new X509SubjectKeyIdentifierExtension(req.PublicKey, false);
            req.CertificateExtensions.Add(ski);
            req.CertificateExtensions.Add(AuthorityKeyId(ski));

            var now = DateTimeOffset.UtcNow;
            return req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(days));
        }

        /// <summary>
        /// Leaf certificate signed by <paramref name="ca"/>: clientAuth + serverAuth EKU,
        /// a DNS SAN, CA:FALSE. Returned with its private key attached so it can be bundled.
        /// </summary>
        public static X509Certificate2 CreateLeafSignedBy(X509Certificate2 ca, string subject, string sanDns, int days)
        {
            var key = NewKey();
            var req = new CertificateRequest(Dn(subject), key, Hash, Padding);

            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection
                {
                    new Oid("1.3.6.1.5.5.7.3.2"), // clientAuth
                    new Oid("1.3.6.1.5.5.7.3.1")  // serverAuth
                },
                false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(sanDns);
            req.CertificateExtensions.Add(san.Build());

            var now = DateTimeOffset.UtcNow;
            using (var signed = req.Create(ca, now.AddMinutes(-5), now.AddDays(days), NewSerial()))
                return signed.CopyWithPrivateKey(key);
        }

        /// <summary>Plain self-signed certificate carrying its private key (used for the JWT signer).</summary>
        public static X509Certificate2 CreateSelfSigned(string subject, int days)
        {
            var key = NewKey();
            var req = new CertificateRequest(Dn(subject), key, Hash, Padding);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));

            var now = DateTimeOffset.UtcNow;
            return req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(days));
        }

        public static void SavePfx(string path, X509Certificate2 cert, string password) =>
            File.WriteAllBytes(path, cert.Export(X509ContentType.Pkcs12, password));

        public static X509Certificate2 LoadPfx(string path, string password) =>
            new X509Certificate2(path, password, X509KeyStorageFlags.Exportable);

        /// <summary>
        /// PKCS#12 bundle of the leaf (with key) plus the CA public cert, matching
        /// openssl's <c>pkcs12 -export ... -certfile public.pem</c>. The CA private key is
        /// never included.
        /// </summary>
        public static byte[] ExportPkcs12Bundle(X509Certificate2 leafWithKey, X509Certificate2 ca, string password)
        {
            var bundle = new X509Certificate2Collection
            {
                leafWithKey,
                new X509Certificate2(ca.RawData)
            };
            return bundle.Export(X509ContentType.Pkcs12, password);
        }

        /// <summary>PEM of the public certificate (4.7.2 has no ExportCertificatePem).</summary>
        public static string ToCertPem(X509Certificate2 cert) =>
            "-----BEGIN CERTIFICATE-----\n" +
            Convert.ToBase64String(cert.RawData, Base64FormattingOptions.InsertLineBreaks) +
            "\n-----END CERTIFICATE-----\n";

        /// <summary>RS256 signature, matching openssl <c>dgst -sha256 -sign</c>.</summary>
        public static byte[] SignRs256(X509Certificate2 certWithKey, byte[] data)
        {
            using (var rsa = certWithKey.GetRSAPrivateKey())
                return rsa.SignData(data, Hash, Padding);
        }

        private static byte[] NewSerial()
        {
            var serial = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(serial);
            serial[0] &= 0x7F; // positive DER integer
            if (serial[0] == 0) serial[0] = 0x01;
            return serial;
        }

        // AuthorityKeyIdentifier (keyid) from an SKI — there is no managed extension type for it
        // before .NET 7. ASN.1: SEQUENCE { [0] <keyIdentifier> }.
        private static X509Extension AuthorityKeyId(X509SubjectKeyIdentifierExtension ski)
        {
            var keyId = HexToBytes(ski.SubjectKeyIdentifier);
            var value = new byte[keyId.Length + 4];
            value[0] = 0x30;                     // SEQUENCE
            value[1] = (byte)(keyId.Length + 2);
            value[2] = 0x80;                     // context-specific [0], keyIdentifier
            value[3] = (byte)keyId.Length;
            Array.Copy(keyId, 0, value, 4, keyId.Length);
            return new X509Extension("2.5.29.35", value, false);
        }

        private static byte[] HexToBytes(string hex)
        {
            var bytes = new byte[hex.Length / 2];
            for (var i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return bytes;
        }
    }
}

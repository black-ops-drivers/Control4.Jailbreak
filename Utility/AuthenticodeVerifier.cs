using System;
using System.Runtime.InteropServices;

namespace Garry.Control4.Jailbreak.Utility
{
    /// <summary>
    /// Verifies a file's Authenticode signature via WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2).
    /// Returns true only when the file is signed and the signing cert chains to a root the machine
    /// trusts. Revocation checking is disabled so the check makes no network calls.
    /// </summary>
    internal static class AuthenticodeVerifier
    {
        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
            new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_SAFER_FLAG = 0x100;

        private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
        private const uint TRUST_E_BAD_DIGEST = 0x80096010;
        private const uint TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004;
        private const uint CERT_E_UNTRUSTEDROOT = 0x800B0109;
        private const uint CERT_E_EXPIRED = 0x800B0101;
        private const uint CERT_E_REVOKED = 0x800B010C;

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint WinVerifyTrust(IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

        public static bool IsTrusted(string path, out string error)
        {
            error = null;

            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)),
                pcwszFilePath = path,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };

            var pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            var pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
            try
            {
                Marshal.StructureToPtr(fileInfo, pFile, false);

                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pFile = pFile,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_SAFER_FLAG
                };
                Marshal.StructureToPtr(data, pData, false);

                uint result;
                try
                {
                    result = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                }
                finally
                {
                    // Release the state data WinVerifyTrust allocated during VERIFY.
                    var close = (WINTRUST_DATA)Marshal.PtrToStructure(pData, typeof(WINTRUST_DATA));
                    close.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(close, pData, false);
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                }

                if (result == 0) return true;
                error = Describe(result);
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(pFile);
                Marshal.FreeHGlobal(pData);
            }
        }

        private static string Describe(uint status)
        {
            switch (status)
            {
                case TRUST_E_NOSIGNATURE: return "file is not signed";
                case TRUST_E_BAD_DIGEST: return "signature does not match the file (tampered)";
                case TRUST_E_SUBJECT_NOT_TRUSTED: return "signature is not trusted";
                case CERT_E_UNTRUSTEDROOT: return "signing certificate does not chain to a trusted root";
                case CERT_E_EXPIRED: return "signing certificate has expired";
                case CERT_E_REVOKED: return "signing certificate was revoked";
                default: return $"WinVerifyTrust error 0x{status:X8}";
            }
        }
    }
}

using System;
using System.Collections.Generic;
using UnityEngine;

namespace IosReinforce.Security
{
    public static class SecureStringService
    {
        private static readonly Dictionary<string, string> Cache = new Dictionary<string, string>();
        private static SecureStringDatabase database;

        public static string Resolve(string key)
        {
            if (string.IsNullOrWhiteSpace(key))
            {
                return string.Empty;
            }

            if (!SecurityPolicyManager.IsFeatureEnabled(SecurityFeature.StringEncryption))
            {
                return key;
            }

            if (Cache.TryGetValue(key, out string value))
            {
                return value;
            }

            EnsureDatabase();
            if (database == null)
            {
                Debug.LogWarning("[Security] SecureStringDatabase missing.");
                return string.Empty;
            }

            if (!database.TryGetEntry(key, out SecureStringEntry entry))
            {
                Debug.LogWarning($"[Security] Secure string key not found: {key}");
                return string.Empty;
            }

            if (!SecurityPolicyManager.TryGetLocalAesKeyAndIv(out byte[] aesKey, out byte[] defaultIv))
            {
                return string.Empty;
            }

            byte[] iv = defaultIv;
            if (!string.IsNullOrWhiteSpace(entry.IvBase64))
            {
                if (!SecurityCryptoUtility.TryDecodeBase64(entry.IvBase64, out iv))
                {
                    Debug.LogError($"[Security] Secure string iv is invalid: {key}");
                    return string.Empty;
                }
            }

            try
            {
                string plainText = SecurityCryptoUtility.DecryptStringFromBase64(entry.CipherTextBase64, aesKey, iv);
                Cache[key] = plainText;
                return plainText;
            }
            catch (Exception exception)
            {
                Debug.LogError($"[Security] Secure string decrypt failed: {exception.Message}");
                return string.Empty;
            }
        }

        public static void ClearCache()
        {
            Cache.Clear();
        }

        private static void EnsureDatabase()
        {
            if (database == null)
            {
                database = Resources.Load<SecureStringDatabase>("Security/SecureStringDatabase");
            }
        }
    }
}

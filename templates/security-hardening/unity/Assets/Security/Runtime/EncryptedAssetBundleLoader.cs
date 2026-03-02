using System;
using System.Collections;
using System.IO;
using System.Security.Cryptography;
using UnityEngine;

namespace Security.Hardening
{
    /// <summary>
    /// AB 加密加载示例：
    /// 1) 从磁盘读取密文
    /// 2) 内存解密
    /// 3) 使用 LoadFromMemoryAsync 加载
    /// </summary>
    public sealed class EncryptedAssetBundleLoader : MonoBehaviour
    {
        [SerializeField] private SecurityRuntimeConfigService configService;

        public IEnumerator LoadEncryptedBundle(
            string encryptedBundlePath,
            byte[] aesKey,
            byte[] aesIv,
            Action<AssetBundle> onLoaded)
        {
            if (configService == null || configService.Gate == null)
            {
                Debug.LogError("[Security] Config service is not ready.");
                yield break;
            }

            if (!configService.Gate.IsEnabled(SecurityFeature.ScriptProtectionAssetBundle))
            {
                Debug.LogWarning("[Security] ScriptProtectionAssetBundle disabled, skipping load.");
                yield break;
            }

            if (!File.Exists(encryptedBundlePath))
            {
                Debug.LogError($"[Security] Encrypted AB not found: {encryptedBundlePath}");
                yield break;
            }

            byte[] encrypted = null;
            byte[] plain = null;
            try
            {
                encrypted = File.ReadAllBytes(encryptedBundlePath);
                plain = DecryptAesCbc(encrypted, aesKey, aesIv);
            }
            catch (Exception exception)
            {
                Debug.LogError($"[Security] AB decrypt failed: {exception.Message}");
                yield break;
            }

            AssetBundleCreateRequest request = AssetBundle.LoadFromMemoryAsync(plain);
            yield return request;

            Array.Clear(plain, 0, plain.Length);
            Array.Clear(encrypted, 0, encrypted.Length);

            if (request.assetBundle == null)
            {
                Debug.LogError("[Security] AB load failed after decrypt.");
                yield break;
            }

            onLoaded?.Invoke(request.assetBundle);
        }

        private static byte[] DecryptAesCbc(byte[] cipherText, byte[] key, byte[] iv)
        {
            using Aes aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;

            using ICryptoTransform decryptor = aes.CreateDecryptor(aes.Key, aes.IV);
            using var cipherStream = new MemoryStream(cipherText);
            using var cryptoStream = new CryptoStream(cipherStream, decryptor, CryptoStreamMode.Read);
            using var plainStream = new MemoryStream();
            cryptoStream.CopyTo(plainStream);
            return plainStream.ToArray();
        }
    }
}

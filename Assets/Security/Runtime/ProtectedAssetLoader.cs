using System;
using System.Collections;
using System.IO;
using UnityEngine;
using UnityEngine.Networking;

namespace IosReinforce.Security
{
    public static class ProtectedAssetLoader
    {
        private const int IvLength = 16;

        public static IEnumerator LoadAssetBundleAsync(string encryptedPath, Action<AssetBundle> onLoaded, Action<string> onError)
        {
            if (string.IsNullOrWhiteSpace(encryptedPath))
            {
                onError?.Invoke("Encrypted path is empty.");
                yield break;
            }

            if (!SecurityPolicyManager.IsFeatureEnabled(SecurityFeature.ScriptResourceProtection))
            {
                AssetBundleCreateRequest directRequest = AssetBundle.LoadFromFileAsync(encryptedPath);
                yield return directRequest;
                onLoaded?.Invoke(directRequest.assetBundle);
                yield break;
            }

            byte[] encryptedBytes = null;
            if (IsWebPath(encryptedPath))
            {
                using (UnityWebRequest request = UnityWebRequest.Get(encryptedPath))
                {
                    yield return request.SendWebRequest();
#if UNITY_2020_2_OR_NEWER
                    bool hasError = request.result != UnityWebRequest.Result.Success;
#else
                    bool hasError = request.isHttpError || request.isNetworkError;
#endif
                    if (hasError)
                    {
                        onError?.Invoke($"Download encrypted bundle failed: {request.error}");
                        yield break;
                    }

                    encryptedBytes = request.downloadHandler.data;
                }
            }
            else
            {
                if (!File.Exists(encryptedPath))
                {
                    onError?.Invoke($"Encrypted bundle file not found: {encryptedPath}");
                    yield break;
                }

                encryptedBytes = File.ReadAllBytes(encryptedPath);
            }

            if (!TryDecryptPayload(encryptedBytes, out byte[] plainBundleBytes, out string decryptError))
            {
                onError?.Invoke(decryptError);
                yield break;
            }

            AssetBundleCreateRequest requestFromMemory = AssetBundle.LoadFromMemoryAsync(plainBundleBytes);
            yield return requestFromMemory;
            onLoaded?.Invoke(requestFromMemory.assetBundle);
        }

        public static bool TryDecryptScriptPayload(byte[] encryptedBytes, out byte[] plainBytes, out string error)
        {
            return TryDecryptPayload(encryptedBytes, out plainBytes, out error);
        }

        public static byte[] EncryptPayloadForBuild(byte[] plainBytes, byte[] aesKey, byte[] defaultIv)
        {
            if (plainBytes == null)
            {
                throw new ArgumentNullException(nameof(plainBytes));
            }

            byte[] iv = new byte[IvLength];
            Buffer.BlockCopy(defaultIv, 0, iv, 0, IvLength);
            byte[] cipher = SecurityCryptoUtility.EncryptBytes(plainBytes, aesKey, iv);
            byte[] payload = new byte[IvLength + cipher.Length];
            Buffer.BlockCopy(iv, 0, payload, 0, IvLength);
            Buffer.BlockCopy(cipher, 0, payload, IvLength, cipher.Length);
            return payload;
        }

        private static bool TryDecryptPayload(byte[] encryptedBytes, out byte[] plainBytes, out string error)
        {
            plainBytes = null;
            error = null;

            if (encryptedBytes == null || encryptedBytes.Length <= IvLength)
            {
                error = "Encrypted payload is invalid.";
                return false;
            }

            if (!SecurityPolicyManager.TryGetLocalAesKeyAndIv(out byte[] aesKey, out byte[] _unusedIv))
            {
                error = "Failed to resolve local AES key/iv.";
                return false;
            }

            byte[] iv = new byte[IvLength];
            Buffer.BlockCopy(encryptedBytes, 0, iv, 0, IvLength);

            int cipherLength = encryptedBytes.Length - IvLength;
            byte[] cipher = new byte[cipherLength];
            Buffer.BlockCopy(encryptedBytes, IvLength, cipher, 0, cipherLength);

            try
            {
                plainBytes = SecurityCryptoUtility.DecryptBytes(cipher, aesKey, iv);
                return true;
            }
            catch (Exception exception)
            {
                error = $"Decrypt payload failed: {exception.Message}";
                return false;
            }
        }

        private static bool IsWebPath(string path)
        {
            return path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                   path.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        }
    }
}

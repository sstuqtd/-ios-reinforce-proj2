using System;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using UnityEngine;
using UnityEngine.Networking;

namespace IosReinforce.Security
{
    public static class SecurityPolicyManager
    {
        [Serializable]
        private sealed class SignedPolicyEnvelope
        {
            public string policyJson;
            public string signatureBase64;
        }

        public static SecurityBuildProfile BuildProfile { get; private set; }
        public static SecurityRuntimePolicy ActivePolicy { get; private set; }
        public static bool IsInitialized { get; private set; }

        public static IEnumerator InitializeAsync()
        {
            if (IsInitialized)
            {
                yield break;
            }

            LoadLocalProfile();
            if (BuildProfile != null &&
                BuildProfile.EnableRemotePolicy &&
                !string.IsNullOrWhiteSpace(BuildProfile.RemotePolicyUrl))
            {
                yield return FetchRemotePolicy();
            }

            IsInitialized = true;
            Debug.Log("[Security] SecurityPolicyManager initialized.");
        }

        public static void EnsureLocalPolicyLoaded()
        {
            if (BuildProfile == null || ActivePolicy == null)
            {
                LoadLocalProfile();
            }
        }

        public static SecurityFeatureToggle GetToggle(SecurityFeature feature)
        {
            EnsureLocalPolicyLoaded();
            return ActivePolicy?.GetToggle(feature);
        }

        public static bool IsFeatureEnabled(SecurityFeature feature)
        {
            SecurityFeatureToggle toggle = GetToggle(feature);
            return toggle != null && toggle.IsEnabled;
        }

        public static bool TryGetLocalAesKeyAndIv(out byte[] key, out byte[] iv)
        {
            EnsureLocalPolicyLoaded();
            key = null;
            iv = null;

            if (BuildProfile == null)
            {
                return false;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(BuildProfile.LocalAesKeyBase64, out key))
            {
                Debug.LogError("[Security] LocalAesKeyBase64 is invalid.");
                return false;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(BuildProfile.LocalAesIvBase64, out iv))
            {
                Debug.LogError("[Security] LocalAesIvBase64 is invalid.");
                return false;
            }

            if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            {
                Debug.LogError("[Security] AES key length must be 16/24/32 bytes.");
                return false;
            }

            if (iv.Length != 16)
            {
                Debug.LogError("[Security] AES IV length must be 16 bytes.");
                return false;
            }

            return true;
        }

        private static void LoadLocalProfile()
        {
            BuildProfile = SecurityBuildProfile.LoadFromResources();
            if (BuildProfile == null)
            {
                ActivePolicy = SecurityRuntimePolicy.CreateDefault();
                Debug.LogWarning("[Security] SecurityBuildProfile not found in Resources/Security, fallback to default policy.");
                return;
            }

            ActivePolicy = BuildProfile.DefaultPolicy != null
                ? BuildProfile.DefaultPolicy.Clone()
                : SecurityRuntimePolicy.CreateDefault();
        }

        private static IEnumerator FetchRemotePolicy()
        {
            using (UnityWebRequest request = UnityWebRequest.Get(BuildProfile.RemotePolicyUrl))
            {
                int timeoutSeconds = Math.Max(1, BuildProfile.RemotePolicyTimeoutSeconds);
                request.timeout = timeoutSeconds;

                if (BuildProfile.EnableCertificatePinning && BuildProfile.AllowedCertificateSha256.Count > 0)
                {
                    request.certificateHandler = new PinnedCertificateHandler(BuildProfile.AllowedCertificateSha256);
                }

                yield return request.SendWebRequest();

#if UNITY_2020_2_OR_NEWER
                bool hasError = request.result != UnityWebRequest.Result.Success;
#else
                bool hasError = request.isHttpError || request.isNetworkError;
#endif
                if (hasError)
                {
                    Debug.LogWarning($"[Security] Remote policy request failed: {request.error}");
                    yield break;
                }

                string response = request.downloadHandler.text;
                if (string.IsNullOrWhiteSpace(response))
                {
                    Debug.LogWarning("[Security] Remote policy response is empty.");
                    yield break;
                }

                if (!TryApplyRemotePolicy(response))
                {
                    Debug.LogWarning("[Security] Remote policy rejected, keeping local policy.");
                }
            }
        }

        private static bool TryApplyRemotePolicy(string response)
        {
            SignedPolicyEnvelope envelope = null;
            try
            {
                envelope = JsonUtility.FromJson<SignedPolicyEnvelope>(response);
            }
            catch
            {
                envelope = null;
            }

            string policyJson = response;
            string signatureBase64 = null;
            bool hasEnvelope = envelope != null && !string.IsNullOrWhiteSpace(envelope.policyJson);
            if (hasEnvelope)
            {
                policyJson = envelope.policyJson;
                signatureBase64 = envelope.signatureBase64;
            }

            if (!ValidateSignatureIfConfigured(policyJson, signatureBase64))
            {
                return false;
            }

            SecurityRuntimePolicy policy;
            try
            {
                policy = JsonUtility.FromJson<SecurityRuntimePolicy>(policyJson);
            }
            catch (Exception exception)
            {
                Debug.LogWarning($"[Security] Parse remote policy failed: {exception.Message}");
                return false;
            }

            if (policy == null)
            {
                return false;
            }

            ActivePolicy = policy;
            Debug.Log("[Security] Remote policy applied.");
            return true;
        }

        private static bool ValidateSignatureIfConfigured(string policyPayload, string signatureBase64)
        {
            bool hasPublicKey = BuildProfile != null &&
                                !string.IsNullOrWhiteSpace(BuildProfile.PolicyPublicKeyModulusBase64) &&
                                !string.IsNullOrWhiteSpace(BuildProfile.PolicyPublicKeyExponentBase64);
            if (!hasPublicKey)
            {
                return true;
            }

            if (string.IsNullOrWhiteSpace(signatureBase64))
            {
                Debug.LogWarning("[Security] Signature missing while public key is configured.");
                return false;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(signatureBase64, out byte[] signature))
            {
                Debug.LogWarning("[Security] SignatureBase64 is invalid.");
                return false;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(BuildProfile.PolicyPublicKeyModulusBase64, out byte[] modulus))
            {
                Debug.LogWarning("[Security] PolicyPublicKeyModulusBase64 is invalid.");
                return false;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(BuildProfile.PolicyPublicKeyExponentBase64, out byte[] exponent))
            {
                Debug.LogWarning("[Security] PolicyPublicKeyExponentBase64 is invalid.");
                return false;
            }

            byte[] payloadBytes = Encoding.UTF8.GetBytes(policyPayload);
            try
            {
                using (RSA rsa = RSA.Create())
                {
                    rsa.ImportParameters(new RSAParameters
                    {
                        Modulus = modulus,
                        Exponent = exponent
                    });

                    return rsa.VerifyData(payloadBytes, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
            }
            catch (Exception exception)
            {
                Debug.LogWarning($"[Security] RSA verify failed: {exception.Message}");
                return false;
            }
        }

        private sealed class PinnedCertificateHandler : CertificateHandler
        {
            private readonly List<string> allowedPins = new List<string>();

            public PinnedCertificateHandler(List<string> pins)
            {
                for (int i = 0; i < pins.Count; i++)
                {
                    string normalized = NormalizePin(pins[i]);
                    if (!string.IsNullOrEmpty(normalized))
                    {
                        allowedPins.Add(normalized);
                    }
                }
            }

            protected override bool ValidateCertificate(byte[] certificateData)
            {
                string hashHex = SecurityCryptoUtility.ComputeSha256Hex(certificateData);
                string normalizedHash = NormalizePin(hashHex);
                for (int i = 0; i < allowedPins.Count; i++)
                {
                    if (string.Equals(allowedPins[i], normalizedHash, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }

                return false;
            }

            private static string NormalizePin(string pin)
            {
                if (string.IsNullOrWhiteSpace(pin))
                {
                    return string.Empty;
                }

                StringBuilder builder = new StringBuilder(pin.Length);
                for (int i = 0; i < pin.Length; i++)
                {
                    char c = pin[i];
                    if (char.IsWhiteSpace(c) || c == ':' || c == '-')
                    {
                        continue;
                    }

                    builder.Append(c);
                }

                return builder.ToString().ToUpperInvariant();
            }
        }
    }
}

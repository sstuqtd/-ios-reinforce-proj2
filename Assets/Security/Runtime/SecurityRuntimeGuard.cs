using System;
using System.Collections;
using System.IO;
using System.Net;
using UnityEngine;

namespace IosReinforce.Security
{
    public sealed class SecurityRuntimeGuard : MonoBehaviour
    {
        private const float PeriodicCheckIntervalSeconds = 8f;
        private bool hasBlocked;

        public static event Action<SecurityFeature, string, SecurityEnforcementMode> OnRiskRaised;

        [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
        private static void Bootstrap()
        {
            SecurityRuntimeGuard existing = FindObjectOfType<SecurityRuntimeGuard>();
            if (existing != null)
            {
                return;
            }

            GameObject host = new GameObject("SecurityRuntimeGuard");
            host.hideFlags = HideFlags.HideAndDontSave;
            DontDestroyOnLoad(host);
            host.AddComponent<SecurityRuntimeGuard>();
        }

        private IEnumerator Start()
        {
            yield return SecurityPolicyManager.InitializeAsync();

            SecurityFeatureToggle antiDebugToggle = SecurityPolicyManager.GetToggle(SecurityFeature.AntiDebug);
            if (antiDebugToggle != null &&
                antiDebugToggle.IsEnabled &&
                antiDebugToggle.Mode == SecurityEnforcementMode.Block)
            {
                SecurityNativeBridge.TryDenyDebuggerAttach();
            }

            RunOneShotChecks();

            while (!hasBlocked)
            {
                yield return new WaitForSecondsRealtime(PeriodicCheckIntervalSeconds);
                RunPeriodicChecks();
            }
        }

        private void RunOneShotChecks()
        {
            Evaluate(SecurityFeature.AntiDebug, SecurityNativeBridge.IsDebuggerAttached(), "Debugger attached detected.");
            Evaluate(SecurityFeature.AntiInjection, SecurityNativeBridge.HasInjectedDylibs(), "Injected dynamic library detected.");
            Evaluate(SecurityFeature.AntiHook, SecurityNativeBridge.HasHookRisk(), "Hook risk detected.");
            Evaluate(SecurityFeature.AntiJailbreak, SecurityNativeBridge.IsJailbroken(), "Jailbreak indicators detected.");
            Evaluate(SecurityFeature.AntiProxy, SecurityNativeBridge.IsProxyEnabled() || HasManagedProxyConfigured(), "Proxy / MITM risk detected.");

            if (SecurityPolicyManager.IsFeatureEnabled(SecurityFeature.IntegrityProtection))
            {
                IntegrityManifest manifest = Resources.Load<IntegrityManifest>("Security/IntegrityManifest");
                if (manifest == null)
                {
                    Evaluate(SecurityFeature.IntegrityProtection, true, "IntegrityManifest is missing.");
                    Evaluate(SecurityFeature.AntiTamper, true, "IntegrityManifest is missing.");
                    return;
                }

                bool integrityOk = IntegrityValidator.ValidateStreamingAssets(manifest, out string detail);
                Evaluate(SecurityFeature.IntegrityProtection, !integrityOk, detail);
                Evaluate(SecurityFeature.AntiTamper, !integrityOk, detail);
            }
        }

        private void RunPeriodicChecks()
        {
            Evaluate(SecurityFeature.AntiDebug, SecurityNativeBridge.IsDebuggerAttached(), "Periodic debugger check failed.");
            Evaluate(SecurityFeature.AntiInjection, SecurityNativeBridge.HasInjectedDylibs(), "Periodic dylib injection check failed.");
            Evaluate(SecurityFeature.AntiHook, SecurityNativeBridge.HasHookRisk(), "Periodic hook check failed.");
            Evaluate(SecurityFeature.AntiProxy, SecurityNativeBridge.IsProxyEnabled() || HasManagedProxyConfigured(), "Periodic proxy check failed.");
        }

        private void Evaluate(SecurityFeature feature, bool triggered, string detail)
        {
            if (!triggered)
            {
                return;
            }

            SecurityFeatureToggle toggle = SecurityPolicyManager.GetToggle(feature);
            if (toggle == null || !toggle.IsEnabled)
            {
                return;
            }

            string message = $"[Security] {feature} => {detail}";
            OnRiskRaised?.Invoke(feature, detail, toggle.Mode);

            if (toggle.Mode == SecurityEnforcementMode.Monitor)
            {
                Debug.LogWarning(message);
                return;
            }

            if (toggle.Mode == SecurityEnforcementMode.Block)
            {
                Debug.LogError($"{message} Block mode triggered.");
                BlockApplication();
            }
        }

        private void BlockApplication()
        {
            if (hasBlocked)
            {
                return;
            }

            hasBlocked = true;
            Time.timeScale = 0f;

#if UNITY_EDITOR
            UnityEditor.EditorApplication.isPlaying = false;
#else
            Application.Quit();
#endif
        }

        private static bool HasManagedProxyConfigured()
        {
            try
            {
                IWebProxy proxy = WebRequest.DefaultWebProxy;
                if (proxy == null)
                {
                    return false;
                }

                Uri targetUri = new Uri("https://unity.com");
                Uri proxyUri = proxy.GetProxy(targetUri);
                if (proxyUri == null)
                {
                    return false;
                }

                return !string.Equals(proxyUri.Host, targetUri.Host, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }

    public static class IntegrityValidator
    {
        public static bool ValidateStreamingAssets(IntegrityManifest manifest, out string detail)
        {
            if (manifest == null)
            {
                detail = "Manifest is null.";
                return false;
            }

            if (manifest.Entries == null || manifest.Entries.Count == 0)
            {
                detail = "Manifest has no entries.";
                return false;
            }

            string basePath = Application.streamingAssetsPath;
            for (int i = 0; i < manifest.Entries.Count; i++)
            {
                IntegrityEntry entry = manifest.Entries[i];
                string relativePath = (entry.RelativePath ?? string.Empty).Replace("\\", "/");
                if (string.IsNullOrWhiteSpace(relativePath) || string.IsNullOrWhiteSpace(entry.Sha256Hex))
                {
                    detail = $"Invalid entry at index {i}.";
                    return false;
                }

                string fullPath = Path.Combine(basePath, relativePath);
                if (!File.Exists(fullPath))
                {
                    detail = $"Missing file: {fullPath}";
                    return false;
                }

                byte[] fileBytes = File.ReadAllBytes(fullPath);
                string hash = SecurityCryptoUtility.ComputeSha256Hex(fileBytes);
                if (!string.Equals(hash, entry.Sha256Hex, StringComparison.OrdinalIgnoreCase))
                {
                    detail = $"Hash mismatch: {relativePath}";
                    return false;
                }
            }

            detail = "Integrity validation passed.";
            return true;
        }
    }
}

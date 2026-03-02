using System;
using System.Collections.Generic;
using UnityEngine;

namespace IosReinforce.Security
{
    public enum SecurityEnforcementMode
    {
        Off = 0,
        Monitor = 1,
        Block = 2
    }

    public enum SecurityFeature
    {
        StringEncryption = 0,
        LogicObfuscation = 1,
        ScriptResourceProtection = 2,
        AntiDecompile = 3,
        IntegrityProtection = 4,
        AntiDebug = 5,
        AntiInjection = 6,
        AntiHook = 7,
        AntiTamper = 8,
        AntiJailbreak = 9,
        AntiProxy = 10
    }

    [Serializable]
    public sealed class SecurityFeatureToggle
    {
        public bool Enabled = true;
        public SecurityEnforcementMode Mode = SecurityEnforcementMode.Monitor;

        public bool IsEnabled => Enabled && Mode != SecurityEnforcementMode.Off;

        public SecurityFeatureToggle Clone()
        {
            return new SecurityFeatureToggle
            {
                Enabled = Enabled,
                Mode = Mode
            };
        }
    }

    [Serializable]
    public sealed class SecurityRuntimePolicy
    {
        public SecurityFeatureToggle StringEncryption = new SecurityFeatureToggle();
        public SecurityFeatureToggle LogicObfuscation = new SecurityFeatureToggle();
        public SecurityFeatureToggle ScriptResourceProtection = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiDecompile = new SecurityFeatureToggle();
        public SecurityFeatureToggle IntegrityProtection = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiDebug = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiInjection = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiHook = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiTamper = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiJailbreak = new SecurityFeatureToggle();
        public SecurityFeatureToggle AntiProxy = new SecurityFeatureToggle();

        public static SecurityRuntimePolicy CreateDefault()
        {
            return new SecurityRuntimePolicy
            {
                StringEncryption = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                LogicObfuscation = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                ScriptResourceProtection = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiDecompile = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                IntegrityProtection = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiDebug = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiInjection = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiHook = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiTamper = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiJailbreak = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor },
                AntiProxy = new SecurityFeatureToggle { Enabled = true, Mode = SecurityEnforcementMode.Monitor }
            };
        }

        public SecurityFeatureToggle GetToggle(SecurityFeature feature)
        {
            switch (feature)
            {
                case SecurityFeature.StringEncryption:
                    return StringEncryption;
                case SecurityFeature.LogicObfuscation:
                    return LogicObfuscation;
                case SecurityFeature.ScriptResourceProtection:
                    return ScriptResourceProtection;
                case SecurityFeature.AntiDecompile:
                    return AntiDecompile;
                case SecurityFeature.IntegrityProtection:
                    return IntegrityProtection;
                case SecurityFeature.AntiDebug:
                    return AntiDebug;
                case SecurityFeature.AntiInjection:
                    return AntiInjection;
                case SecurityFeature.AntiHook:
                    return AntiHook;
                case SecurityFeature.AntiTamper:
                    return AntiTamper;
                case SecurityFeature.AntiJailbreak:
                    return AntiJailbreak;
                case SecurityFeature.AntiProxy:
                    return AntiProxy;
                default:
                    return null;
            }
        }

        public SecurityRuntimePolicy Clone()
        {
            string json = JsonUtility.ToJson(this);
            SecurityRuntimePolicy clone = JsonUtility.FromJson<SecurityRuntimePolicy>(json);
            return clone ?? CreateDefault();
        }
    }

    [CreateAssetMenu(fileName = "SecurityBuildProfile", menuName = "Security/Build Profile")]
    public sealed class SecurityBuildProfile : ScriptableObject
    {
        [Header("Remote Policy")]
        public bool EnableRemotePolicy;
        public string RemotePolicyUrl;
        public int RemotePolicyTimeoutSeconds = 8;
        public bool EnableCertificatePinning;
        public List<string> AllowedCertificateSha256 = new List<string>();
        [Tooltip("RSA Modulus Base64 (用于验签)")]
        public string PolicyPublicKeyModulusBase64;
        [Tooltip("RSA Exponent Base64 (通常 AQAB)")]
        public string PolicyPublicKeyExponentBase64 = "AQAB";

        [Header("Default Runtime Policy")]
        public SecurityRuntimePolicy DefaultPolicy = SecurityRuntimePolicy.CreateDefault();

        [Header("Local AES")]
        [Tooltip("32 字节 Base64，示例值仅用于开发环境。")]
        public string LocalAesKeyBase64 = "MDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkNERUY=";
        [Tooltip("16 字节 Base64，示例值仅用于开发环境。")]
        public string LocalAesIvBase64 = "MDEyMzQ1Njc4OUFCQ0RFRg==";

        [Header("Build Harden")]
        public bool ForceIl2Cpp = true;
        public bool EnableManagedStripping = true;
        [Range(0, 3)]
        public int ManagedStrippingLevel = 2;
        public bool EnableStripEngineCode = true;
        public bool ApplyXcodeHardening = true;
        public bool AutoGenerateIntegrityManifest = true;
        public string IntegritySourceRelativePath = "Assets/StreamingAssets";
        public string IntegrityManifestAssetPath = "Assets/Resources/Security/IntegrityManifest.asset";
        public string SecureStringDatabaseAssetPath = "Assets/Resources/Security/SecureStringDatabase.asset";

        public static SecurityBuildProfile LoadFromResources()
        {
            return Resources.Load<SecurityBuildProfile>("Security/SecurityBuildProfile");
        }
    }

    [Serializable]
    public struct SecureStringEntry
    {
        public string Key;
        public string CipherTextBase64;
        public string IvBase64;
    }

    [CreateAssetMenu(fileName = "SecureStringDatabase", menuName = "Security/Secure String Database")]
    public sealed class SecureStringDatabase : ScriptableObject
    {
        public List<SecureStringEntry> Entries = new List<SecureStringEntry>();

        public bool TryGetEntry(string key, out SecureStringEntry entry)
        {
            for (int i = 0; i < Entries.Count; i++)
            {
                if (string.Equals(Entries[i].Key, key, StringComparison.Ordinal))
                {
                    entry = Entries[i];
                    return true;
                }
            }

            entry = new SecureStringEntry();
            return false;
        }
    }

    [Serializable]
    public struct IntegrityEntry
    {
        public string RelativePath;
        public string Sha256Hex;
    }

    [CreateAssetMenu(fileName = "IntegrityManifest", menuName = "Security/Integrity Manifest")]
    public sealed class IntegrityManifest : ScriptableObject
    {
        public List<IntegrityEntry> Entries = new List<IntegrityEntry>();
    }
}

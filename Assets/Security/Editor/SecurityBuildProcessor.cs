#if UNITY_EDITOR
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;
#if UNITY_IOS
using UnityEditor.iOS.Xcode;
#endif

namespace IosReinforce.Security.Editor
{
    public sealed class SecurityBuildProcessor : IPreprocessBuildWithReport, IPostprocessBuildWithReport
    {
        public int callbackOrder => -300;

        public void OnPreprocessBuild(BuildReport report)
        {
            SecurityBuildProfile profile = SecurityAssetLocator.LoadProfileAsset();
            if (profile == null)
            {
                Debug.LogWarning("[Security] Build profile not found. Skipping preprocess harden.");
                return;
            }

            BuildTargetGroup group = BuildPipeline.GetBuildTargetGroup(report.summary.platform);
            if (group == BuildTargetGroup.Unknown)
            {
                return;
            }

            ApplyDefineSymbols(group, profile.DefaultPolicy);
            ApplyPlayerSettings(group, profile);
            EnsureSupportAssets(profile);

            if (profile.AutoGenerateIntegrityManifest)
            {
                GenerateIntegrityManifest(profile);
            }
        }

        public void OnPostprocessBuild(BuildReport report)
        {
            SecurityBuildProfile profile = SecurityAssetLocator.LoadProfileAsset();
            if (profile == null || !profile.ApplyXcodeHardening)
            {
                return;
            }

            if (report.summary.platform == BuildTarget.iOS)
            {
                ApplyIosPostBuild(pathToBuiltProject: report.summary.outputPath, profile: profile);
            }
        }

        private static void ApplyDefineSymbols(BuildTargetGroup group, SecurityRuntimePolicy policy)
        {
            if (policy == null)
            {
                return;
            }

            HashSet<string> symbols = SecurityDefineSymbols.Read(group);
            SetSymbol(symbols, "SEC_STR_ENC", policy.StringEncryption.IsEnabled);
            SetSymbol(symbols, "SEC_OBF_LOGIC", policy.LogicObfuscation.IsEnabled);
            SetSymbol(symbols, "SEC_SCRIPT_PROTECT", policy.ScriptResourceProtection.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_DECOMP", policy.AntiDecompile.IsEnabled);
            SetSymbol(symbols, "SEC_INTEGRITY", policy.IntegrityProtection.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_DEBUG", policy.AntiDebug.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_INJECT", policy.AntiInjection.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_HOOK", policy.AntiHook.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_TAMPER", policy.AntiTamper.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_JB", policy.AntiJailbreak.IsEnabled);
            SetSymbol(symbols, "SEC_ANTI_PROXY", policy.AntiProxy.IsEnabled);
            SecurityDefineSymbols.Write(group, symbols);
        }

        private static void ApplyPlayerSettings(BuildTargetGroup group, SecurityBuildProfile profile)
        {
            if (profile.ForceIl2Cpp)
            {
#if UNITY_2021_2_OR_NEWER
                NamedBuildTarget namedBuildTarget = NamedBuildTarget.FromBuildTargetGroup(group);
                PlayerSettings.SetScriptingBackend(namedBuildTarget, ScriptingImplementation.IL2CPP);
#else
                PlayerSettings.SetScriptingBackend(group, ScriptingImplementation.IL2CPP);
#endif
            }

            if (profile.EnableManagedStripping)
            {
                ManagedStrippingLevel level = ResolveManagedStrippingLevel(profile.ManagedStrippingLevel);
#if UNITY_2021_2_OR_NEWER
                NamedBuildTarget namedBuildTarget = NamedBuildTarget.FromBuildTargetGroup(group);
                PlayerSettings.SetManagedStrippingLevel(namedBuildTarget, level);
#else
                PlayerSettings.SetManagedStrippingLevel(group, level);
#endif
            }

            PlayerSettings.stripEngineCode = profile.EnableStripEngineCode;
        }

        private static ManagedStrippingLevel ResolveManagedStrippingLevel(int value)
        {
            switch (value)
            {
                case 0:
                    return ManagedStrippingLevel.Disabled;
                case 1:
                    return ManagedStrippingLevel.Low;
                case 2:
                    return ManagedStrippingLevel.Medium;
                default:
                    return ManagedStrippingLevel.High;
            }
        }

        private static void SetSymbol(HashSet<string> symbols, string symbol, bool enabled)
        {
            if (enabled)
            {
                symbols.Add(symbol);
            }
            else
            {
                symbols.Remove(symbol);
            }
        }

        private static void EnsureSupportAssets(SecurityBuildProfile profile)
        {
            string resourcesFolder = "Assets/Resources/Security";
            if (!Directory.Exists(resourcesFolder))
            {
                Directory.CreateDirectory(resourcesFolder);
            }

            if (string.IsNullOrWhiteSpace(profile.SecureStringDatabaseAssetPath))
            {
                profile.SecureStringDatabaseAssetPath = "Assets/Resources/Security/SecureStringDatabase.asset";
                EditorUtility.SetDirty(profile);
            }

            if (string.IsNullOrWhiteSpace(profile.IntegrityManifestAssetPath))
            {
                profile.IntegrityManifestAssetPath = "Assets/Resources/Security/IntegrityManifest.asset";
                EditorUtility.SetDirty(profile);
            }
        }

        private static void GenerateIntegrityManifest(SecurityBuildProfile profile)
        {
            if (string.IsNullOrWhiteSpace(profile.IntegritySourceRelativePath))
            {
                Debug.LogWarning("[Security] IntegritySourceRelativePath is empty.");
                return;
            }

            string sourcePath = profile.IntegritySourceRelativePath.Replace("\\", "/");
            if (!Directory.Exists(sourcePath))
            {
                Debug.LogWarning($"[Security] Integrity source folder not found: {sourcePath}");
                return;
            }

            string manifestAssetPath = profile.IntegrityManifestAssetPath.Replace("\\", "/");
            IntegrityManifest manifest = AssetDatabase.LoadAssetAtPath<IntegrityManifest>(manifestAssetPath);
            if (manifest == null)
            {
                manifest = ScriptableObject.CreateInstance<IntegrityManifest>();
                AssetDatabase.CreateAsset(manifest, manifestAssetPath);
            }

            manifest.Entries.Clear();
            string[] files = Directory.GetFiles(sourcePath, "*", SearchOption.AllDirectories);
            for (int i = 0; i < files.Length; i++)
            {
                string fullPath = files[i].Replace("\\", "/");
                if (fullPath.EndsWith(".meta", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string relative = fullPath.Substring(sourcePath.Length).TrimStart('/');
                byte[] fileBytes = File.ReadAllBytes(fullPath);
                string hashHex = SecurityCryptoUtility.ComputeSha256Hex(fileBytes);
                manifest.Entries.Add(new IntegrityEntry
                {
                    RelativePath = relative,
                    Sha256Hex = hashHex
                });
            }

            EditorUtility.SetDirty(manifest);
            AssetDatabase.SaveAssets();
            AssetDatabase.Refresh();
            Debug.Log($"[Security] Integrity manifest generated: {manifest.Entries.Count} entries.");
        }

        private static void ApplyIosPostBuild(string pathToBuiltProject, SecurityBuildProfile profile)
        {
#if UNITY_IOS
            string projectPath = PBXProject.GetPBXProjectPath(pathToBuiltProject);
            PBXProject project = new PBXProject();
            project.ReadFromFile(projectPath);

            string mainTargetGuid = project.GetUnityMainTargetGuid();
            string frameworkTargetGuid = project.GetUnityFrameworkTargetGuid();

            ApplyBuildProperty(project, mainTargetGuid, "DEAD_CODE_STRIPPING", "YES");
            ApplyBuildProperty(project, frameworkTargetGuid, "DEAD_CODE_STRIPPING", "YES");
            ApplyBuildProperty(project, mainTargetGuid, "STRIP_INSTALLED_PRODUCT", "YES");
            ApplyBuildProperty(project, frameworkTargetGuid, "STRIP_INSTALLED_PRODUCT", "YES");
            ApplyBuildProperty(project, mainTargetGuid, "COPY_PHASE_STRIP", "YES");
            ApplyBuildProperty(project, frameworkTargetGuid, "COPY_PHASE_STRIP", "YES");

            if (profile.DefaultPolicy != null && profile.DefaultPolicy.IntegrityProtection.IsEnabled)
            {
                project.AddFrameworkToProject(mainTargetGuid, "DeviceCheck.framework", false);
            }

            List<string> nativeSymbols = BuildNativeSecuritySymbols(profile.DefaultPolicy);
            for (int i = 0; i < nativeSymbols.Count; i++)
            {
                project.UpdateBuildProperty(frameworkTargetGuid, "GCC_PREPROCESSOR_DEFINITIONS", new[] { nativeSymbols[i] }, new string[0]);
                project.UpdateBuildProperty(mainTargetGuid, "GCC_PREPROCESSOR_DEFINITIONS", new[] { nativeSymbols[i] }, new string[0]);
            }

            project.WriteToFile(projectPath);

            string plistPath = Path.Combine(pathToBuiltProject, "Info.plist");
            PlistDocument plist = new PlistDocument();
            plist.ReadFromFile(plistPath);
            PlistElementDict rootDict = plist.root;
            if (profile.DefaultPolicy != null && profile.DefaultPolicy.AntiProxy.IsEnabled)
            {
                PlistElement atsElement;
                PlistElementDict atsDict = rootDict.values.TryGetValue("NSAppTransportSecurity", out atsElement)
                    ? atsElement.AsDict()
                    : rootDict.CreateDict("NSAppTransportSecurity");
                atsDict.SetBoolean("NSAllowsArbitraryLoads", false);
                atsDict.SetBoolean("NSAllowsArbitraryLoadsInWebContent", false);
            }

            plist.WriteToFile(plistPath);
            Debug.Log("[Security] iOS post-build hardening applied.");
#endif
        }

        private static List<string> BuildNativeSecuritySymbols(SecurityRuntimePolicy policy)
        {
            List<string> symbols = new List<string>();
            if (policy == null)
            {
                return symbols;
            }

            if (policy.AntiDebug.IsEnabled) symbols.Add("SEC_ANTI_DEBUG=1");
            if (policy.AntiInjection.IsEnabled) symbols.Add("SEC_ANTI_INJECT=1");
            if (policy.AntiHook.IsEnabled) symbols.Add("SEC_ANTI_HOOK=1");
            if (policy.AntiJailbreak.IsEnabled) symbols.Add("SEC_ANTI_JB=1");
            if (policy.AntiProxy.IsEnabled) symbols.Add("SEC_ANTI_PROXY=1");
            if (policy.IntegrityProtection.IsEnabled) symbols.Add("SEC_INTEGRITY=1");
            return symbols;
        }

#if UNITY_IOS
        private static void ApplyBuildProperty(PBXProject project, string targetGuid, string key, string value)
        {
            project.SetBuildProperty(targetGuid, key, value);
        }
#endif
    }

    internal static class SecurityAssetLocator
    {
        private const string DefaultProfilePath = "Assets/Resources/Security/SecurityBuildProfile.asset";

        public static SecurityBuildProfile LoadProfileAsset()
        {
            SecurityBuildProfile profile = AssetDatabase.LoadAssetAtPath<SecurityBuildProfile>(DefaultProfilePath);
            if (profile != null)
            {
                return profile;
            }

            string[] guids = AssetDatabase.FindAssets("t:SecurityBuildProfile");
            if (guids.Length == 0)
            {
                return null;
            }

            string path = AssetDatabase.GUIDToAssetPath(guids[0]);
            return AssetDatabase.LoadAssetAtPath<SecurityBuildProfile>(path);
        }
    }

    internal static class SecurityDefineSymbols
    {
        public static HashSet<string> Read(BuildTargetGroup group)
        {
#if UNITY_2021_2_OR_NEWER
            NamedBuildTarget namedBuildTarget = NamedBuildTarget.FromBuildTargetGroup(group);
            string currentSymbols = PlayerSettings.GetScriptingDefineSymbols(namedBuildTarget);
#else
            string currentSymbols = PlayerSettings.GetScriptingDefineSymbolsForGroup(group);
#endif
            string[] tokens = currentSymbols.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            return new HashSet<string>(tokens);
        }

        public static void Write(BuildTargetGroup group, HashSet<string> symbols)
        {
            string merged = string.Join(";", symbols);
#if UNITY_2021_2_OR_NEWER
            NamedBuildTarget namedBuildTarget = NamedBuildTarget.FromBuildTargetGroup(group);
            PlayerSettings.SetScriptingDefineSymbols(namedBuildTarget, merged);
#else
            PlayerSettings.SetScriptingDefineSymbolsForGroup(group, merged);
#endif
        }
    }

    public static class SecurityToolsMenu
    {
        [MenuItem("Tools/Security/Create Or Update Default Assets")]
        public static void CreateOrUpdateDefaultAssets()
        {
            const string folder = "Assets/Resources/Security";
            if (!Directory.Exists(folder))
            {
                Directory.CreateDirectory(folder);
            }

            const string profilePath = "Assets/Resources/Security/SecurityBuildProfile.asset";
            SecurityBuildProfile profile = AssetDatabase.LoadAssetAtPath<SecurityBuildProfile>(profilePath);
            if (profile == null)
            {
                profile = ScriptableObject.CreateInstance<SecurityBuildProfile>();
                FillRandomLocalAesIfNeeded(profile);
                AssetDatabase.CreateAsset(profile, profilePath);
            }

            if (string.IsNullOrWhiteSpace(profile.LocalAesKeyBase64) || string.IsNullOrWhiteSpace(profile.LocalAesIvBase64))
            {
                FillRandomLocalAesIfNeeded(profile);
                EditorUtility.SetDirty(profile);
            }

            if (AssetDatabase.LoadAssetAtPath<SecureStringDatabase>(profile.SecureStringDatabaseAssetPath) == null)
            {
                SecureStringDatabase secureStringDatabase = ScriptableObject.CreateInstance<SecureStringDatabase>();
                AssetDatabase.CreateAsset(secureStringDatabase, profile.SecureStringDatabaseAssetPath);
            }

            if (AssetDatabase.LoadAssetAtPath<IntegrityManifest>(profile.IntegrityManifestAssetPath) == null)
            {
                IntegrityManifest integrityManifest = ScriptableObject.CreateInstance<IntegrityManifest>();
                AssetDatabase.CreateAsset(integrityManifest, profile.IntegrityManifestAssetPath);
            }

            AssetDatabase.SaveAssets();
            AssetDatabase.Refresh();
            EditorGUIUtility.PingObject(profile);
            Debug.Log("[Security] Default security assets are ready.");
        }

        [MenuItem("Tools/Security/Upsert Example Secure String")]
        public static void UpsertExampleSecureString()
        {
            SecurityBuildProfile profile = SecurityAssetLocator.LoadProfileAsset();
            if (profile == null)
            {
                Debug.LogError("[Security] Build profile not found.");
                return;
            }

            SecureStringDatabase database = AssetDatabase.LoadAssetAtPath<SecureStringDatabase>(profile.SecureStringDatabaseAssetPath);
            if (database == null)
            {
                Debug.LogError($"[Security] SecureStringDatabase not found: {profile.SecureStringDatabaseAssetPath}");
                return;
            }

            if (!SecurityCryptoUtility.TryDecodeBase64(profile.LocalAesKeyBase64, out byte[] aesKey) ||
                !SecurityCryptoUtility.TryDecodeBase64(profile.LocalAesIvBase64, out byte[] aesIv))
            {
                Debug.LogError("[Security] Local AES key/iv invalid.");
                return;
            }

            const string key = "sample.api.token";
            const string plainText = "replace-with-real-secret";
            string cipherText = SecurityCryptoUtility.EncryptStringToBase64(plainText, aesKey, aesIv);

            bool updated = false;
            for (int i = 0; i < database.Entries.Count; i++)
            {
                if (database.Entries[i].Key == key)
                {
                    database.Entries[i] = new SecureStringEntry
                    {
                        Key = key,
                        CipherTextBase64 = cipherText,
                        IvBase64 = profile.LocalAesIvBase64
                    };
                    updated = true;
                    break;
                }
            }

            if (!updated)
            {
                database.Entries.Add(new SecureStringEntry
                {
                    Key = key,
                    CipherTextBase64 = cipherText,
                    IvBase64 = profile.LocalAesIvBase64
                });
            }

            EditorUtility.SetDirty(database);
            AssetDatabase.SaveAssets();
            Debug.Log("[Security] Example secure string upserted.");
        }

        private static void FillRandomLocalAesIfNeeded(SecurityBuildProfile profile)
        {
            byte[] key = new byte[32];
            byte[] iv = new byte[16];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            {
                random.GetBytes(key);
                random.GetBytes(iv);
            }

            profile.LocalAesKeyBase64 = Convert.ToBase64String(key);
            profile.LocalAesIvBase64 = Convert.ToBase64String(iv);
        }
    }
}
#endif

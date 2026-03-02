using System;
using UnityEngine;

namespace Security.Hardening
{
    [CreateAssetMenu(
        fileName = "SecurityFeatureFlags",
        menuName = "Security/Feature Flags",
        order = 10)]
    public sealed class SecurityFeatureFlags : ScriptableObject
    {
        [SerializeField] private BuildTimeSecurityFlags buildTime = BuildTimeSecurityFlags.CreateDefault();
        [SerializeField] private RuntimeSecurityFlags runtimeDefault = RuntimeSecurityFlags.CreateDefault();

        public BuildTimeSecurityFlags BuildTime => buildTime;
        public RuntimeSecurityFlags RuntimeDefault => runtimeDefault;
    }

    [Serializable]
    public sealed class BuildTimeSecurityFlags
    {
        [Header("字符串保护")]
        public bool stringEncryption = true;

        [Header("代码逻辑混淆")]
        public bool obfuscationControlFlow = true;
        public bool obfuscationCodeReorder = true;
        public bool obfuscationInstructionSubstitution = true;
        public bool obfuscationInstructionSplitting = true;
        public bool obfuscationCodeMorph = true;

        [Header("脚本与资源保护")]
        public bool scriptProtectionJsLua = true;
        public bool scriptProtectionCocosAsset = true;
        public bool scriptProtectionUnityCore = true;
        public bool scriptProtectionAssetBundle = true;

        [Header("反编译与完整性")]
        public bool antiDecompile = true;
        public bool integrityProtection = true;
        public bool antiTamper = true;

        [Header("运行环境保护模块是否编入")]
        public bool antiDynamicDebug = true;
        public bool antiDynamicInjection = true;
        public bool antiHook = true;
        public bool environmentAntiJailbreak = true;
        public bool environmentAntiInjection = true;
        public bool environmentAntiProxy = true;

        public bool IsEnabled(SecurityFeature feature)
        {
            return feature switch
            {
                SecurityFeature.StringEncryption => stringEncryption,

                SecurityFeature.ObfuscationControlFlow => obfuscationControlFlow,
                SecurityFeature.ObfuscationCodeReorder => obfuscationCodeReorder,
                SecurityFeature.ObfuscationInstructionSubstitution => obfuscationInstructionSubstitution,
                SecurityFeature.ObfuscationInstructionSplitting => obfuscationInstructionSplitting,
                SecurityFeature.ObfuscationCodeMorph => obfuscationCodeMorph,

                SecurityFeature.ScriptProtectionJsLua => scriptProtectionJsLua,
                SecurityFeature.ScriptProtectionCocosAsset => scriptProtectionCocosAsset,
                SecurityFeature.ScriptProtectionUnityCore => scriptProtectionUnityCore,
                SecurityFeature.ScriptProtectionAssetBundle => scriptProtectionAssetBundle,

                SecurityFeature.AntiDecompile => antiDecompile,
                SecurityFeature.IntegrityProtection => integrityProtection,
                SecurityFeature.AntiTamper => antiTamper,

                SecurityFeature.AntiDynamicDebug => antiDynamicDebug,
                SecurityFeature.AntiDynamicInjection => antiDynamicInjection,
                SecurityFeature.AntiHook => antiHook,

                SecurityFeature.EnvironmentAntiJailbreak => environmentAntiJailbreak,
                SecurityFeature.EnvironmentAntiInjection => environmentAntiInjection,
                SecurityFeature.EnvironmentAntiProxy => environmentAntiProxy,
                _ => false
            };
        }

        public static BuildTimeSecurityFlags CreateDefault()
        {
            return new BuildTimeSecurityFlags();
        }
    }

    [Serializable]
    public sealed class RuntimeSecurityFlags
    {
        [Header("字符串保护")]
        public bool stringEncryption = true;

        [Header("代码逻辑混淆（通常仅构建期生效，这里用于策略可见性）")]
        public bool obfuscationControlFlow = true;
        public bool obfuscationCodeReorder = true;
        public bool obfuscationInstructionSubstitution = true;
        public bool obfuscationInstructionSplitting = true;
        public bool obfuscationCodeMorph = true;

        [Header("脚本与资源保护")]
        public bool scriptProtectionJsLua = true;
        public bool scriptProtectionCocosAsset = true;
        public bool scriptProtectionUnityCore = true;
        public bool scriptProtectionAssetBundle = true;

        [Header("反编译与完整性")]
        public bool antiDecompile = true;
        public bool integrityProtection = true;
        public bool antiTamper = true;

        [Header("运行环境保护")]
        public bool antiDynamicDebug = true;
        public bool antiDynamicInjection = true;
        public bool antiHook = true;
        public bool environmentAntiJailbreak = true;
        public bool environmentAntiInjection = true;
        public bool environmentAntiProxy = true;

        public bool IsEnabled(SecurityFeature feature)
        {
            return feature switch
            {
                SecurityFeature.StringEncryption => stringEncryption,

                SecurityFeature.ObfuscationControlFlow => obfuscationControlFlow,
                SecurityFeature.ObfuscationCodeReorder => obfuscationCodeReorder,
                SecurityFeature.ObfuscationInstructionSubstitution => obfuscationInstructionSubstitution,
                SecurityFeature.ObfuscationInstructionSplitting => obfuscationInstructionSplitting,
                SecurityFeature.ObfuscationCodeMorph => obfuscationCodeMorph,

                SecurityFeature.ScriptProtectionJsLua => scriptProtectionJsLua,
                SecurityFeature.ScriptProtectionCocosAsset => scriptProtectionCocosAsset,
                SecurityFeature.ScriptProtectionUnityCore => scriptProtectionUnityCore,
                SecurityFeature.ScriptProtectionAssetBundle => scriptProtectionAssetBundle,

                SecurityFeature.AntiDecompile => antiDecompile,
                SecurityFeature.IntegrityProtection => integrityProtection,
                SecurityFeature.AntiTamper => antiTamper,

                SecurityFeature.AntiDynamicDebug => antiDynamicDebug,
                SecurityFeature.AntiDynamicInjection => antiDynamicInjection,
                SecurityFeature.AntiHook => antiHook,

                SecurityFeature.EnvironmentAntiJailbreak => environmentAntiJailbreak,
                SecurityFeature.EnvironmentAntiInjection => environmentAntiInjection,
                SecurityFeature.EnvironmentAntiProxy => environmentAntiProxy,
                _ => false
            };
        }

        public static RuntimeSecurityFlags CreateDefault()
        {
            return new RuntimeSecurityFlags();
        }
    }
}

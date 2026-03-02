namespace Security.Hardening
{
    /// <summary>
    /// 统一定义所有可开关的安全能力。
    /// Build-time 与 Runtime 都使用同一枚举，避免映射错位。
    /// </summary>
    public enum SecurityFeature
    {
        StringEncryption = 0,

        ObfuscationControlFlow = 10,
        ObfuscationCodeReorder = 11,
        ObfuscationInstructionSubstitution = 12,
        ObfuscationInstructionSplitting = 13,
        ObfuscationCodeMorph = 14,

        ScriptProtectionJsLua = 20,
        ScriptProtectionCocosAsset = 21,
        ScriptProtectionUnityCore = 22,
        ScriptProtectionAssetBundle = 23,

        AntiDecompile = 30,
        IntegrityProtection = 31,

        AntiDynamicDebug = 40,
        AntiDynamicInjection = 41,
        AntiHook = 42,

        AntiTamper = 50,

        EnvironmentAntiJailbreak = 60,
        EnvironmentAntiInjection = 61,
        EnvironmentAntiProxy = 62
    }
}

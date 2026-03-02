# Xcode + Unity 安全开关模板（可开/可关）

本文对应模板目录：`templates/security-hardening/`

## 1. 开关总原则

- 每个功能有两个状态：
  - **Build-time**（编译期）：是否编入产物
  - **Runtime**（运行期）：是否在运行时启用
- 最终生效条件：

```text
EffectiveEnabled = BuildEnabled && RuntimeEnabled
```

Unity 参考实现：
- `templates/security-hardening/unity/Assets/Security/Config/SecurityFeatureFlags.cs`
- `templates/security-hardening/unity/Assets/Security/Runtime/SecurityFeatureGate.cs`

## 2. 开关命名矩阵

| 需求能力 | Unity 枚举 | Xcode 宏 |
|---|---|---|
| 字符串加密 | `StringEncryption` | `SEC_STRING_ENCRYPTION` |
| 逻辑混淆 | `ObfuscationControlFlow` | `SEC_OBFUSCATION_CONTROL_FLOW` |
| 代码乱序 | `ObfuscationCodeReorder` | `SEC_OBFUSCATION_CODE_REORDER` |
| 指令替换 | `ObfuscationInstructionSubstitution` | `SEC_OBFUSCATION_INSTRUCTION_SUBSTITUTION` |
| 指令拆分 | `ObfuscationInstructionSplitting` | `SEC_OBFUSCATION_INSTRUCTION_SPLITTING` |
| 代码变形 | `ObfuscationCodeMorph` | `SEC_OBFUSCATION_CODE_MORPH` |
| 脚本 js/lua 保护 | `ScriptProtectionJsLua` | `SEC_SCRIPT_PROTECT_JS_LUA` |
| cocos 资源保护 | `ScriptProtectionCocosAsset` | `SEC_SCRIPT_PROTECT_COCOS` |
| unity 核心文件保护 | `ScriptProtectionUnityCore` | `SEC_SCRIPT_PROTECT_UNITY_CORE` |
| AB 资源保护 | `ScriptProtectionAssetBundle` | `SEC_SCRIPT_PROTECT_AB` |
| 防反编译 | `AntiDecompile` | `SEC_ANTI_DECOMPILE` |
| 完整性保护 | `IntegrityProtection` | `SEC_INTEGRITY_PROTECTION` |
| 防篡改 | `AntiTamper` | `SEC_ANTI_TAMPER` |
| 防动态调试 | `AntiDynamicDebug` | `SEC_ANTI_DYNAMIC_DEBUG` |
| 防动态注入 | `AntiDynamicInjection` | `SEC_ANTI_DYNAMIC_INJECTION` |
| 防 Hook | `AntiHook` | `SEC_ANTI_HOOK` |
| 防越狱 | `EnvironmentAntiJailbreak` | `SEC_ENV_ANTI_JAILBREAK` |
| 运行时防注入 | `EnvironmentAntiInjection` | `SEC_ENV_ANTI_INJECTION` |
| 防代理 | `EnvironmentAntiProxy` | `SEC_ENV_ANTI_PROXY` |

> 代码出处：`templates/security-hardening/unity/Assets/Security/Runtime/SecurityFeature.cs`

## 3. Unity 接入步骤

1. 将 `templates/security-hardening/unity/Assets/Security/` 拷贝到你的 Unity 工程 `Assets/Security/`。
2. 创建配置资源：`Assets/Security/Config/SecurityFeatureFlags.asset`。
3. 把 `SecurityRuntimeConfigService` 挂到常驻对象（例如 `SecurityBootstrap`）。
4. 在业务代码中注入 `SecurityFeatureGate` 并通过 `IsEnabled(...)` 判断是否执行安全能力。
5. 如需要 iOS 宏注入，启用 `IosSecurityPostBuildProcessor`（构建 iOS 自动执行）。

## 4. iOS/Xcode 接入步骤

1. 将 `templates/security-hardening/ios/Config/SecurityFeatures.base.xcconfig` 加入工程。
2. 在 target 的 Build Configuration 中关联该 xcconfig（或让 Unity PostBuild 自动注入宏）。
3. 复制 `SecurityRuntimeToggles.swift` 与 `EnvironmentProtection.swift` 到 iOS 工程。
4. App 启动时拉取并校验服务端 runtime config，调用：
   - `SecurityFeatureGate.applyRuntimePayload(_:)`
5. 关键路径按 Gate 判定执行（支付、风控、登录、资源加载链路）。

## 5. 服务端运行时配置示例

```json
{
  "payload": {
    "version": 12,
    "issuedAtUnixSeconds": 1767340800,
    "nonce": "a8d57b4f3f4f4902",
    "toggles": [
      { "feature": "antiDynamicDebug", "enabled": true },
      { "feature": "environmentAntiProxy", "enabled": true },
      { "feature": "scriptProtectionAssetBundle", "enabled": true },
      { "feature": "obfuscationControlFlow", "enabled": true }
    ]
  },
  "signatureBase64": "<server-signature>"
}
```

> 生产环境必须做签名校验与重放保护（timestamp + nonce + 窗口期）。

## 6. 关键代码入口

- **开关定义**：`templates/security-hardening/unity/Assets/Security/Config/SecurityFeatureFlags.cs`
- **最终开关计算**：`templates/security-hardening/unity/Assets/Security/Runtime/SecurityFeatureGate.cs`
- **运行时配置拉取（Coroutine）**：`templates/security-hardening/unity/Assets/Security/Runtime/SecurityRuntimeConfigService.cs`
- **AB 加密加载示例**：`templates/security-hardening/unity/Assets/Security/Runtime/EncryptedAssetBundleLoader.cs`
- **iOS 构建后注入宏**：`templates/security-hardening/unity/Assets/Security/Editor/IosSecurityPostBuildProcessor.cs`
- **iOS 运行时 Gate**：`templates/security-hardening/ios/Runtime/SecurityRuntimeToggles.swift`
- **iOS 环境保护检测**：`templates/security-hardening/ios/Runtime/EnvironmentProtection.swift`

## 7. 官方文档（需以官方文档为准）

- Unity ScriptableObject  
  https://docs.unity3d.com/ScriptReference/ScriptableObject.html
- Unity PostProcessBuild  
  https://docs.unity3d.com/ScriptReference/Callbacks.PostProcessBuildAttribute.html
- Unity PBXProject  
  https://docs.unity3d.com/ScriptReference/iOS.Xcode.PBXProject.html
- Unity BuildAssetBundles  
  https://docs.unity3d.com/6000.0/Documentation/ScriptReference/BuildPipeline.BuildAssetBundles.html
- Unity AssetBundle.LoadFromMemoryAsync  
  https://docs.unity3d.com/6000.3/Documentation/ScriptReference/AssetBundle.LoadFromMemoryAsync.html
- Unity IL2CPP  
  https://docs.unity3d.com/Manual/scripting-backends-il2cpp.html
- Unity Managed code stripping  
  https://docs.unity3d.com/6000.3/Documentation/Manual/managed-code-stripping.html
- Xcode build settings  
  https://developer.apple.com/documentation/xcode/build-settings-reference
- Xcode xcconfig  
  https://developer.apple.com/documentation/xcode/adding-a-build-configuration-file-to-your-project
- DeviceCheck / App Attest  
  https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service  
  https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
- ATS  
  https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity
- Keychain Services  
  https://developer.apple.com/documentation/security/keychain-services
- Secure Enclave  
  https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
- .NET AES  
  https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aes

## 8. 注意事项

- 越狱/调试/注入检测无法做到 100% 准确，应采用风险分级策略（告警/降级/阻断）。
- 某些强抗调试手段存在审核与兼容风险；上架场景需严格遵守 App Store 审核规范。
- 防护策略上线后请配合 A/B 与灰度，保证误报可快速回滚。

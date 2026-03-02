# Unity -> iOS (Xcode) 安全加固骨架说明

## 1. 已实现能力（均可开关）

- 字符串加密（`SecureStringService`）
- 逻辑混淆开关映射（构建宏 + Runtime 策略）
- 脚本/AB 资源加密加载（`ProtectedAssetLoader`）
- 防反编译基础硬化（IL2CPP、Managed Stripping、Xcode Strip 设置）
- 完整性校验（`IntegrityManifest` + `IntegrityValidator`）
- 防调试 / 防注入 / 防 Hook / 防越狱 / 防代理（iOS Native Bridge + Runtime Guard）
- 远程策略（可选）+ RSA 验签（公钥参数）

## 2. 目录结构

- `Assets/Security/Runtime/SecurityModels.cs`
- `Assets/Security/Runtime/SecurityPolicyManager.cs`
- `Assets/Security/Runtime/SecurityRuntimeGuard.cs`
- `Assets/Security/Runtime/SecurityCryptoUtility.cs`
- `Assets/Security/Runtime/SecureStringService.cs`
- `Assets/Security/Runtime/ProtectedAssetLoader.cs`
- `Assets/Security/Editor/SecurityBuildProcessor.cs`
- `Assets/Plugins/iOS/SecurityNativeBridge.h`
- `Assets/Plugins/iOS/SecurityNativeBridge.mm`

## 3. 初始化

1. 在 Unity 菜单点击：`Tools/Security/Create Or Update Default Assets`  
   会创建：
   - `Assets/Resources/Security/SecurityBuildProfile.asset`
   - `Assets/Resources/Security/SecureStringDatabase.asset`
   - `Assets/Resources/Security/IntegrityManifest.asset`

2. 在 `SecurityBuildProfile` 中配置：
   - 每个功能开关与模式（Off / Monitor / Block）
   - AES Key/IV（建议替换为你们真实配置）
   - 远程策略地址与证书 Pin（可选）
   - RSA 公钥 `Modulus/Exponent`（可选，开启远程验签）

## 4. 运行时策略格式

### 4.1 直接策略 JSON（未验签）

```json
{
  "StringEncryption": {"Enabled": true, "Mode": 1},
  "LogicObfuscation": {"Enabled": true, "Mode": 1},
  "ScriptResourceProtection": {"Enabled": true, "Mode": 1},
  "AntiDecompile": {"Enabled": true, "Mode": 1},
  "IntegrityProtection": {"Enabled": true, "Mode": 2},
  "AntiDebug": {"Enabled": true, "Mode": 2},
  "AntiInjection": {"Enabled": true, "Mode": 1},
  "AntiHook": {"Enabled": true, "Mode": 1},
  "AntiTamper": {"Enabled": true, "Mode": 2},
  "AntiJailbreak": {"Enabled": true, "Mode": 1},
  "AntiProxy": {"Enabled": true, "Mode": 1}
}
```

### 4.2 签名包络 JSON（推荐）

```json
{
  "policyJson": "{...上面的完整策略字符串...}",
  "signatureBase64": "Base64(RSA-SHA256(policyJson))"
}
```

如果 `SecurityBuildProfile` 配置了公钥参数，客户端将强制验签；验签失败会拒绝远程策略并回退本地策略。

## 5. 字符串加密接入

```csharp
string token = SecureStringService.Resolve("sample.api.token");
```

示例写入：`Tools/Security/Upsert Example Secure String`（示例键值，请替换真实业务值）。

## 6. 脚本/AB 加密接入

`ProtectedAssetLoader` 的密文格式为：

- 前 16 字节：IV
- 其余字节：AES-CBC 密文

加载 AB：

```csharp
yield return ProtectedAssetLoader.LoadAssetBundleAsync(
    encryptedPath,
    onLoaded: bundle => { /* use bundle */ },
    onError: error => Debug.LogError(error));
```

## 7. 完整性清单

- 构建前会按 `SecurityBuildProfile.IntegritySourceRelativePath` 扫描文件并更新 `IntegrityManifest`
- 运行时会校验 `Application.streamingAssetsPath` 下对应文件哈希

## 8. 注意事项

- 这套实现的目标是“提升逆向成本”，不是绝对防护。
- `Sec_DenyDebuggerAttach` 默认不开启（需 native 宏 `SECURITY_ENABLE_DENY_ATTACH`）。
- 建议先全量使用 `Monitor` 观测，再对高置信特征切到 `Block`。

## 9. 官方文档参考

- Unity PostProcessBuildAttribute  
  https://docs.unity3d.com/ScriptReference/Callbacks.PostProcessBuildAttribute.html
- Unity Build 回调接口  
  https://docs.unity3d.com/ScriptReference/Build.IPreprocessBuildWithReport.html  
  https://docs.unity3d.com/ScriptReference/Build.IPostprocessBuildWithReport.OnPostprocessBuild.html
- Unity 脚本宏  
  https://docs.unity3d.com/ScriptReference/PlayerSettings.SetScriptingDefineSymbols.html
- Unity iOS Xcode 工程 API  
  https://docs.unity3d.com/ScriptReference/iOS.Xcode.PBXProject.html  
  https://docs.unity3d.com/ScriptReference/iOS.Xcode.PlistDocument.html
- Unity AssetBundle 内存加载  
  https://docs.unity3d.com/ScriptReference/AssetBundle.LoadFromMemoryAsync.html
- Unity AssetBundle 完整性校验  
  https://docs.unity3d.com/Documentation/Manual/AssetBundles-Integrity.html
- Unity IL2CPP / Managed Stripping  
  https://docs.unity3d.com/Manual/il2cpp-introduction.html  
  https://docs.unity3d.com/Documentation/Manual/managed-code-stripping.html
- Unity CertificateHandler  
  https://docs.unity3d.com/Documentation/ScriptReference/Networking.CertificateHandler.html
- Apple App Attest / DeviceCheck  
  https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
- Apple ATS  
  https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity
- Apple App Review Guidelines  
  https://developer.apple.com/app-store/review/guidelines/

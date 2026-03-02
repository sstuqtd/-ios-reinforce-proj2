# Security Hardening Template Pack

## 目录

- `unity/Assets/Security/Config/`  
  Unity 本地开关配置（ScriptableObject）
- `unity/Assets/Security/Runtime/`  
  运行时开关合并、远程配置、AB 加密加载示例
- `unity/Assets/Security/Editor/`  
  iOS 构建后处理（自动写 Xcode 宏）
- `ios/Config/`  
  Xcode `.xcconfig` 样例
- `ios/Runtime/`  
  Swift 运行时 Gate 与环境检测样例

## 快速开始

1. 阅读 `docs/xcode-unity-security-hardening-template.md`
2. 拷贝 `unity/Assets/Security/` 到 Unity 项目
3. 拷贝 `ios/Runtime/` 到 iOS 工程
4. 配置 `SecurityFeatures.base.xcconfig` 或使用 Unity PostBuild 宏注入

import Foundation

enum SecurityFeature: String, CaseIterable, Codable
{
    case stringEncryption

    case obfuscationControlFlow
    case obfuscationCodeReorder
    case obfuscationInstructionSubstitution
    case obfuscationInstructionSplitting
    case obfuscationCodeMorph

    case scriptProtectionJsLua
    case scriptProtectionCocosAsset
    case scriptProtectionUnityCore
    case scriptProtectionAssetBundle

    case antiDecompile
    case integrityProtection
    case antiTamper

    case antiDynamicDebug
    case antiDynamicInjection
    case antiHook

    case environmentAntiJailbreak
    case environmentAntiInjection
    case environmentAntiProxy
}

struct SecurityRuntimeToggle: Codable
{
    let feature: SecurityFeature
    let enabled: Bool
}

struct SecurityRuntimeConfigPayload: Codable
{
    let version: Int
    let issuedAtUnixSeconds: Int64
    let nonce: String
    let toggles: [SecurityRuntimeToggle]
}

struct SecurityRuntimeConfigEnvelope: Codable
{
    let payload: SecurityRuntimeConfigPayload
    let signatureBase64: String
}

protocol SecurityRuntimeConfigVerifying
{
    func verify(payloadData: Data, signatureBase64: String) -> Bool
}

final class SecurityFeatureGate
{
    private var runtimeOverrides: [SecurityFeature: Bool] = [:]

    func applyRuntimePayload(_ payload: SecurityRuntimeConfigPayload)
    {
        var map: [SecurityFeature: Bool] = [:]
        for toggle in payload.toggles
        {
            map[toggle.feature] = toggle.enabled
        }
        runtimeOverrides = map
    }

    func isEnabled(_ feature: SecurityFeature) -> Bool
    {
        guard SecurityBuildSwitches.isEnabled(feature) else
        {
            return false
        }

        if let remote = runtimeOverrides[feature]
        {
            return remote
        }

        return SecurityRuntimeDefaults.isEnabled(feature)
    }
}

enum SecurityBuildSwitches
{
    static func isEnabled(_ feature: SecurityFeature) -> Bool
    {
        switch feature
        {
        case .stringEncryption:
            return hasStringEncryption
        case .obfuscationControlFlow:
            return hasObfuscationControlFlow
        case .obfuscationCodeReorder:
            return hasObfuscationCodeReorder
        case .obfuscationInstructionSubstitution:
            return hasObfuscationInstructionSubstitution
        case .obfuscationInstructionSplitting:
            return hasObfuscationInstructionSplitting
        case .obfuscationCodeMorph:
            return hasObfuscationCodeMorph
        case .scriptProtectionJsLua:
            return hasScriptProtectionJsLua
        case .scriptProtectionCocosAsset:
            return hasScriptProtectionCocosAsset
        case .scriptProtectionUnityCore:
            return hasScriptProtectionUnityCore
        case .scriptProtectionAssetBundle:
            return hasScriptProtectionAssetBundle
        case .antiDecompile:
            return hasAntiDecompile
        case .integrityProtection:
            return hasIntegrityProtection
        case .antiTamper:
            return hasAntiTamper
        case .antiDynamicDebug:
            return hasAntiDynamicDebug
        case .antiDynamicInjection:
            return hasAntiDynamicInjection
        case .antiHook:
            return hasAntiHook
        case .environmentAntiJailbreak:
            return hasEnvironmentAntiJailbreak
        case .environmentAntiInjection:
            return hasEnvironmentAntiInjection
        case .environmentAntiProxy:
            return hasEnvironmentAntiProxy
        }
    }

    #if SEC_STRING_ENCRYPTION
    private static let hasStringEncryption = true
    #else
    private static let hasStringEncryption = false
    #endif

    #if SEC_OBFUSCATION_CONTROL_FLOW
    private static let hasObfuscationControlFlow = true
    #else
    private static let hasObfuscationControlFlow = false
    #endif

    #if SEC_OBFUSCATION_CODE_REORDER
    private static let hasObfuscationCodeReorder = true
    #else
    private static let hasObfuscationCodeReorder = false
    #endif

    #if SEC_OBFUSCATION_INSTRUCTION_SUBSTITUTION
    private static let hasObfuscationInstructionSubstitution = true
    #else
    private static let hasObfuscationInstructionSubstitution = false
    #endif

    #if SEC_OBFUSCATION_INSTRUCTION_SPLITTING
    private static let hasObfuscationInstructionSplitting = true
    #else
    private static let hasObfuscationInstructionSplitting = false
    #endif

    #if SEC_OBFUSCATION_CODE_MORPH
    private static let hasObfuscationCodeMorph = true
    #else
    private static let hasObfuscationCodeMorph = false
    #endif

    #if SEC_SCRIPT_PROTECT_JS_LUA
    private static let hasScriptProtectionJsLua = true
    #else
    private static let hasScriptProtectionJsLua = false
    #endif

    #if SEC_SCRIPT_PROTECT_COCOS
    private static let hasScriptProtectionCocosAsset = true
    #else
    private static let hasScriptProtectionCocosAsset = false
    #endif

    #if SEC_SCRIPT_PROTECT_UNITY_CORE
    private static let hasScriptProtectionUnityCore = true
    #else
    private static let hasScriptProtectionUnityCore = false
    #endif

    #if SEC_SCRIPT_PROTECT_AB
    private static let hasScriptProtectionAssetBundle = true
    #else
    private static let hasScriptProtectionAssetBundle = false
    #endif

    #if SEC_ANTI_DECOMPILE
    private static let hasAntiDecompile = true
    #else
    private static let hasAntiDecompile = false
    #endif

    #if SEC_INTEGRITY_PROTECTION
    private static let hasIntegrityProtection = true
    #else
    private static let hasIntegrityProtection = false
    #endif

    #if SEC_ANTI_TAMPER
    private static let hasAntiTamper = true
    #else
    private static let hasAntiTamper = false
    #endif

    #if SEC_ANTI_DYNAMIC_DEBUG
    private static let hasAntiDynamicDebug = true
    #else
    private static let hasAntiDynamicDebug = false
    #endif

    #if SEC_ANTI_DYNAMIC_INJECTION
    private static let hasAntiDynamicInjection = true
    #else
    private static let hasAntiDynamicInjection = false
    #endif

    #if SEC_ANTI_HOOK
    private static let hasAntiHook = true
    #else
    private static let hasAntiHook = false
    #endif

    #if SEC_ENV_ANTI_JAILBREAK
    private static let hasEnvironmentAntiJailbreak = true
    #else
    private static let hasEnvironmentAntiJailbreak = false
    #endif

    #if SEC_ENV_ANTI_INJECTION
    private static let hasEnvironmentAntiInjection = true
    #else
    private static let hasEnvironmentAntiInjection = false
    #endif

    #if SEC_ENV_ANTI_PROXY
    private static let hasEnvironmentAntiProxy = true
    #else
    private static let hasEnvironmentAntiProxy = false
    #endif
}

enum SecurityRuntimeDefaults
{
    static func isEnabled(_ feature: SecurityFeature) -> Bool
    {
        switch feature
        {
        case .stringEncryption,
             .obfuscationControlFlow,
             .obfuscationCodeReorder,
             .obfuscationInstructionSubstitution,
             .obfuscationInstructionSplitting,
             .obfuscationCodeMorph,
             .scriptProtectionJsLua,
             .scriptProtectionCocosAsset,
             .scriptProtectionUnityCore,
             .scriptProtectionAssetBundle,
             .antiDecompile,
             .integrityProtection,
             .antiTamper,
             .antiDynamicDebug,
             .antiDynamicInjection,
             .antiHook,
             .environmentAntiJailbreak,
             .environmentAntiInjection,
             .environmentAntiProxy:
            return true
        }
    }
}

final class SecurityRuntimeConfigClient
{
    private let endpoint: URL
    private let session: URLSession
    private let verifier: SecurityRuntimeConfigVerifying

    init(endpoint: URL, session: URLSession = .shared, verifier: SecurityRuntimeConfigVerifying)
    {
        self.endpoint = endpoint
        self.session = session
        self.verifier = verifier
    }

    func refresh(completion: @escaping (Result<SecurityRuntimeConfigPayload, Error>) -> Void)
    {
        let task = session.dataTask(with: endpoint) { data, _, error in
            if let error
            {
                completion(.failure(error))
                return
            }

            guard let data
            else
            {
                completion(.failure(RuntimeConfigError.emptyResponse))
                return
            }

            do
            {
                let envelope = try JSONDecoder().decode(SecurityRuntimeConfigEnvelope.self, from: data)
                let payloadData = try JSONEncoder().encode(envelope.payload)
                guard self.verifier.verify(payloadData: payloadData, signatureBase64: envelope.signatureBase64)
                else
                {
                    completion(.failure(RuntimeConfigError.invalidSignature))
                    return
                }

                completion(.success(envelope.payload))
            }
            catch
            {
                completion(.failure(error))
            }
        }

        task.resume()
    }
}

enum RuntimeConfigError: Error
{
    case emptyResponse
    case invalidSignature
}

import CFNetwork
import Darwin
import Foundation
import MachO

enum EnvironmentRisk: String
{
    case debuggerAttached
    case suspiciousDynamicLibrary
    case proxyEnabled
    case jailbreakHeuristic
}

struct EnvironmentProtectionOptions
{
    var suspiciousImageKeywords: [String] = [
        "frida",
        "substrate",
        "substitute",
        "cycript",
        "libhooker"
    ]

    var jailbreakArtifactPaths: [String] = [
        "/Applications/Cydia.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/private/var/lib/apt/"
    ]
}

final class EnvironmentProtection
{
    private let options: EnvironmentProtectionOptions

    init(options: EnvironmentProtectionOptions = EnvironmentProtectionOptions())
    {
        self.options = options
    }

    func evaluateRisks(gate: SecurityFeatureGate?) -> Set<EnvironmentRisk>
    {
        var risks = Set<EnvironmentRisk>()

        if gate?.isEnabled(.antiDynamicDebug) ?? true
        {
            if isDebuggerAttached()
            {
                risks.insert(.debuggerAttached)
            }
        }

        if gate?.isEnabled(.antiDynamicInjection) ?? true
        {
            if hasSuspiciousImageLoaded()
            {
                risks.insert(.suspiciousDynamicLibrary)
            }
        }

        if gate?.isEnabled(.environmentAntiProxy) ?? true
        {
            if isProxyEnabled()
            {
                risks.insert(.proxyEnabled)
            }
        }

        if gate?.isEnabled(.environmentAntiJailbreak) ?? true
        {
            if isJailbreakHeuristicMatched()
            {
                risks.insert(.jailbreakHeuristic)
            }
        }

        return risks
    }

    private func isDebuggerAttached() -> Bool
    {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride

        let result = mib.withUnsafeMutableBufferPointer { buffer in
            sysctl(buffer.baseAddress, u_int(buffer.count), &info, &size, nil, 0)
        }

        guard result == 0 else
        {
            return false
        }

        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    private func hasSuspiciousImageLoaded() -> Bool
    {
        let imageCount = _dyld_image_count()
        guard imageCount > 0 else
        {
            return false
        }

        for index in 0 ..< imageCount
        {
            guard let imageName = _dyld_get_image_name(index) else
            {
                continue
            }

            let lowercasedName = String(cString: imageName).lowercased()
            for keyword in options.suspiciousImageKeywords
            {
                if lowercasedName.contains(keyword)
                {
                    return true
                }
            }
        }

        return false
    }

    private func isProxyEnabled() -> Bool
    {
        guard let unmanagedSettings = CFNetworkCopySystemProxySettings()
        else
        {
            return false
        }

        let settings = unmanagedSettings.takeRetainedValue() as NSDictionary
        let httpEnabled = (settings[kCFNetworkProxiesHTTPEnable as String] as? NSNumber)?.boolValue ?? false
        let httpsEnabled = (settings[kCFNetworkProxiesHTTPSEnable as String] as? NSNumber)?.boolValue ?? false
        return httpEnabled || httpsEnabled
    }

    private func isJailbreakHeuristicMatched() -> Bool
    {
        #if targetEnvironment(simulator)
        return false
        #else
        let fileManager = FileManager.default
        for path in options.jailbreakArtifactPaths
        {
            if fileManager.fileExists(atPath: path)
            {
                return true
            }
        }

        let probePath = "/private/security_probe_\(UUID().uuidString)"
        do
        {
            try "probe".write(toFile: probePath, atomically: true, encoding: .utf8)
            try fileManager.removeItem(atPath: probePath)
            return true
        }
        catch
        {
            return false
        }
        #endif
    }
}

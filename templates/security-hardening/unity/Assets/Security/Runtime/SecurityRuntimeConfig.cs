using System;
using System.Collections.Generic;
using UnityEngine;

namespace Security.Hardening
{
    [Serializable]
    public sealed class SecurityRuntimeConfigEnvelope
    {
        public int version;
        public long issuedAtUnixSeconds;
        public string nonce = string.Empty;
        public List<SecurityRuntimeToggle> toggles = new List<SecurityRuntimeToggle>();
        public string signatureBase64 = string.Empty;
    }

    [Serializable]
    public struct SecurityRuntimeToggle
    {
        public SecurityFeature feature;
        public bool enabled;
    }

    /// <summary>
    /// 将服务端下发的配置转换为高性能查询结构。
    /// </summary>
    public sealed class SecurityRuntimeConfig
    {
        private readonly Dictionary<SecurityFeature, bool> statesByFeature;

        public static SecurityRuntimeConfig Empty { get; } = new SecurityRuntimeConfig(
            new Dictionary<SecurityFeature, bool>());

        public SecurityRuntimeConfig(Dictionary<SecurityFeature, bool> statesByFeature)
        {
            this.statesByFeature = statesByFeature ?? new Dictionary<SecurityFeature, bool>();
        }

        public bool TryGetOverride(SecurityFeature feature, out bool enabled)
        {
            return statesByFeature.TryGetValue(feature, out enabled);
        }

        public static SecurityRuntimeConfig FromEnvelope(SecurityRuntimeConfigEnvelope envelope)
        {
            var map = new Dictionary<SecurityFeature, bool>();
            if (envelope?.toggles == null)
            {
                return new SecurityRuntimeConfig(map);
            }

            foreach (SecurityRuntimeToggle toggle in envelope.toggles)
            {
                map[toggle.feature] = toggle.enabled;
            }

            return new SecurityRuntimeConfig(map);
        }
    }

    public static class SecurityRuntimeConfigParser
    {
        public static bool TryParse(string json, out SecurityRuntimeConfigEnvelope envelope)
        {
            envelope = null;
            if (string.IsNullOrWhiteSpace(json))
            {
                return false;
            }

            try
            {
                envelope = JsonUtility.FromJson<SecurityRuntimeConfigEnvelope>(json);
                return envelope != null && envelope.version > 0;
            }
            catch (Exception exception)
            {
                Debug.LogError($"[Security] Runtime config parse failed: {exception.Message}");
                return false;
            }
        }
    }
}

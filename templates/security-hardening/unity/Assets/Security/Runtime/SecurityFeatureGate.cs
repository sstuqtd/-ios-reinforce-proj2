using System;
using System.Collections.Generic;

namespace Security.Hardening
{
    /// <summary>
    /// 有效开关计算：
    /// Effective = BuildEnabled && RuntimeEnabled
    /// </summary>
    public sealed class SecurityFeatureGate
    {
        private readonly SecurityFeatureFlags localFlags;
        private SecurityRuntimeConfig runtimeConfig = SecurityRuntimeConfig.Empty;

        public SecurityFeatureGate(SecurityFeatureFlags localFlags)
        {
            this.localFlags = localFlags ?? throw new ArgumentNullException(nameof(localFlags));
        }

        public void SetRuntimeConfig(SecurityRuntimeConfig config)
        {
            runtimeConfig = config ?? SecurityRuntimeConfig.Empty;
        }

        public bool IsEnabled(SecurityFeature feature)
        {
            bool buildEnabled = localFlags.BuildTime.IsEnabled(feature);
            if (!buildEnabled)
            {
                return false;
            }

            if (runtimeConfig.TryGetOverride(feature, out bool remoteValue))
            {
                return remoteValue;
            }

            return localFlags.RuntimeDefault.IsEnabled(feature);
        }

        public IReadOnlyDictionary<SecurityFeature, bool> SnapshotEffectiveStates()
        {
            var map = new Dictionary<SecurityFeature, bool>();
            foreach (SecurityFeature feature in Enum.GetValues(typeof(SecurityFeature)))
            {
                map[feature] = IsEnabled(feature);
            }

            return map;
        }
    }
}

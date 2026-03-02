using System.Collections;
using UnityEngine;
using UnityEngine.Networking;

namespace Security.Hardening
{
    /// <summary>
    /// 运行时配置服务示例：
    /// 1) 周期拉取服务端配置
    /// 2) 解析并更新 SecurityFeatureGate
    /// 3) 预留签名校验点（生产环境必须实现）
    /// </summary>
    public sealed class SecurityRuntimeConfigService : MonoBehaviour
    {
        [SerializeField] private SecurityFeatureFlags localFlags;
        [SerializeField] private string runtimeConfigUrl = "https://your.api/security/runtime-config";
        [SerializeField] private bool autoRefresh = true;
        [SerializeField] private float refreshIntervalSeconds = 180f;

        private SecurityFeatureGate gate;

        public SecurityFeatureGate Gate => gate;

        private void Awake()
        {
            if (localFlags == null)
            {
                Debug.LogError("[Security] Local SecurityFeatureFlags is null.");
                enabled = false;
                return;
            }

            gate = new SecurityFeatureGate(localFlags);
        }

        private IEnumerator Start()
        {
            yield return FetchAndApplyOnce();

            if (!autoRefresh)
            {
                yield break;
            }

            var delay = new WaitForSeconds(refreshIntervalSeconds);
            while (true)
            {
                yield return delay;
                yield return FetchAndApplyOnce();
            }
        }

        public IEnumerator FetchAndApplyOnce()
        {
            using var request = UnityWebRequest.Get(runtimeConfigUrl);
            yield return request.SendWebRequest();

            if (request.result != UnityWebRequest.Result.Success)
            {
                Debug.LogWarning($"[Security] Runtime config request failed: {request.error}");
                yield break;
            }

            string json = request.downloadHandler.text;
            if (!SecurityRuntimeConfigParser.TryParse(json, out SecurityRuntimeConfigEnvelope envelope))
            {
                Debug.LogWarning("[Security] Runtime config parse failed.");
                yield break;
            }

            if (!VerifyEnvelope(envelope, json))
            {
                Debug.LogError("[Security] Runtime config signature verification failed.");
                yield break;
            }

            gate.SetRuntimeConfig(SecurityRuntimeConfig.FromEnvelope(envelope));
            Debug.Log($"[Security] Runtime config applied, version={envelope.version}.");
        }

        private bool VerifyEnvelope(SecurityRuntimeConfigEnvelope envelope, string rawJson)
        {
            // 生产环境请替换为真实签名校验：
            // 例如 ECDSA/RSA 公钥校验 + timestamp/nonce 重放保护。
            return envelope != null && !string.IsNullOrEmpty(rawJson);
        }
    }
}

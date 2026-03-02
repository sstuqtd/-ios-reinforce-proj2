using System.Runtime.InteropServices;

namespace IosReinforce.Security
{
    public static class SecurityNativeBridge
    {
#if UNITY_IOS && !UNITY_EDITOR
        [DllImport("__Internal")]
        private static extern int Sec_IsDebuggerAttached();

        [DllImport("__Internal")]
        private static extern int Sec_IsJailbroken();

        [DllImport("__Internal")]
        private static extern int Sec_IsProxyEnabled();

        [DllImport("__Internal")]
        private static extern int Sec_HasInjectedDylibs();

        [DllImport("__Internal")]
        private static extern int Sec_HasHookRisk();

        [DllImport("__Internal")]
        private static extern int Sec_DenyDebuggerAttach();
#endif

        public static bool IsDebuggerAttached()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_IsDebuggerAttached() == 1;
#else
            return false;
#endif
        }

        public static bool IsJailbroken()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_IsJailbroken() == 1;
#else
            return false;
#endif
        }

        public static bool IsProxyEnabled()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_IsProxyEnabled() == 1;
#else
            return false;
#endif
        }

        public static bool HasInjectedDylibs()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_HasInjectedDylibs() == 1;
#else
            return false;
#endif
        }

        public static bool HasHookRisk()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_HasHookRisk() == 1;
#else
            return false;
#endif
        }

        public static bool TryDenyDebuggerAttach()
        {
#if UNITY_IOS && !UNITY_EDITOR
            return Sec_DenyDebuggerAttach() == 1;
#else
            return false;
#endif
        }
    }
}

#ifndef SECURITY_NATIVE_BRIDGE_H
#define SECURITY_NATIVE_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

int Sec_IsDebuggerAttached(void);
int Sec_IsJailbroken(void);
int Sec_IsProxyEnabled(void);
int Sec_HasInjectedDylibs(void);
int Sec_HasHookRisk(void);
int Sec_DenyDebuggerAttach(void);

#ifdef __cplusplus
}
#endif

#endif // SECURITY_NATIVE_BRIDGE_H

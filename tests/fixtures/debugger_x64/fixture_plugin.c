#include <windows.h>
#include <stdint.h>

#if defined(_MSC_VER)
#define FIXTURE_EXPORT __declspec(dllexport)
#define FIXTURE_NOINLINE __declspec(noinline)
#else
#define FIXTURE_EXPORT __attribute__((dllexport))
#define FIXTURE_NOINLINE __attribute__((noinline))
#endif

FIXTURE_EXPORT volatile LONG64 g_fixture_plugin_value =
    (LONG64)0x1020304050607080ULL;

FIXTURE_EXPORT FIXTURE_NOINLINE LONG64
fixture_plugin_transform(LONG64 input) {
    LONG64 transformed = input ^ (LONG64)0x55aa55aa55aa55aaULL;
    InterlockedExchange64(&g_fixture_plugin_value, transformed);
    return transformed;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}

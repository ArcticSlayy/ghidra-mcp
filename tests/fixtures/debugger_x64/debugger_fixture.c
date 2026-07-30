#include <windows.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#if defined(_MSC_VER)
#define FIXTURE_EXPORT __declspec(dllexport)
#define FIXTURE_NOINLINE __declspec(noinline)
#else
#define FIXTURE_EXPORT __attribute__((dllexport))
#define FIXTURE_NOINLINE __attribute__((noinline))
#endif

typedef LONG64 (*fixture_plugin_transform_fn)(LONG64);

FIXTURE_EXPORT volatile LONG64 g_fixture_known_value =
    (LONG64)0x1122334455667788ULL;
FIXTURE_EXPORT volatile LONG64 g_fixture_accumulator = 0;
FIXTURE_EXPORT volatile LONG g_fixture_worker_ticks = 0;
static volatile LONG g_fixture_stop_requested = 0;

FIXTURE_EXPORT FIXTURE_NOINLINE LONG64 fixture_marker(LONG64 delta) {
    return InterlockedExchangeAdd64(&g_fixture_accumulator, delta) + delta;
}

FIXTURE_EXPORT FIXTURE_NOINLINE LONG64 fixture_helper(LONG64 value) {
    return (value * 3) + 7;
}

FIXTURE_EXPORT FIXTURE_NOINLINE LONG64 fixture_caller(LONG64 value) {
    return fixture_marker(fixture_helper(value));
}

FIXTURE_EXPORT DWORD WINAPI fixture_worker(LPVOID context) {
    fixture_plugin_transform_fn transform =
        (fixture_plugin_transform_fn)context;

    while (InterlockedCompareExchange(&g_fixture_stop_requested, 0, 0) == 0) {
        LONG tick = InterlockedIncrement(&g_fixture_worker_ticks);
        LONG64 value = fixture_caller((LONG64)tick);
        if (transform != NULL) {
            transform(value);
        }
        Sleep(75);
    }
    return 0;
}

static DWORD parse_lifetime_ms(int argc, wchar_t **argv) {
    const DWORD default_lifetime_ms = 600000;
    const DWORD maximum_lifetime_ms = 3600000;
    DWORD lifetime_ms = default_lifetime_ms;
    int lifetime_seen = 0;

    for (int index = 1; index < argc; ++index) {
        if (wcscmp(argv[index], L"--lifetime-ms") != 0) {
            fwprintf(stderr, L"unknown argument: %ls\n", argv[index]);
            ExitProcess(2);
        }
        if (index + 1 >= argc) {
            fwprintf(stderr, L"--lifetime-ms requires a value\n");
            ExitProcess(2);
        }
        if (lifetime_seen) {
            fwprintf(stderr, L"--lifetime-ms may only be supplied once\n");
            ExitProcess(2);
        }

        wchar_t *end = NULL;
        unsigned long parsed = wcstoul(argv[index + 1], &end, 10);
        if (end == argv[index + 1] || *end != L'\0' || parsed == 0 ||
            parsed > maximum_lifetime_ms) {
            fwprintf(stderr, L"invalid --lifetime-ms value\n");
            ExitProcess(2);
        }
        lifetime_ms = (DWORD)parsed;
        lifetime_seen = 1;
        ++index;
    }
    return lifetime_ms;
}

static int build_plugin_path(wchar_t *path, size_t path_count) {
    DWORD length = GetModuleFileNameW(NULL, path, (DWORD)path_count);
    if (length == 0 || length >= path_count) {
        return 0;
    }

    wchar_t *separator = wcsrchr(path, L'\\');
    if (separator == NULL) {
        return 0;
    }
    *(separator + 1) = L'\0';

    const wchar_t plugin_name[] = L"DebuggerFixturePlugin.dll";
    size_t remaining = path_count - wcslen(path);
    if (wcslen(plugin_name) + 1 > remaining) {
        return 0;
    }
    wcscat(path, plugin_name);
    return 1;
}

int wmain(int argc, wchar_t **argv) {
    DWORD lifetime_ms = parse_lifetime_ms(argc, argv);
    wchar_t plugin_path[MAX_PATH];
    if (!build_plugin_path(plugin_path, MAX_PATH)) {
        fwprintf(stderr, L"could not resolve fixture plug-in path\n");
        return 3;
    }

    HMODULE plugin = LoadLibraryW(plugin_path);
    if (plugin == NULL) {
        fwprintf(
            stderr,
            L"could not load DebuggerFixturePlugin.dll (error=%lu)\n",
            GetLastError());
        return 4;
    }

    fixture_plugin_transform_fn transform =
        (fixture_plugin_transform_fn)GetProcAddress(
            plugin, "fixture_plugin_transform");
    if (transform == NULL) {
        fwprintf(stderr, L"could not resolve fixture_plugin_transform\n");
        FreeLibrary(plugin);
        return 5;
    }

    HANDLE worker = CreateThread(NULL, 0, fixture_worker, transform, 0, NULL);
    if (worker == NULL) {
        fwprintf(stderr, L"could not create fixture worker (error=%lu)\n",
                 GetLastError());
        FreeLibrary(plugin);
        return 6;
    }

    printf(
        "{\"ready\":true,\"pid\":%lu,\"pointer_bits\":%zu,"
        "\"known_value\":\"0x%016" PRIx64 "\","
        "\"marker\":\"0x%" PRIxPTR "\","
        "\"global\":\"0x%" PRIxPTR "\","
        "\"plugin\":\"0x%" PRIxPTR "\"}\n",
        GetCurrentProcessId(),
        sizeof(void *) * 8,
        (uint64_t)g_fixture_known_value,
        (uintptr_t)&fixture_marker,
        (uintptr_t)&g_fixture_known_value,
        (uintptr_t)plugin);
    fflush(stdout);

    ULONGLONG deadline = GetTickCount64() + lifetime_ms;
    LONG64 iteration = 1;
    while (GetTickCount64() < deadline) {
        fixture_caller(iteration++);
        Sleep(125);
    }

    InterlockedExchange(&g_fixture_stop_requested, 1);
    DWORD worker_wait = WaitForSingleObject(worker, 5000);
    if (worker_wait != WAIT_OBJECT_0) {
        fprintf(stderr,
                "fixture worker did not stop cleanly (wait_result=0x%08lx)\n",
                worker_wait);
        CloseHandle(worker);
        // Returning from main terminates the owned process. Do not unload the
        // plug-in while a debugger-paused worker could still call through it.
        return 7;
    }
    CloseHandle(worker);
    FreeLibrary(plugin);
    return 0;
}

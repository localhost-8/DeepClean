#include <windows.h>
#include <cstdio>

static int wipe_pass(HANDLE h, DWORD size, unsigned char fill) {
    DWORD chunk = 1u << 20;
    unsigned char* buf = (unsigned char*)HeapAlloc(GetProcessHeap(), 0, chunk);
    if (!buf) return 2;
    memset(buf, fill, chunk);
    LARGE_INTEGER pos; pos.QuadPart = 0;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) { HeapFree(GetProcessHeap(), 0, buf); return 3; }
    DWORD remaining = size;
    while (remaining > 0) {
        DWORD n = remaining < chunk ? remaining : chunk;
        DWORD written = 0;
        if (!WriteFile(h, buf, n, &written, NULL) || written != n) { HeapFree(GetProcessHeap(), 0, buf); return 4; }
        remaining -= written;
    }
    FlushFileBuffers(h);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}

static int random_pass(HANDLE h, DWORD size) {
    DWORD chunk = 1u << 20;
    unsigned char* buf = (unsigned char*)HeapAlloc(GetProcessHeap(), 0, chunk);
    if (!buf) return 2;
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) { HeapFree(GetProcessHeap(), 0, buf); return 5; }
    LARGE_INTEGER pos; pos.QuadPart = 0;
    SetFilePointerEx(h, pos, NULL, FILE_BEGIN);
    DWORD remaining = size;
    while (remaining > 0) {
        DWORD n = remaining < chunk ? remaining : chunk;
        if (!CryptGenRandom(prov, n, buf)) { CryptReleaseContext(prov, 0); HeapFree(GetProcessHeap(), 0, buf); return 6; }
        DWORD written = 0;
        if (!WriteFile(h, buf, n, &written, NULL) || written != n) { CryptReleaseContext(prov, 0); HeapFree(GetProcessHeap(), 0, buf); return 7; }
        remaining -= written;
    }
    FlushFileBuffers(h);
    CryptReleaseContext(prov, 0);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}

extern "C" __declspec(dllexport) int wipe_file_w(const wchar_t* path, int passes) {
    if (!path || passes < 1) return 1;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 8;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 0x100000000LL) { CloseHandle(h); return 9; }
    DWORD size = (DWORD)sz.QuadPart;
    int rc = 0;
    for (int p = 0; p < passes && rc == 0; p++) {
        rc = (p % 2 == 0) ? wipe_pass(h, size, 0x00) : random_pass(h, size);
    }
    CloseHandle(h);
    return rc;
}

extern "C" __declspec(dllexport) int fill_free_w(const wchar_t* path, unsigned long long bytes) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 8;
    int rc = random_pass(h, bytes > 0xFFFFFFFFULL ? 0xFFFFFFFFUL : (DWORD)bytes);
    CloseHandle(h);
    return rc;
}

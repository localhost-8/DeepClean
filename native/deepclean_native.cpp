#include <windows.h>
#include <stdio.h>

struct dc_stats {
    unsigned long long total;
    unsigned long long files;
    unsigned long long dirs;
};

static void dc_walk(const wchar_t* base, struct dc_stats* st, ULONGLONG deadline) {
    wchar_t pattern[32768];
    _snwprintf_s(pattern, 32768, _TRUNCATE, L"%s\\*", base);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == L'.' && (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))) continue;
        wchar_t full[32768];
        _snwprintf_s(full, 32768, _TRUNCATE, L"%s\\%s", base, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            st->dirs++;
            dc_walk(full, st, deadline);
        } else {
            st->files++;
            st->total += (((unsigned long long)fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        }
        if (GetTickCount64() > deadline) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

extern "C" __declspec(dllexport) unsigned long long dc_dir_size(const wchar_t* path,
                                                                unsigned long long* files,
                                                                unsigned long long* dirs,
                                                                unsigned long long deadline_ms) {
    struct dc_stats st = {0, 0, 0};
    ULONGLONG deadline = GetTickCount64() + deadline_ms;
    wchar_t base[32768];
    if (wcslen(path) > 4 && wcsncmp(path, L"\\\\?\\", 4) != 0)
        _snwprintf_s(base, 32768, _TRUNCATE, L"\\\\?\\%s", path);
    else
        wcsncpy_s(base, 32768, path, _TRUNCATE);
    size_t n = wcslen(base);
    while (n > 3 && base[n - 1] == L'\\') base[--n] = 0;
    dc_walk(base, &st, deadline);
    if (files) *files = st.files;
    if (dirs) *dirs = st.dirs;
    return st.total;
}

static int dc_rm(const wchar_t* lp) {
    SetFileAttributesW(lp, FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(lp) ? 1 : 0;
}

static int dc_rmdir_rec(const wchar_t* base) {
    wchar_t pattern[32768];
    _snwprintf_s(pattern, 32768, _TRUNCATE, L"%s\\*", base);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return RemoveDirectoryW(base) ? 1 : 0;
    int ok = 1;
    do {
        if (fd.cFileName[0] == L'.' && (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))) continue;
        wchar_t full[32768];
        _snwprintf_s(full, 32768, _TRUNCATE, L"%s\\%s", base, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (!RemoveDirectoryW(full)) ok &= dc_rm(full);
        } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ok &= dc_rmdir_rec(full);
        } else {
            ok &= dc_rm(full);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    ok &= RemoveDirectoryW(base) ? 1 : 0;
    return ok;
}

extern "C" __declspec(dllexport) int dc_delete_tree(const wchar_t* path) {
    wchar_t base[32768];
    if (wcsncmp(path, L"\\\\?\\", 4) != 0)
        _snwprintf_s(base, 32768, _TRUNCATE, L"\\\\?\\%s", path);
    else
        wcsncpy_s(base, 32768, path, _TRUNCATE);
    size_t n = wcslen(base);
    while (n > 3 && base[n - 1] == L'\\') base[--n] = 0;
    DWORD attr = GetFileAttributesW(base);
    if (attr == INVALID_FILE_ATTRIBUTES) return 1;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return dc_rmdir_rec(base);
    return dc_rm(base);
}

#include <jni.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <cstdint>
#include <sys/stat.h>
#include <zlib.h>
#include <android/log.h>
#include "zygisk.hpp"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PkgVerifier", __VA_ARGS__)

static int (*orig_openat)(int, const char*, int, ...) = nullptr;
static int (*orig___openat)(int, const char*, int, int) = nullptr;
static int (*orig_open)(const char*, int, ...) = nullptr;

static const char* BLOCKED_PKGS[] = {
    "com.eltavine.duckdetector",
    "com.reveny.nativecheck",
    nullptr
};

static uint16_t read_le16(const uint8_t* p) {
    return (uint16_t)(*p) | ((uint16_t)(*(p + 1)) << 8);
}

static uint32_t read_le32(const uint8_t* p) {
    return (uint32_t)(*p) |
           ((uint32_t)(*(p + 1)) << 8) |
           ((uint32_t)(*(p + 2)) << 16) |
           ((uint32_t)(*(p + 3)) << 24);
}

static bool buffer_contains_utf8(const uint8_t* buf, size_t len, const char* ascii) {
    size_t alen = strlen(ascii);
    if (alen == 0 || len < alen) return false;
    return memmem(buf, len, ascii, alen) != nullptr;
}

static bool buffer_contains_utf16le(const uint8_t* buf, size_t len, const char* ascii) {
    size_t alen = strlen(ascii);
    if (alen == 0 || len < alen * 2) return false;
    size_t limit = len - (alen * 2);
    const uint8_t first_ch = (uint8_t)(*ascii);
    for (size_t i = 0; i <= limit; i++) {
        if (*(buf + i) == first_ch && *(buf + i + 1) == 0) {
            bool match = true;
            for (size_t j = 1; j < alen; j++) {
                if (*(buf + i + j * 2) != (uint8_t)(*(ascii + j)) || *(buf + i + j * 2 + 1) != 0) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

static bool matches_blocked_pkg(const uint8_t* buf, size_t len) {
    for (int k = 0; *(BLOCKED_PKGS + k) != nullptr; k++) {
        const char* pkg = *(BLOCKED_PKGS + k);
        if (buffer_contains_utf8(buf, len, pkg) || buffer_contains_utf16le(buf, len, pkg)) {
            return true;
        }
    }
    return false;
}
static bool check_manifest_in_zip(int fd) {
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 22) return false;
    off_t file_size = st.st_size;

    size_t tail_len = file_size > 66000 ? 66000 : (size_t)file_size;
    uint8_t* tail = (uint8_t*)malloc(tail_len);
    if (!tail) return false;

    off_t tail_off = file_size - (off_t)tail_len;
    if (pread(fd, tail, tail_len, tail_off) != (ssize_t)tail_len) {
        free(tail);
        return false;
    }

    off_t cd_offset = -1;
    uint32_t cd_size = 0;
    uint16_t cd_entries = 0;
    for (ssize_t i = (ssize_t)tail_len - 22; i >= 0; i--) {
        if (read_le32(tail + i) == 0x06054b50) {
            cd_entries = read_le16(tail + i + 10);
            cd_size = read_le32(tail + i + 12);
            cd_offset = (off_t)read_le32(tail + i + 16);
            break;
        }
    }
    free(tail);

    if (cd_offset < 0 || cd_size == 0 || cd_offset + (off_t)cd_size > file_size) return false;

    uint8_t* cd = (uint8_t*)malloc(cd_size);
    if (!cd) return false;
    if (pread(fd, cd, cd_size, cd_offset) != (ssize_t)cd_size) {
        free(cd);
        return false;
    }

    bool blocked = false;
    size_t pos = 0;
    for (uint16_t e = 0; e < cd_entries && pos + 46 <= cd_size; e++) {
        if (read_le32(cd + pos) != 0x02014b50) break;
        uint16_t method = read_le16(cd + pos + 10);
        uint32_t comp_size = read_le32(cd + pos + 20);
        uint32_t uncomp_size = read_le32(cd + pos + 24);
        uint16_t fname_len = read_le16(cd + pos + 28);
        uint16_t extra_len = read_le16(cd + pos + 30);
        uint16_t comment_len = read_le16(cd + pos + 32);
        off_t local_hdr_off = (off_t)read_le32(cd + pos + 42);

        if (pos + 46 + fname_len > cd_size) break;

        if (fname_len == 19 && memcmp(cd + pos + 46, "AndroidManifest.xml", 19) == 0) {
            if (uncomp_size > 0 && uncomp_size <= 2 * 1024 * 1024 && local_hdr_off + 30 <= file_size) {
                uint8_t* lhdr = (uint8_t*)malloc(30);
                if (lhdr && pread(fd, lhdr, 30, local_hdr_off) == 30 && read_le32(lhdr) == 0x04034b50) {
                    off_t data_off = local_hdr_off + 30 + read_le16(lhdr + 26) + read_le16(lhdr + 28);
                    if (data_off + (off_t)comp_size <= file_size) {
                        uint8_t* comp_buf = (uint8_t*)malloc(comp_size);
                        if (comp_buf && pread(fd, comp_buf, comp_size, data_off) == (ssize_t)comp_size) {
                            if (method == 0) {
                                blocked = matches_blocked_pkg(comp_buf, comp_size);
                            } else if (method == 8) {
                                uint8_t* uncomp_buf = (uint8_t*)malloc(uncomp_size);
                                if (uncomp_buf) {
                                    z_stream strm;
                                    memset(&strm, 0, sizeof(strm));
                                    strm.next_in = comp_buf;
                                    strm.avail_in = comp_size;
                                    strm.next_out = uncomp_buf;
                                    strm.avail_out = uncomp_size;
                                    if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                                        int ret = inflate(&strm, Z_FINISH);
                                        if (ret == Z_STREAM_END || ret == Z_OK) {
                                            blocked = matches_blocked_pkg(uncomp_buf, strm.total_out);
                                        }
                                        inflateEnd(&strm);
                                    }
                                    free(uncomp_buf);
                                }
                            }
                        }
                        free(comp_buf);
                    }
                }
                free(lhdr);
            }
            break;
        }
        pos += 46 + fname_len + extra_len + comment_len;
    }
    free(cd);
    return blocked;
}

static bool is_blocked_apk_path(int dirfd, const char* pathname) {
    if (!pathname) return false;
    size_t plen = strlen(pathname);
    bool looks_like_apk = (plen >= 4 && strcmp(pathname + plen - 4, ".apk") == 0) ||
                          (strncmp(pathname, "/proc/self/fd/", 14) == 0) ||
                          (strstr(pathname, "/cache/") != nullptr);
    if (!looks_like_apk) return false;

    int fd = orig_openat ? orig_openat(dirfd, pathname, O_RDONLY | O_CLOEXEC)
                         : (orig___openat ? orig___openat(dirfd, pathname, O_RDONLY | O_CLOEXEC, 0) : -1);
    if (fd < 0) return false;

    uint8_t* hdr = (uint8_t*)calloc(8, 1);
    if (!hdr) { close(fd); return false; }
    bool valid_zip = (pread(fd, hdr, 4, 0) == 4 && *hdr == 'P' && *(hdr + 1) == 'K' && *(hdr + 2) == 3 && *(hdr + 3) == 4);
    free(hdr);
    if (!valid_zip) { close(fd); return false; }

    bool blocked = check_manifest_in_zip(fd);
    close(fd);
    return blocked;
}

static int my_openat(int dirfd, const char* pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, int);
        va_end(ap);
    }
    if (is_blocked_apk_path(dirfd, pathname)) {
        LOGI("Blocked openat on APK: %s", pathname);
        errno = EACCES;
        return -1;
    }
    if (flags & O_CREAT) return orig_openat(dirfd, pathname, flags, mode);
    return orig_openat(dirfd, pathname, flags);
}

static int my___openat(int dirfd, const char* pathname, int flags, int mode) {
    if (is_blocked_apk_path(dirfd, pathname)) {
        LOGI("Blocked __openat on APK: %s", pathname);
        errno = EACCES;
        return -1;
    }
    return orig___openat(dirfd, pathname, flags, mode);
}

static void register_hooks_for_lib(zygisk::Api* api, const char* path) {
    struct stat st;
    if (stat(path, &st) == 0) {
        api->pltHookRegister(st.st_dev, st.st_ino, "openat", (void*)my_openat, (void**)&orig_openat);
        api->pltHookRegister(st.st_dev, st.st_ino, "__openat", (void*)my___openat, (void**)api->pltHookRegister(st.st_dev, st.st_ino, "__openat", (void*)my___openat, (void**)&orig___openat);orig___openat);
        api->pltHookRegister(st.st_dev, st.st_ino, "openat64", (void*)my_openat, (void**)api->pltHookRegister(st.st_dev, st.st_ino, "__openat", (void*)my___openat, (void**)&orig___openat);orig_openat);
    }
}

class PkgVerifierModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }
    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args || !args->nice_name) { api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY); return; }
        const char* pkg = env->GetStringUTFChars(args->nice_name, nullptr);
        bool is_installer = false;
        if (pkg) {
            if (strstr(pkg, "packageinstaller") != nullptr ||
                strcmp(pkg, "com.android.shell") == 0 ||
                strcmp(pkg, "com.oplus.appdetail") == 0 ||
                strstr(pkg, "bin.mt.plus") != nullptr ||
                strstr(pkg, "zarchiver") != nullptr) {
                is_installer = true;
            }
            env->ReleaseStringUTFChars(args->nice_name, pkg);
        }
        if (!is_installer) { api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY); return; }

        register_hooks_for_lib(api, "/system/lib64/libandroid_runtime.so");
        register_hooks_for_lib(api, "/system/lib64/libjavacore.so");
        register_hooks_for_lib(api, "/apex/com.android.art/lib64/libjavacore.so");
        register_hooks_for_lib(api, "/system/lib64/libziparchive.so");
        register_hooks_for_lib(api, "/apex/com.android.art/lib64/libziparchive.so");
        register_hooks_for_lib(api, "/system/lib64/libbase.so");
        register_hooks_for_lib(api, "/apex/com.android.art/lib64/libbase.so");
        api->pltHookCommit();
    }
private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(PkgVerifierModule)

#include <jni.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <sys/stat.h>
#include <android/log.h>
#include "zygisk.hpp"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PkgVerifier", __VA_ARGS__)

static int (*orig_openat)(int, const char*, int, ...) = nullptr;

static const char* BLOCKED_PKGS[] = {
    "com.eltavine.duckdetector",
    "com.reveny.nativecheck",
    nullptr
};

static bool buffer_contains_utf16le(const unsigned char* buf, size_t len, const char* ascii) {
    size_t alen = strlen(ascii);
    if (alen == 0 || len < alen * 2) return false;
    size_t limit = len - (alen * 2);
    const unsigned char first_ch = (unsigned char)(*ascii);
    for (size_t i = 0; i <= limit; i++) {
        if (*(buf + i) == first_ch && *(buf + i + 1) == 0) {
            bool match = true;
            for (size_t j = 1; j < alen; j++) {
                if (*(buf + i + j * 2) != (unsigned char)(*(ascii + j)) || *(buf + i + j * 2 + 1) != 0) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

static bool is_blocked_apk_path(int dirfd, const char* pathname) {
    if (!pathname || !orig_openat) return false;

    size_t plen = strlen(pathname);
    bool looks_like_apk = (plen >= 4 && strcmp(pathname + plen - 4, ".apk") == 0) ||
                          (strncmp(pathname, "/proc/self/fd/", 14) == 0);
    if (!looks_like_apk) return false;

    int fd = orig_openat(dirfd, pathname, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    unsigned char* hdr = (unsigned char*)calloc(8, 1);
    if (!hdr) {
        close(fd);
        return false;
    }

    bool valid_zip = (pread(fd, hdr, 4, 0) == 4 &&
                      *hdr == 'P' && *(hdr + 1) == 'K' && *(hdr + 2) == 3 && *(hdr + 3) == 4);
    free(hdr);

    if (!valid_zip) {
        close(fd);
        return false;
    }

    const size_t CHUNK = 65536;
    unsigned char* buf = (unsigned char*)malloc(CHUNK + 256);
    if (!buf) {
        close(fd);
        return false;
    }

    bool blocked = false;
    size_t carry = 0;
    size_t total_read = 0;
    const size_t MAX_SCAN = 2 * 1024 * 1024;

    while (total_read < MAX_SCAN) {
        ssize_t n = read(fd, buf + carry, CHUNK);
        if (n <= 0) break;
        size_t valid = carry + (size_t)n;
        total_read += (size_t)n;

        for (int k = 0; *(BLOCKED_PKGS + k) != nullptr; k++) {
            if (buffer_contains_utf16le(buf, valid, *(BLOCKED_PKGS + k))) {
                blocked = true;
                break;
            }
        }
        if (blocked) break;

        carry = valid > 128 ? 128 : valid;
        memmove(buf, buf + valid - carry, carry);
    }

    free(buf);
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
        LOGI("Blocked package installer access to APK: %s", pathname);
        errno = EACCES;
        return -1;
    }

    if (flags & O_CREAT) {
        return orig_openat(dirfd, pathname, flags, mode);
    }
    return orig_openat(dirfd, pathname, flags);
}

class PkgVerifierModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!args || !args->nice_name) {
            api->setOption(api, zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        const char* pkg = env->GetStringUTFChars(args->nice_name, nullptr);
        bool is_installer = false;
        if (pkg) {
            if (strstr(pkg, "packageinstaller") != nullptr ||
                strcmp(pkg, "com.android.shell") == 0 ||
                strcmp(pkg, "com.oplus.appdetail") == 0) {
                is_installer = true;
            }
            env->ReleaseStringUTFChars(args->nice_name, pkg);
        }

        if (!is_installer) {
            api->setOption(api, zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        struct stat st;
        if (stat("/system/lib64/libandroid_runtime.so", &st) == 0) {
            api->pltHookRegister(st.st_dev, st.st_ino, "openat", (void*)my_openat, (void**)&orig_openat);
        }
        if (stat("/system/lib64/libjavacore.so", &st) == 0) {
            api->pltHookRegister(st.st_dev, st.st_ino, "openat", (void*)my_openat, (void**)&orig_openat);
        }
        if (stat("/apex/com.android.art/lib64/libjavacore.so", &st) == 0) {
            api->pltHookRegister(st.st_dev, st.st_ino, "openat", (void*)my_openat, (void**)&orig_openat);
        }
        if (api->pltHookCommit()) {
            LOGI("PLT hook committed for installer process");
        }
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(PkgVerifierModule)

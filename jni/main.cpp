#include <jni.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <android/log.h>
#include "zygisk.hpp"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PkgVerifier", __VA_ARGS__)

typedef int (*shadowhook_init_t)(int mode, bool debuggable);
typedef void* (*shadowhook_hook_sym_name_t)(const char* lib_name, const char* sym_name, void* new_addr, void** orig_addr);

static void* orig_openat = nullptr;

static const char* BLOCKED_PKGS[] = {
    "com.eltavine.duckdetector",
    "com.reveny.nativecheck",
    nullptr
};

static bool buffer_contains_utf16le(const unsigned char* buf, size_t len, const char* ascii) {
    size_t alen = strlen(ascii);
    if (alen == 0 || len < alen * 2) return false;
    size_t limit = len - (alen * 2);
    for (size_t i = 0; i <= limit; i++) {
        if (buf[i] == (unsigned char)ascii[0] && buf[i + 1] == 0) {
            bool match = true;
            for (size_t j = 1; j < alen; j++) {
                if (buf[i + j * 2] != (unsigned char)ascii[j] || buf[i + j * 2 + 1] != 0) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

static bool is_blocked_staging_apk(int dirfd, const char* pathname) {
    if (!pathname) return false;
    if (strstr(pathname, "/data/app/vmdl") == nullptr) return false;

    size_t plen = strlen(pathname);
    if (plen < 4 || strcmp(pathname + plen - 4, ".apk") != 0) return false;

    typedef int (*openat_fn)(int, const char*, int, ...);
    int fd = ((openat_fn)orig_openat)(dirfd, pathname, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    const size_t CHUNK = 65536;
    unsigned char* buf = (unsigned char*)malloc(CHUNK + 256);
    if (!buf) {
        close(fd);
        return false;
    }

    bool blocked = false;
    size_t carry = 0;
    size_t total_read = 0;
    const size_t MAX_SCAN = 2 * 1024 * 1024; // Scan max 2MB awal (AndroidManifest.xml selalu di awal ZIP)

    while (total_read < MAX_SCAN) {
        ssize_t n = read(fd, buf + carry, CHUNK);
        if (n <= 0) break;
        size_t valid = carry + (size_t)n;
        total_read += (size_t)n;

        for (int k = 0; BLOCKED_PKGS[k] != nullptr; k++) {
            if (buffer_contains_utf16le(buf, valid, BLOCKED_PKGS[k])) {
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

static int my_openat(int dirfd, const char* pathname, int flags, mode_t mode) {
    if (orig_openat && is_blocked_staging_apk(dirfd, pathname)) {
        LOGI("Blocked installation of target APK: %s", pathname);
        errno = EACCES;
        return -1;
    }
    typedef int (*openat_fn)(int, const char*, int, mode_t);
    return ((openat_fn)orig_openat)(dirfd, pathname, flags, mode);
}

static void initSystemServerHook() {
    void* shadowHandle = dlopen("/data/adb/modules/pkgverifier/zygisk/libshadowhook.so", RTLD_NOW | RTLD_LOCAL);
    if (!shadowHandle) {
        LOGI("Failed to dlopen libshadowhook.so: %s", dlerror());
        return;
    }

    auto fn_init = (shadowhook_init_t)dlsym(shadowHandle, "shadowhook_init");
    auto fn_hook_sym = (shadowhook_hook_sym_name_t)dlsym(shadowHandle, "shadowhook_hook_sym_name");
    if (!fn_init || !fn_hook_sym) {
        LOGI("Missing shadowhook symbols");
        return;
    }

    fn_init(0, false);
    void* stub = fn_hook_sym("libc.so", "__openat", (void*)my_openat, &orig_openat);
    if (!stub) {
        stub = fn_hook_sym("libc.so", "openat", (void*)my_openat, &orig_openat);
    }

    if (stub) {
        LOGI("Hooked openat in system_server successfully");
    } else {
        LOGI("Failed to hook openat");
    }
}

class PkgVerifierModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        api->setOption(api, zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *args) override {
        initSystemServerHook();
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(PkgVerifierModule)

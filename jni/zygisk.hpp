#pragma once

#include <jni.h>

#define ZYGISK_API_VERSION 4

namespace zygisk {

struct Api;
struct AppSpecializeArgs;
struct ServerSpecializeArgs;

class ModuleBase {
public:
    virtual void onLoad([[maybe_unused]] Api *api, [[maybe_unused]] JNIEnv *env) {}
    virtual void preAppSpecialize([[maybe_unused]] AppSpecializeArgs *args) {}
    virtual void postAppSpecialize([[maybe_unused]] const AppSpecializeArgs *args) {}
    virtual void preServerSpecialize([[maybe_unused]] ServerSpecializeArgs *args) {}
    virtual void postServerSpecialize([[maybe_unused]] const ServerSpecializeArgs *args) {}
};

struct AppSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jobjectArray &rlimits;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jintArray *fds_to_ignore = nullptr;
    jboolean *is_child_zygote = nullptr;
    jboolean *is_top_app = nullptr;
    jobjectArray *pkg_data_info_list = nullptr;
    jobjectArray *whitelisted_data_info_list = nullptr;
    jboolean *mount_data_root_bool = nullptr;
    jboolean *mount_storage_root_bool = nullptr;

    AppSpecializeArgs() = delete;
};

struct ServerSpecializeArgs {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jlong &permitted_capabilities;
    jlong &effective_capabilities;

    ServerSpecializeArgs() = delete;
};

enum Option : int {
    FORCE_DENYLIST_UNMOUNT = 0,
    DLCLOSE_MODULE_LIBRARY = 1,
};

enum StateFlag : uint32_t {
    PROCESS_GRANTED_ROOT = (1u << 0),
    PROCESS_ON_DENYLIST = (1u << 1),
};

struct Api {
    void hookJniNativeMethods(JNIEnv *env, const char *className, JNINativeMethod *methods, int numMethods);
    void pltHookRegister(dev_t dev, ino_t inode, const char *symbol, void *newFunc, void **oldFunc);
    bool pltHookCommit();
    int connectCompanion();
    int getModuleDir();
    void setOption(Option opt);
    uint32_t getFlags();
    bool exemptFd(int fd);

    void *impl;
    bool (*registerModule)(Api *api, ModuleBase *module);
};

namespace internal {
struct api_table {
    void *impl;
    bool (*registerModule)(Api *, ModuleBase *);
    void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);
    void (*pltHookRegister)(dev_t, ino_t, const char *, void *, void **);
    bool (*pltHookCommit)();
    int (*connectCompanion)(void *);
    int (*getModuleDir)(void *);
    void (*setOption)(void *, Option);
    uint32_t (*getFlags)(void *);
    bool (*exemptFd)(void *, int);
};
} // namespace internal

inline void Api::hookJniNativeMethods(JNIEnv *env, const char *className, JNINativeMethod *methods, int numMethods) {
    reinterpret_cast<internal::api_table *>(this)->hookJniNativeMethods(env, className, methods, numMethods);
}
inline void Api::pltHookRegister(dev_t dev, ino_t inode, const char *symbol, void *newFunc, void **oldFunc) {
    reinterpret_cast<internal::api_table *>(this)->pltHookRegister(dev, inode, symbol, newFunc, oldFunc);
}
inline bool Api::pltHookCommit() {
    return reinterpret_cast<internal::api_table *>(this)->pltHookCommit();
}
inline int Api::connectCompanion() {
    return reinterpret_cast<internal::api_table *>(this)->connectCompanion(impl);
}
inline int Api::getModuleDir() {
    return reinterpret_cast<internal::api_table *>(this)->getModuleDir(impl);
}
inline void Api::setOption(Option opt) {
    reinterpret_cast<internal::api_table *>(this)->setOption(impl, opt);
}
inline uint32_t Api::getFlags() {
    return reinterpret_cast<internal::api_table *>(this)->getFlags(impl);
}
inline bool Api::exemptFd(int fd) {
    return reinterpret_cast<internal::api_table *>(this)->exemptFd(impl, fd);
}

} // namespace zygisk

extern "C" [[gnu::visibility("default")]] void zygisk_module_entry(zygisk::Api *api, JNIEnv *env);

#define REGISTER_ZYGISK_MODULE(clazz) \
static clazz g_module; \
extern "C" [[gnu::visibility("default")]] void zygisk_module_entry(zygisk::Api *api, JNIEnv *env) { \
    g_module.onLoad(api, env); \
    api->registerModule(api, &g_module); \
}

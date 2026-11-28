#include <jni.h>
#include <dlfcn.h>
#include <cstring>
#include <android/log.h>
#include "zygisk.hpp"
#include "lsplant.hpp"
#include "shadowhook.h"
#include "dex_bytes.h"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "PkgVerifier", __VA_ARGS__)

static jclass gHookClass = nullptr;
static jmethodID gCheckMethod = nullptr;
static jobject gOrigCommit = nullptr;

static void* inlineHooker(void* target, void* hooker) {
    void* orig = nullptr;
    void* stub = shadowhook_hook_func_addr(target, hooker, &orig);
    return stub != nullptr ? orig : nullptr;
}

static bool inlineUnhooker(void* func) {
    return shadowhook_unhook(func) == 0;
}

static jobject hookCallback(JNIEnv* env, jclass clazz, jobjectArray args) {
    jobject session = env->GetObjectArrayElement(args, 0);
    jsize len = env->GetArrayLength(args);

    jclass objCls = env->FindClass("java/lang/Object");
    jobjectArray methodArgs = env->NewObjectArray(len > 1 ? len - 1 : 0, objCls, nullptr);
    for (jsize i = 1; i < len; i++) {
        jobject elem = env->GetObjectArrayElement(args, i);
        env->SetObjectArrayElement(methodArgs, i - 1, elem);
        env->DeleteLocalRef(elem);
    }

    jboolean blocked = env->CallStaticBooleanMethod(gHookClass, gCheckMethod, session, methodArgs);
    if (env->ExceptionCheck()) env->ExceptionClear();

    if (blocked) {
        env->DeleteLocalRef(methodArgs);
        env->DeleteLocalRef(session);
        return nullptr;
    }

    jclass methodCls = env->GetObjectClass(gOrigCommit);
    jmethodID invokeMid = env->GetMethodID(methodCls, "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    jobject res = env->CallObjectMethod(gOrigCommit, invokeMid, session, methodArgs);

    env->DeleteLocalRef(methodArgs);
    env->DeleteLocalRef(session);
    return res;
}

static void initSystemServerHook(JNIEnv* env) {
    shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);

    void* artHandle = dlopen("libart.so", RTLD_NOW);
    if (!artHandle) {
        LOGI("Failed to dlopen libart.so");
        return;
    }

    lsplant::InitInfo initInfo{
        .inline_hooker = inlineHooker,
        .inline_unhooker = inlineUnhooker,
        .art_symbol_resolver = [artHandle](std::string_view symbol) -> void* {
            return dlsym(artHandle, symbol.data());
        },
        .art_symbol_prefix_resolver = nullptr,
    };

    if (!lsplant::Init(env, initInfo)) {
        LOGI("LSPlant init failed");
        return;
    }

    jclass sysClCls = env->FindClass("java/lang/ClassLoader");
    jmethodID getSysCl = env->GetStaticMethodID(sysClCls, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject sysCl = env->CallStaticObjectMethod(sysClCls, getSysCl);

    jclass byteBufferCls = env->FindClass("java/nio/ByteBuffer");
    jmethodID wrapMid = env->GetStaticMethodID(byteBufferCls, "wrap", "([B)Ljava/nio/ByteBuffer;");
    jbyteArray dexArr = env->NewByteArray(classes_dex_len);
    env->SetByteArrayRegion(dexArr, 0, classes_dex_len, reinterpret_cast<const jbyte*>(classes_dex));
    jobject byteBuf = env->CallStaticObjectMethod(byteBufferCls, wrapMid, dexArr);

    jclass memDexCls = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    jmethodID memDexInit = env->GetMethodID(memDexCls, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    jobject dexCl = env->NewObject(memDexCls, memDexInit, byteBuf, sysCl);

    jmethodID loadClassMid = env->GetMethodID(sysClCls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring hookName = env->NewStringUTF("com.android.system.packageverifier.Hook");
    jclass hookCls = (jclass)env->CallObjectMethod(dexCl, loadClassMid, hookName);
    if (!hookCls) {
        LOGI("Failed to load Hook class");
        return;
    }

    gHookClass = (jclass)env->NewGlobalRef(hookCls);
    gCheckMethod = env->GetStaticMethodID(gHookClass, "checkAndBlock", "(Ljava/lang/Object;[Ljava/lang/Object;)Z");

    JNINativeMethod nm[] = {{"nativeBridge", "([Ljava/lang/Object;)Ljava/lang/Object;", (void*)hookCallback}};
    env->RegisterNatives(gHookClass, nm, 1);
    jmethodID bridgeMid = env->GetStaticMethodID(gHookClass, "nativeBridge", "([Ljava/lang/Object;)Ljava/lang/Object;");
    jobject bridgeObj = env->ToReflectedMethod(gHookClass, bridgeMid, JNI_TRUE);

    jstring targetName = env->NewStringUTF("com.android.server.pm.PackageInstallerSession");
    jclass sessionCls = (jclass)env->CallObjectMethod(sysCl, loadClassMid, targetName);
    if (!sessionCls) {
        LOGI("Failed to load PackageInstallerSession");
        return;
    }

    jclass classCls = env->FindClass("java/lang/Class");
    jmethodID getDeclaredMethods = env->GetMethodID(classCls, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
    jobjectArray methods = (jobjectArray)env->CallObjectMethod(sessionCls, getDeclaredMethods);

    jclass methodCls = env->FindClass("java/lang/reflect/Method");
    jmethodID getNameMid = env->GetMethodID(methodCls, "getName", "()Ljava/lang/String;");

    jsize mCount = env->GetArrayLength(methods);
    for (jsize i = 0; i < mCount; i++) {
        jobject m = env->GetObjectArrayElement(methods, i);
        jstring mName = (jstring)env->CallObjectMethod(m, getNameMid);
        const char* nameChars = env->GetStringUTFChars(mName, nullptr);
        if (strcmp(nameChars, "commit") == 0) {
            jobject orig = lsplant::Hook(env, m, nullptr, bridgeObj);
            if (orig) {
                gOrigCommit = env->NewGlobalRef(orig);
                LOGI("Hooked PackageInstallerSession.commit successfully");
            } else {
                LOGI("Failed to hook commit method");
            }
            env->ReleaseStringUTFChars(mName, nameChars);
            env->DeleteLocalRef(mName);
            env->DeleteLocalRef(m);
            break;
        }
        env->ReleaseStringUTFChars(mName, nameChars);
        env->DeleteLocalRef(mName);
        env->DeleteLocalRef(m);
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
        initSystemServerHook(env);
    }

private:
    zygisk::Api *api = nullptr;
    JNIEnv *env = nullptr;
};

REGISTER_ZYGISK_MODULE(PkgVerifierModule)

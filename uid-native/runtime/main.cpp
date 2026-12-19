#include "main.hpp"

#include "logger.hpp"
#include "constants.hpp"
#include "dex.hpp"
#include "raii.hpp"
#include "uid_policy_channel.hpp"

#include <android/dlext.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <jni.h>
#include <unistd.h>

#include <string.h> // NOLINT(*-deprecated-headers)

namespace {

constexpr char kFuseHideBridgePath[] = "lib/arm64-v8a/libfusehide_zygisk.so";
constexpr char kFuseHideBridgeSoname[] = "libfusehide_zygisk.so";
constexpr char kMediaProviderPackage[] = "com.android.providers.media.module";
constexpr char kGoogleMediaProviderPackage[] = "com.google.android.providers.media.module";

bool isMediaProviderProcess(const char *processName) {
    return processName != nullptr &&
           (strcmp(processName, kMediaProviderPackage) == 0 ||
            strcmp(processName, kGoogleMediaProviderPackage) == 0);
}

} // namespace

void ZygoteLoaderModule::onLoad(zygisk::Api *_api, JNIEnv *_env) {
    api = _api;
    env = _env;

    // Unload after the specialization callbacks, once any temporary UID hook
    // has been restored. A failed restoration must keep its code mapped.
}

const char *get_package_name(const char *data_dir, const char *process_name) {
    struct stat st; // NOLINT(*-pro-type-member-init)
    // check data dir is accessible for current uid
    if (stat(data_dir, &st) == -1) {
        LOGD("skip injecting into %s - failed to stat data directory", process_name);
        return nullptr;
    }
    const char *last_slash = strrchr(data_dir, '/');
    const char *package_name;
    if (last_slash != nullptr) {
        package_name = last_slash + 1;
        LOGD("Package name: %s for process: %s", package_name, process_name);
    } else {
        LOGD("Failed to parse package name from app_data_dir: %s", data_dir);
        return nullptr;
    }
    return package_name;
}

void ZygoteLoaderModule::preAppSpecialize(zygisk::AppSpecializeArgs *args) {
    if (!(args->is_child_zygote && *args->is_child_zygote)) uidFilter.prepare(api, args->uid);
    RAIIStr process_name = get_string_data(env, args->nice_name);
    if (isMediaProviderProcess(process_name)) {
        loadFuseHideBridge(args);
    }
    // HMA Java hooks are system_server-only. Do not ask the framework for
    // module files in ordinary or isolated app processes.
}

void ZygoteLoaderModule::postAppSpecialize(const zygisk::AppSpecializeArgs *args) {
    postFuseHideBridge(args);
    callJavaPostSpecialize();
    if (uidFilter.finish() && fuseHideModule == nullptr) {
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
}

void ZygoteLoaderModule::loadFuseHideBridge(zygisk::AppSpecializeArgs *args) {
    if (fuseHideModule != nullptr) {
        return;
    }
    if (api == nullptr || env == nullptr) {
        return;
    }

    const int module_dir = api->getModuleDir();
    if (module_dir < 0) {
        LOGI("skip FuseHide zero-width bridge: getModuleDir failed");
        return;
    }
    const int library_fd = openat(module_dir, kFuseHideBridgePath, O_RDONLY | O_CLOEXEC);
    close(module_dir);
    if (library_fd < 0) {
        LOGI("skip FuseHide zero-width bridge: %s is missing", kFuseHideBridgePath);
        return;
    }

    android_dlextinfo extinfo{};
    extinfo.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    extinfo.library_fd = library_fd;
    void *handle = android_dlopen_ext(kFuseHideBridgeSoname, RTLD_NOW | RTLD_LOCAL, &extinfo);
    close(library_fd);
    if (handle == nullptr) {
        LOGI("skip FuseHide zero-width bridge: load failed: %s", dlerror());
        return;
    }

    using CreateFn = void *(*)(zygisk::Api *, JNIEnv *);
    using PreFn = void (*)(void *, zygisk::AppSpecializeArgs *);
    using PostFn = void (*)(void *, const zygisk::AppSpecializeArgs *);
    auto create = reinterpret_cast<CreateFn>(
            dlsym(handle, "hma_fusehide_module_create"));
    auto pre = reinterpret_cast<PreFn>(
            dlsym(handle, "hma_fusehide_module_pre"));
    auto post = reinterpret_cast<PostFn>(
            dlsym(handle, "hma_fusehide_module_post"));
    if (create == nullptr || pre == nullptr || post == nullptr) {
        LOGI("skip FuseHide zero-width bridge: entry symbols are missing");
        dlclose(handle);
        return;
    }

    void *module = create(api, env);
    if (module == nullptr) {
        LOGI("skip FuseHide zero-width bridge: module creation failed");
        dlclose(handle);
        return;
    }

    fuseHideHandle = handle;
    fuseHideModule = module;
    pre(module, args);
    LOGI("FuseHide zero-width bridge injected into MediaProvider");
}

void ZygoteLoaderModule::postFuseHideBridge(const zygisk::AppSpecializeArgs *args) {
    if (fuseHideModule == nullptr || fuseHideHandle == nullptr) {
        return;
    }
    using PostFn = void (*)(void *, const zygisk::AppSpecializeArgs *);
    auto post = reinterpret_cast<PostFn>(dlsym(fuseHideHandle, "hma_fusehide_module_post"));
    if (post != nullptr) {
        post(fuseHideModule, args);
    }
}

void ZygoteLoaderModule::preServerSpecialize(zygisk::ServerSpecializeArgs *args) {
    if (!hma_uid::policy::bootstrap(api)) {
        LOGI("UID policy service unavailable; new app processes keep the platform policy");
    }
    RAIIFD module_dir = api->getModuleDir(); // keep alive during preSpecialize
    tryLoadDex(module_dir, PACKAGE_SYSTEM_SERVER, PROCESS_SYSTEM_SERVER);
    callJavaPreSpecialize();
}

void ZygoteLoaderModule::postServerSpecialize(const zygisk::ServerSpecializeArgs *args) {
    callJavaPostSpecialize();
    api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
}

bool testPackage(int packages_dir, const char *name) {
    return faccessat(packages_dir, name, F_OK, 0) == 0;
}

bool shouldEnable(int module_dir, const char *package_name) {
    RAIIFD<true> packages_dir = openat(module_dir, "packages", O_PATH | O_DIRECTORY);
    if (!packages_dir.isValid()) return false;
    return testPackage(packages_dir, package_name) ^
           testPackage(packages_dir, ALL_PACKAGES);
}

template<typename F>
jsize open_files(int dirfd, RAIILink<RAIIFile> *files, F filter = [](auto) { return true; }) {
    RAIILink<RAIIFile> *current = files;
    RAIILink<RAIIFile> *prev = nullptr;

    RAIIDir dir(dirfd);
    struct dirent64 *entry;
    jsize count = 0;
    while ((entry = readdir64(dir)) != nullptr) {
        if (entry->d_type == DT_REG && filter(entry->d_name)) {
            if (prev != nullptr) {
                current = new RAIILink<RAIIFile>();
                prev->next = current;
            }

            fatal_assert(current != nullptr); // always true
            current->value = new RAIIFile(dirfd, entry->d_name);

            prev = current;
            current = nullptr;
            count++;
        }
    }
    return count;
}

void ZygoteLoaderModule::tryLoadDex(
        int module_dir, const char *package_name, const char *process_name) {
    if (!shouldEnable(module_dir, package_name)) {
        return;
    }

    LOGD("Loading in %s", package_name);

    RAIILink<RAIIFile> files;
    jsize count = open_files(module_dir, &files, [](const char *name) {
        return strncmp(name, "classes", 7) == 0 && strstr(name, ".dex") != nullptr;
    });

    entrypoint = (jclass) env->NewGlobalRef(
            dex_load_and_init(
                    env, module_dir,
                    package_name, process_name,
                    &files, count
            )
    );
}

void ZygoteLoaderModule::callJavaPreSpecialize() {
    if (entrypoint != nullptr) {
        call_pre_specialize(env, entrypoint);
    }
}

void ZygoteLoaderModule::callJavaPostSpecialize() {
    if (entrypoint != nullptr) {
        call_post_specialize(env, entrypoint);

        env->DeleteGlobalRef(entrypoint);
        entrypoint = nullptr;
    }
}

REGISTER_ZYGISK_MODULE(ZygoteLoaderModule)

#include "uid_notification.hpp"
REGISTER_ZYGISK_COMPANION(hma_uid::policy::companion_entry)

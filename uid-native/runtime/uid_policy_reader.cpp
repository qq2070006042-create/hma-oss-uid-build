// Configuration file I/O lives only in the root companion process.
#include "uid_policy_channel.hpp"
#include "uid_policy_constants.hpp"
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <sys/system_properties.h>
namespace hma_uid::policy {
bool read_rules(int uid, std::vector<uint32_t>& result) {
    char boot[PROP_VALUE_MAX]{};
    if (__system_property_get("sys.boot_completed", boot) <= 0 || strcmp(boot, "1")) return false;
    char boot_id[48]{};
    FILE* boot_file = fopen("/proc/sys/kernel/random/boot_id", "re");
    if (!boot_file) return false;
    const bool have_boot = fscanf(boot_file, "%47s", boot_id) == 1;
    fclose(boot_file);
    if (!have_boot) return false;
    DIR* directory = opendir("/data/misc");
    if (!directory) return false;
    char path[384]{};
    while (auto* entry = readdir(directory)) {
        if (strncmp(entry->d_name, "hide_my_applist_", 16)) continue;
        snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/active", entry->d_name);
        FILE* active = fopen(path, "re");
        if (!active) continue;
        char generation[96]{};
        char policy_boot[48]{};
        const bool read = fscanf(active, "%47s %95s", policy_boot, generation) == 2 && !strcmp(policy_boot, boot_id);
        fclose(active);
        if (!read || generation[0] != 'g') continue;
        generation[strcspn(generation, "\r\n")] = 0;
        if (strspn(generation, "g0123456789_") != strlen(generation)) continue;
        snprintf(path, sizeof(path), "/data/misc/%s/uid_scope/%s/%d", entry->d_name, generation, uid);
        FILE* file = fopen(path, "re");
        if (!file) continue;
        char magic[32]{};
        unsigned expected = 0, value = 0;
        bool valid = fgets(magic, sizeof(magic), file) && !strcmp(magic, "HMA_UID_3\n") &&
            fscanf(file, "%u", &expected) == 1 && expected == uint32_t(uid);
        while (valid && fscanf(file, "%u", &value) == 1) {
            if (result.size() == 128 || value == uint32_t(uid) ||
                !hma_uid::same_application_user(value, uint32_t(uid))) { valid = false; break; }
            result.push_back(value);
        }
        if (ferror(file) || !feof(file)) valid = false;
        fclose(file);
        if (valid && !result.empty()) { closedir(directory); return true; }
        result.clear();
    }
    closedir(directory);
    return false;
}

}

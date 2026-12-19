#pragma once

#include <cstdint>

namespace hma_uid {

// Android reserves one 100000-wide UID range per Android user. HMA's UID
// policy intentionally applies only to ordinary application UIDs, matching
// the range used by the manager and avoiding system/isolated processes.
inline constexpr uint32_t kUidPerAndroidUser = 100000u;
inline constexpr uint32_t kFirstApplicationUid = 10000u;
inline constexpr uint32_t kLastApplicationUid = 19999u;

constexpr uint32_t app_uid(uint32_t uid) noexcept {
    return uid % kUidPerAndroidUser;
}

constexpr bool is_application_uid(uint32_t uid) noexcept {
    const uint32_t app = app_uid(uid);
    return app >= kFirstApplicationUid && app <= kLastApplicationUid;
}

constexpr bool same_application_user(uint32_t left, uint32_t right) noexcept {
    return left / kUidPerAndroidUser == right / kUidPerAndroidUser &&
        is_application_uid(left) && is_application_uid(right);
}

} // namespace hma_uid

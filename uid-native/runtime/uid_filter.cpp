#include "uid_filter.hpp"
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include "uid_policy_budget.hpp"
#include "uid_policy_constants.hpp"
#include "uid_rule.hpp"
#include "uid_notification.hpp"
#include "uid_policy_channel.hpp"

bool HmaUidFilter::prepareCompanion() noexcept {
    if (companion_ >= 0) return true;
    companion_ = hma_uid::policy::open_notification();
    if (companion_ < 0) return false;
    if (hma_uid::notification::prepare(companion_, uint32_t(uid_),hidden_)) return true;
    close(companion_); companion_ = -1;
    return false;
}

void HmaUidFilter::prepare(zygisk::Api* api, int uid) noexcept {
    if (uid < 0 || !hma_uid::is_application_uid(uint32_t(uid))) return;
    if (api->getFlags() & zygisk::PROCESS_GRANTED_ROOT) return;
    try {
        if (!hma_uid::policy::query(uint32_t(uid), hidden_)) return;
        void* symbol = dlsym(RTLD_DEFAULT, "_Z22set_app_seccomp_filterv");
        if (!symbol) return;
        uid_ = uid; current_ = this;
        hooked_ = runtimeHook_.install(symbol, reinterpret_cast<void*>(intercept),
            reinterpret_cast<void**>(&original_));
        if (!hooked_ && !runtimeHook_.must_stay_loaded()) current_ = nullptr;
    } catch (...) { /* Allocation/read failures leave Android's own policy in control. */ }
}

int HmaUidFilter::intercept(int option, unsigned long second, unsigned long third,
    unsigned long fourth, unsigned long fifth) {
    HmaUidFilter* self = current_;
    if (!self || !self->original_) { errno = EINVAL; return -1; }
    const int saved_errno = errno;
    if (option == PR_SET_SECCOMP && second == SECCOMP_MODE_FILTER && third && !self->installed_ && !self->specializationDone_) {
        try {
            const auto& original = *reinterpret_cast<const sock_fprog*>(third);
            std::vector<sock_filter> merged;
            if (original.len <= BPF_MAXINSNS &&
                uid_filter::detail::merge_with_budget(original, hma_uid::notification::rule(self->hidden_), merged) &&
                self->prepareCompanion()) {
                const int listener=hma_uid::notification::install(merged);
                if (listener >= 0) {
                    auto delivered=hma_uid::notification::send_listener(self->companion_, listener);
                    if (delivered == hma_uid::notification::Delivery::failed) {
                        // Retry custody with a fresh prepared session. Never
                        // append a static fallback to an installed notifier.
                        close(self->companion_); self->companion_=-1;
                        if (self->prepareCompanion())
                            delivered=hma_uid::notification::send_listener(self->companion_, listener);
                    }
                    close(listener);
                    if(self->companion_>=0){close(self->companion_);self->companion_=-1;}
                    self->installed_ = true;
                    // Broker-side diagnostics only: logging here can itself add write I/O.
                    (void)delivered;
                    errno=saved_errno;
                    return 0;
                }
            }
        } catch (...) { }
    }
    errno = saved_errno;
    return self->original_(option, second, third, fourth, fifth);
}

bool HmaUidFilter::finish() noexcept {
    specializationDone_=true;
    if(companion_>=0){close(companion_);companion_=-1;}
    const bool restored = runtimeHook_.restore();
    if (!restored || runtimeHook_.must_stay_loaded()) return false;
    hooked_ = false; current_ = nullptr;
    return true;
}

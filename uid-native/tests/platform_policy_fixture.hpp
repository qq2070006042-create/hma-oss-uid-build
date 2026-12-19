#pragma once
#include "../runtime/uid_rule.hpp"
#include "fixtures/aosp-android16/arm64_app_policy.cpp"
#include "fixtures/aosp-android16/arm_app_policy.cpp"

namespace hma_test {
// Android 16 AOSP app policy. Test-only: never included in the module payload.
inline std::vector<sock_filter> platform_policy() {
    std::vector<sock_filter> p{
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_AARCH64, 2, 0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_ARM, 0, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(seccomp_data, nr))};
    p.insert(p.end(), arm64_app_filter, arm64_app_filter + arm64_app_filter_size);
    p.push_back(BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_TRAP));
    if (p.size() - 3 > 255) return {};
    p[2].jt = p.size() - 3;
    p.push_back(BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(seccomp_data, nr)));
    p.insert(p.end(), arm_app_filter, arm_app_filter + arm_app_filter_size);
    p.push_back(BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_TRAP));
    return p;
}
}

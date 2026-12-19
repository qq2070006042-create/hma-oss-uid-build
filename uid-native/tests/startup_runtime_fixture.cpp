#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
extern "C" __attribute__((visibility("default")))
int _Z22set_app_seccomp_filterv(const sock_fprog* program) {
    return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,program,0,0);
}
extern "C" __attribute__((visibility("default")))
int hma_fixture_prctl_probe() { return prctl(PR_GET_DUMPABLE,0,0,0,0); }

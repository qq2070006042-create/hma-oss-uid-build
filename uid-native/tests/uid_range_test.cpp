#include <cstdio>
#include <cstdlib>

#include "../runtime/uid_policy_constants.hpp"

static void require(bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL %s\n", message);
        std::exit(1);
    }
}

int main() {
    using namespace hma_uid;
    require(!is_application_uid(9999), "system UID excluded");
    require(is_application_uid(10000), "first application UID included");
    require(is_application_uid(19999), "last application UID included");
    require(!is_application_uid(20000), "post-application UID excluded");
    require(is_application_uid(110000), "secondary user application UID included");
    require(same_application_user(10000, 19999), "same user application range");
    require(!same_application_user(10000, 110000), "different Android user excluded");
    require(!same_application_user(10000, 20000), "non-application target excluded");
    std::puts("PASS uid policy boundaries");
    return 0;
}

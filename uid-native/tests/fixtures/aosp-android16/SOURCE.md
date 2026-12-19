# Android 16 seccomp test fixtures

Generated from AOSP bionic tag `android-16.0.0_r1`, using the unmodified
[`genseccomp.py`](https://github.com/aosp-mirror/platform_bionic/blob/android-16.0.0_r1/libc/tools/genseccomp.py)
and the app-policy inputs declared in `libc/Android.bp` (`seccomp_syscalls_sources_app`).
Syscall number inputs are preprocessed from the same tag's `libc/kernel/uapi`
headers with NDK r27c clang (`-dD -E -nostdinc`). `seccomp/seccomp_bpfs.h`
is copied from that tag. All upstream license notices are retained.

These fixtures belong to tests, not the flashable module. They restore the
previous tests' missing external `evidence/*_app_policy.cpp` dependency.

Generated SHA-256 (LF line endings):

- `arm64_app_policy.cpp`: `13515ea6ef3266983d42d2161447fa5415d436cdce6588d43894a18541811b5c`
- `arm_app_policy.cpp`: `1b313a7141024f937e2d9d153a17b9e36cb66fc4665bdd91a9efdfeacea46b40`

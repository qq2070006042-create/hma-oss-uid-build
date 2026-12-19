"""Build/run the delivered startup path against real Linux task I/O accounting."""
from pathlib import Path
import argparse,os,subprocess,sys
root=Path(__file__).resolve().parents[2]
p=argparse.ArgumentParser()
p.add_argument("--android-build",type=Path)
p.add_argument("--run",action="store_true")
a=p.parse_args()
out=(a.android_build or root/"uid-native/build/startup-io-host").resolve();out.mkdir(parents=True,exist_ok=True)
if a.android_build:
    ndk=Path(os.environ["ANDROID_NDK_HOME"])
    host="windows-x86_64" if os.name=="nt" else "linux-x86_64"
    tc=ndk/"toolchains/llvm/prebuilt"/host
    cxx=tc/("bin/clang++.exe" if os.name=="nt" else "bin/clang++")
    flags=[str(cxx),"--target=aarch64-linux-android29","--sysroot="+str(tc/"sysroot"),"-static-libstdc++"]
    libraries=["-llog","-ldl"]
else:
    if sys.platform!="linux":raise SystemExit("Host accounting test requires Linux; use --android-build on Windows")
    flags=[os.environ.get("CXX","c++")]
    libraries=["-ldl","-pthread"]
flags+=["-std=c++17","-O2","-fno-rtti","-DNDEBUG","-DHMA_POLICY_TEST"]
src=root/"uid-native/runtime"
fixture=out/"startup-runtime.so"
subprocess.run(flags+["-shared","-fPIC","-Wl,-z,now","-Wl,-z,relro",
    str(root/"uid-native/tests/startup_runtime_fixture.cpp"),"-o",str(fixture)],check=True)
program=out/"startup-io-test"
hook_program=out/"runtime-hook-test"
subprocess.run(flags+[str(root/"uid-native/tests/hook_test.cpp"),"-Wl,--wrap=mprotect",
    *libraries,"-o",str(hook_program)],check=True)
sources=[root/"uid-native/tests/startup_io_test.cpp"]+[src/name for name in
    ["main.cpp","dex.cpp","uid_filter.cpp","uid_broker.cpp","uid_policy_reader.cpp","uid_policy_channel.cpp"]]
subprocess.run(flags+["-Wl,-z,now","-Wl,-z,relro",*(["-I"+str(root/"uid-native/tests/stubs")] if not a.android_build else []),
    *map(str,sources),"-Wl,--wrap=fopen","-Wl,--wrap=opendir",
    "-Wl,--wrap=__system_property_get",*libraries,"-o",str(program)],check=True)
print("BUILT",program,flush=True)
if not a.android_build or a.run:
    subprocess.run([str(hook_program),str(fixture)],check=True,timeout=30)
    command=[str(program),str(fixture),str(out/"fixture")]
    if os.geteuid()!=0:command=["sudo","-n",*command]
    subprocess.run(command,check=True,timeout=120)

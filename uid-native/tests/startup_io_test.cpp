// Execute the delivered loader/filter/channel. Only Android services and the
// policy fixture root are substituted; the kernel I/O counters are not mocked.
#include "../runtime/main.hpp"
#include "../runtime/uid_policy_channel.hpp"
#include "../runtime/uid_notification.hpp"
#include <algorithm>
#include <climits>
#include "../runtime/uid_policy_budget.hpp"
#include "platform_policy_fixture.hpp"
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <dlfcn.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <filesystem>
#include <fstream>
#include <array>

#ifndef __ANDROID__
#include <android/dlext.h>
extern "C" int __android_log_print(int,const char*,const char*,...){return 0;}
extern "C" void* android_dlopen_ext(const char*,int,const android_dlextinfo*){return nullptr;}
#endif
static std::string fixture;
static uint32_t flags=0;
static int hook_probe(int,unsigned long,unsigned long,unsigned long,unsigned long){return 12345;}
static int forbidden_rpc=0;
static int unload_requests=0;
static int bootstrap_fd=-1;
static int bootstrap_calls=0;
static std::vector<uint32_t> expected_hidden{10011,10077};
static zygisk::internal::module_abi* registered=nullptr;
static void check(bool ok,const char* why) {
    if(!ok){std::fprintf(stderr,"FAIL %s errno=%d\n",why,errno);std::exit(1);}
}
extern "C" FILE* __real_fopen(const char*,const char*);
extern "C" DIR* __real_opendir(const char*);
static std::string mapped(const char* path) {
    std::string p(path);
    if(p.rfind("/data/misc",0)==0)p=fixture+p.substr(10);
    return p;
}
extern "C" FILE* __wrap_fopen(const char* p,const char* mode){return __real_fopen(mapped(p).c_str(),mode);}
extern "C" DIR* __wrap_opendir(const char* p){return __real_opendir(mapped(p).c_str());}
extern "C" int __wrap___system_property_get(const char*,char* out){std::strcpy(out,"1");return 1;}
static void text(const std::string& p,const std::string& value) {
    std::ofstream stream(p);stream<<value;check(stream.good(),"write fixture");
}
static void setup(const std::string& contents,bool enabled=true) {
    const auto dir=fixture+"/hide_my_applist_test/uid_scope";
    std::filesystem::create_directories(dir+"/g1_1");
    std::ifstream f("/proc/sys/kernel/random/boot_id");std::string id;f>>id;check(!id.empty(),"boot id");
    text(dir+"/active",enabled?id+" g1_1\n":"OFF\n");
    text(dir+"/g1_1/10050",contents);
}
static void byte(int fd,char value) { check(send(fd,&value,1,MSG_NOSIGNAL)==1,"control send"); }
static char receive(int fd) {
    pollfd p{fd,POLLIN,0};check(poll(&p,1,10000)>0,"control deadline");
    char value=0;check(recv(fd,&value,1,0)==1,"control receive");return value;
}
static void invalid_query(uint32_t version,uint32_t pid) {
    const int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);check(fd>=0,"raw policy socket");
    sockaddr_un address{};address.sun_family=AF_UNIX;
    constexpr char endpoint[]="\0hma.uid.policy.test.v4.arm64";
    memcpy(address.sun_path,endpoint,sizeof(endpoint)-1);
    check(connect(fd,reinterpret_cast<sockaddr*>(&address),offsetof(sockaddr_un,sun_path)+sizeof(endpoint)-1)==0,
          "connect malformed-query fixture");
    const uint32_t request[]{version,pid,pid,10050};
    byte(fd,'Q');check(send(fd,request,sizeof(request),MSG_NOSIGNAL)==sizeof(request),"send malformed query");
    pollfd p{fd,POLLIN,0};check(poll(&p,1,3000)>0,"malformed query deadline");
    char response=0;check(recv(fd,&response,1,0)==0,"malformed query rejected without response");close(fd);
}
using Counters=std::array<unsigned long long,7>;
static Counters io(pid_t pid){
    char path[64];std::snprintf(path,sizeof(path),"/proc/%d/io",pid);
    FILE* f=std::fopen(path,"re");check(f!=nullptr,"parent reads child counters");
    Counters values{};char key[64];size_t n=0;
    while(n<values.size()&&std::fscanf(f,"%63s %llu",key,&values[n])==2)n++;
    std::fclose(f);check(n==values.size(),"all accounting fields");return values;
}
static void equal(const Counters& before,const Counters& after,const char* name) {
    static const char* fields[]={"rchar","wchar","syscr","syscw","read_bytes","write_bytes","cancelled_write_bytes"};
    for(size_t i=0;i<before.size();i++){
        if(after[i]!=before[i])std::fprintf(stderr,"%s delta %s=%lld\n",name,fields[i],(long long)(after[i]-before[i]));
        check(after[i]==before[i],"startup adds no task I/O");
    }
}
extern "C" void zygisk_module_entry(zygisk::internal::api_table*,JNIEnv*);
extern "C" void zygisk_companion_entry(int);
static const char* get_utf(JNIEnv*,jstring s,jboolean*){return reinterpret_cast<const char*>(s);}
static void release_utf(JNIEnv*,jstring,const char*){}
static void child(int fd,int uid,bool selected,bool install, bool root_granted) {
    JNINativeInterface functions{};functions.GetStringUTFChars=get_utf;functions.ReleaseStringUTFChars=release_utf;
    JNIEnv env{&functions};
    zygisk::internal::api_table table{};
    table.registerModule=[](auto*,auto* module){registered=module;return true;};
    table.getFlags=[](void*){return flags;};
    table.getModuleDir=[](void*){forbidden_rpc++;return -1;};
    table.connectCompanion=[](void*){forbidden_rpc++;return -1;};
    table.setOption=[](void*,zygisk::Option option){if(option==zygisk::DLCLOSE_MODULE_LIBRARY)unload_requests++;};
    table.pltHookRegister=[](dev_t,ino_t,const char*,void*,void**){forbidden_rpc++;};
    table.pltHookCommit=[](){forbidden_rpc++;return false;};
    flags=root_granted?zygisk::PROCESS_GRANTED_ROOT:0;
    zygisk_module_entry(&table,&env);check(registered!=nullptr,"module registered");
    jint value=uid,gid=uid,runtime=0,mount=0;jintArray gids=nullptr;jobjectArray rlimits=nullptr;
    jstring info=nullptr,nice=reinterpret_cast<jstring>(const_cast<char*>("org.hma.io.fixture"));
    std::string dataPath=fixture+"/org.hma.io.fixture";
    jstring data=reinterpret_cast<jstring>(dataPath.data()),isa=nullptr;
    zygisk::AppSpecializeArgs args{value,gid,gids,runtime,rlimits,mount,info,nice,isa,data,
        nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr};
    check(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0,"test child no_new_privs");

    byte(fd,'A');check(receive(fd)=='G',"start barrier");
    if(selected){
        std::vector<uint32_t> policy;
        check(hma_uid::policy::query(uint32_t(uid),policy)&&policy==expected_hidden,"selected startup root policy response");
    }
    registered->preAppSpecialize(registered->impl,&args);
    {
        hma_uid::RuntimePrctlHook observer;void* prior=nullptr;
        check(observer.install(dlsym(RTLD_DEFAULT,"_Z22set_app_seccomp_filterv"),reinterpret_cast<void*>(hook_probe),&prior),"inspect prepared GOT slot");
        check((prior!=dlsym(RTLD_DEFAULT,"prctl"))==selected,"production UID hook matches selection");
        check(observer.restore(),"restore observed callback");
    }
    if(install){
        auto function=reinterpret_cast<int(*)(const sock_fprog*)>(dlsym(RTLD_DEFAULT,"_Z22set_app_seccomp_filterv"));
        auto policy=hma_test::platform_policy();
        check(!policy.empty(),"AOSP platform policy fixture");
        sock_fprog p{static_cast<unsigned short>(policy.size()),policy.data()};
        std::vector<sock_filter> merged;
        check(uid_filter::detail::merge_with_budget(p,hma_uid::notification::rule({10011,10077}),merged),
              "AOSP platform policy supports the delivered merge");
        check(function(&p)==0,"delivered seccomp installation");
        errno=0;const long result=syscall(__NR_getpriority,PRIO_USER,10011);
        if(selected)check(result==-1&&errno==ESRCH,"hidden UID absent through delivered broker");
        errno=0;check(syscall(__NR_getpriority,PRIO_USER,0)>=0,"ordinary UID queries preserved");
    }
    registered->postAppSpecialize(registered->impl,&args);
    check(forbidden_rpc==0,"no module-directory/companion/map-scan RPC in app");
    check(unload_requests==1,"temporary UID callback released before unload");
    byte(fd,'B');check(receive(fd)=='X',"finish barrier");_exit(0);
}
static void scenario(const char* name,int uid,bool selected,bool install=false,bool granted=false){
    int control[2];check(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,control)==0,"control pair");
    std::fflush(nullptr);
    const pid_t pid=fork();check(pid>=0,"fork sample");
    if(!pid){
        check(prctl(PR_SET_PDEATHSIG,SIGKILL)==0,"sample parent-death cleanup");
        close(control[0]);child(control[1],uid,selected,install,granted);
    }
    close(control[1]);check(receive(control[0])=='A',"sample ready");
    const auto before=io(pid);byte(control[0],'G');check(receive(control[0])=='B',"sample finished");
    const auto after=io(pid);equal(before,after,name);byte(control[0],'X');close(control[0]);
    int status=0;check(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"sample exit");
    std::printf("PASS %s: all 7 accounting deltas=0\n",name);
}
int main(int argc,char** argv){
    check(argc==3,"runtime fixture and data directory arguments");fixture=argv[2];
    check(geteuid()==0,"run fixture as root; no module is installed");
    std::filesystem::create_directories(fixture+"/org.hma.io.fixture");
    auto* runtime=dlopen(argv[1],RTLD_NOW|RTLD_GLOBAL);check(runtime!=nullptr,"load synthetic ART fixture");
    auto probe=reinterpret_cast<int(*)()>(dlsym(runtime,"hma_fixture_prctl_probe"));check(probe&&probe()>=0,"resolve fixture PLT before fork");
    void* anchor=dlsym(runtime,"_Z22set_app_seccomp_filterv");
    hma_uid::RuntimePrctlHook first,second;void* prior=nullptr;void* chained=nullptr;
    check(first.install(anchor,reinterpret_cast<void*>(hook_probe),&prior),"memory-only PLT hook installs");
    check(probe()==12345,"actual imported prctl redirected");
    check(second.install(anchor,reinterpret_cast<void*>(prior),&chained),"later owner installs");
    check(!first.restore(),"foreign owner preserved and residency retained");
    check(second.restore()&&first.restore()&&probe()>=0,"chain removed in ownership order");
    const std::string valid="HMA_UID_3\n10050\n10011\n10077\n";
    setup(valid);
    int ready[2];check(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,ready)==0,"server barrier");
    const pid_t parent=getpid();
    const pid_t server=fork();check(server>=0,"fork root policy service");
    if(!server){
        prctl(PR_SET_PDEATHSIG,SIGTERM);if(getppid()!=parent)_exit(1);
        close(ready[0]);zygisk_companion_entry(ready[1]);close(ready[1]);for(;;)pause();
    }
    close(ready[1]);bootstrap_fd=ready[0];
    zygisk::internal::api_table bootstrap_table{};
    bootstrap_table.registerModule=[](auto*,auto* module){registered=module;return true;};
    bootstrap_table.connectCompanion=[](void*){bootstrap_calls++;return dup(bootstrap_fd);};
    bootstrap_table.getModuleDir=[](void*){return open(fixture.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);};
    zygisk_module_entry(&bootstrap_table,nullptr);
    jint system_uid=1000,system_gid=1000,system_runtime=0;jintArray system_gids=nullptr;
    jlong permitted=0,effective=0;
    zygisk::ServerSpecializeArgs system_args{system_uid,system_gid,system_gids,system_runtime,permitted,effective};
    registered->preServerSpecialize(registered->impl,&system_args);
    registered->postServerSpecialize(registered->impl,&system_args);
    check(bootstrap_calls==1,"system_server performs the only framework companion bootstrap");
    close(bootstrap_fd);bootstrap_fd=-1;
    std::vector<uint32_t> initial;
    check(hma_uid::policy::query(10050,initial)&&initial==expected_hidden,"registered companion bootstraps policy endpoint");
    std::puts("PASS system_server entry bootstraps the registered root companion");
    invalid_query(0,uint32_t(getpid()));invalid_query(4,uint32_t(getpid()+1));
    const pid_t untrusted=fork();check(untrusted>=0,"fork untrusted policy client");
    if(!untrusted){
        check(setuid(10050)==0,"untrusted client credentials");std::vector<uint32_t> denied;
        _exit(hma_uid::policy::query(10050,denied)?1:0);
    }
    int untrusted_status=0;
    check(waitpid(untrusted,&untrusted_status,0)==untrusted&&untrusted_status==0,"unprivileged policy client rejected");
    std::puts("PASS policy endpoint authentication and malformed request rejection");
    int witnessReady[2];check(socketpair(AF_UNIX,SOCK_STREAM,0,witnessReady)==0,"witness barrier");
    const pid_t witness=fork();check(witness>=0,"fork visible UID witness");
    if(!witness){
        close(witnessReady[0]);check(setuid(10011)==0,"witness UID");
        // setuid clears PDEATHSIG: arm cleanup after the credential change.
        check(prctl(PR_SET_PDEATHSIG,SIGKILL)==0,"witness parent-death cleanup");
        if(getppid()!=parent)_exit(1);
        byte(witnessReady[1],'R');for(;;)pause();
    }
    close(witnessReady[1]);check(receive(witnessReady[0])=='R',"witness ready");close(witnessReady[0]);
    errno=0;check(syscall(__NR_getpriority,PRIO_USER,10011)>=0,"hidden UID exists before filtering");
    scenario("selected app prepare/restore",10050,true);
#if defined(__aarch64__)
    scenario("selected app UID filter functional",10050,true,true);
#else
    std::puts("NOTE full AOSP policy installation is exercised by the Android ARM64 test");
#endif
    scenario("unselected ordinary app",10051,false);
    scenario("isolated UID",99000,false);
    scenario("root-granted app",10050,false,false,true);
    setup(valid,false);scenario("globally disabled",10050,false);
    setup("HMA_UID_3\n10050\n110011\n");scenario("cross-user rule rejected",10050,false);
    setup("HMA_UID_2\n10050\n10011\n");scenario("obsolete revision rejected",10050,false);
    setup("HMA_UID_3\n10051\n10011\n");scenario("wrong caller rejected",10050,false);
    setup("HMA_UID_3\n10050\n");scenario("empty scope unchanged",10050,false);
    setup("HMA_UID_3\n10050\n10011\ninvalid\n");scenario("trailing corruption rejected",10050,false);
    setup(valid);
    text(fixture+"/hide_my_applist_test/uid_scope/active","old-boot-id g1_1\n");
    scenario("stale boot generation rejected",10050,false);
    setup(valid);
    std::ifstream boot("/proc/sys/kernel/random/boot_id");std::string boot_id;boot>>boot_id;
    text(fixture+"/hide_my_applist_test/uid_scope/active",boot_id+" g../g1_1\n");
    scenario("unsafe generation rejected",10050,false);
    expected_hidden={10011,10077};
    std::string large=valid;
    for(uint32_t i=0;i<126;i++){expected_hidden.push_back(18000+i);large+=std::to_string(18000+i)+"\n";}
    setup(large);scenario("maximum scope accepted",10050,true);
    setup(large+"18126\n");scenario("oversize scope rejected",10050,false);
    expected_hidden={10011,10077};
    setup(valid);scenario("fresh generation restored",10050,true);
    kill(witness,SIGKILL);int status=0;waitpid(witness,&status,0);
    kill(server,SIGTERM);waitpid(server,&status,0);
    scenario("companion unavailable",10050,false);
    dlclose(runtime);std::puts("PASS production loader startup accounting regression");
}

// Exercise real in-memory GOT slots, not mocks of the removed framework PLT API.
#include "../runtime/runtime_prctl_hook.hpp"
#include <dlfcn.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
static void check(bool ok,const char* why) {
    if(!ok){std::fprintf(stderr,"FAIL %s errno=%d\n",why,errno);std::exit(1);}
}
static int failures=0;
extern "C" int __real_mprotect(void*,size_t,int);
extern "C" int __wrap_mprotect(void* address,size_t size,int protection) {
    if(failures>0&&!--failures){errno=EPERM;return -1;}
    return __real_mprotect(address,size,protection);
}
static int replacement(int,unsigned long,unsigned long,unsigned long,unsigned long){return 12345;}
static int competitor(int,unsigned long,unsigned long,unsigned long,unsigned long){return 6789;}
int main(int argc,char** argv) {
    check(argc==2,"runtime fixture argument");
    auto* image=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);check(image,"load runtime fixture");
    auto probe=reinterpret_cast<int(*)()>(dlsym(image,"hma_fixture_prctl_probe"));
    void* anchor=dlsym(image,"_Z22set_app_seccomp_filterv");
    check(probe&&anchor,"fixture exports");
    const int baseline=probe();check(baseline>=0,"resolve original prctl before hooking");
    void* prior=nullptr;
    {
        hma_uid::RuntimePrctlHook hook;
        check(!hook.install(nullptr,reinterpret_cast<void*>(replacement),&prior),"invalid anchor rejected");
        check(!hook.install(anchor,nullptr,&prior),"null callback rejected");
        check(hook.restore()&&!hook.must_stay_loaded(),"unused hook permits unloading");
    }
    {
        hma_uid::RuntimePrctlHook hook;
        check(hook.install(anchor,reinterpret_cast<void*>(replacement),&prior),"actual GOT installation");
        check(prior==dlsym(RTLD_DEFAULT,"prctl")&&probe()==12345,"original published and import redirected");
        check(!hook.install(anchor,reinterpret_cast<void*>(competitor),&prior),"duplicate installation rejected");
        check(hook.restore()&&!hook.must_stay_loaded()&&probe()==baseline,"GOT and residency restored");
    }
    {
        hma_uid::RuntimePrctlHook first,second;void* chained=nullptr;
        check(first.install(anchor,reinterpret_cast<void*>(replacement),&prior),"first owner installs");
        check(second.install(anchor,reinterpret_cast<void*>(competitor),&chained),"later owner installs");
        check(chained==reinterpret_cast<void*>(replacement),"later owner retains chain");
        check(!first.restore()&&first.must_stay_loaded()&&probe()==6789,"foreign owner preserved without unloading");
        check(second.restore()&&probe()==12345,"later owner restores previous callback");
        check(first.restore()&&probe()==baseline,"ownership-order cleanup");
    }
    {
        hma_uid::RuntimePrctlHook hook;failures=1;
        check(!hook.install(anchor,reinterpret_cast<void*>(replacement),&prior),"write permission failure reported");
        check(!hook.must_stay_loaded()&&probe()==baseline,"failed installation leaves original import");
    }
    {
        hma_uid::RuntimePrctlHook hook;
        check(hook.install(anchor,reinterpret_cast<void*>(replacement),&prior),"restoration fixture installs");
        failures=1;
        check(!hook.restore()&&hook.must_stay_loaded()&&probe()==12345,"failed restoration retains callback code");
        check(hook.restore()&&!hook.must_stay_loaded()&&probe()==baseline,"restoration retry removes callback");
    }
    {
        hma_uid::RuntimePrctlHook hook;failures=2;
        check(!hook.install(anchor,reinterpret_cast<void*>(replacement),&prior),"reprotection failure reported");
        check(hook.must_stay_loaded()&&probe()==baseline,"uncertain page state is conservative after rollback");
    }
    check(dlclose(image)==0,"release fixture");
    std::puts("PASS actual GOT hook: installation, restoration, foreign ownership, mprotect failures, residency");
}
